"""
Backend policy scopes.

A :func:`backend_policy` scope is a thread-local, nested context that
restricts keyring to the ``keyring.backends`` entry points and the
backend classes explicitly granted by a UTF-8 JSON manifest.

The manifest is read once when the scope is entered; later changes to
the file have no effect on the active scope.  Within a scope only the
matching entry points are loaded and initialized, only the listed
classes exported by those entry modules are considered, and backend
instances are cached per scope.  Scopes are independent per thread and
nesting follows the innermost manifest.
"""

from __future__ import annotations

import configparser
import contextlib
import importlib
import inspect
import json
import os
import threading
import typing

from . import backend, errors
from .backends import fail
from .backends.chainer import ChainerBackend
from .compat.py312 import metadata

if typing.TYPE_CHECKING:
    from .backend import KeyringBackend

StrPath = typing.Union[str, "os.PathLike[str]"]

_POLICY_GROUP = 'keyring.backends'

#: Thread-local stack of entered policies.  Each thread has its own
#: stack so scopes never interfere across threads.
_local = threading.local()


def _stack() -> list[Policy]:
    stack = getattr(_local, 'stack', None)
    if stack is None:
        stack = []
        _local.stack = stack
    return stack


def active_policy() -> Policy | None:
    """
    Return the innermost :class:`Policy` active in the current thread,
    or ``None`` when no policy scope is entered.
    """
    stack = _stack()
    return stack[-1] if stack else None


def _distribution_name(ep: typing.Any) -> str | None:
    """
    Return the distribution name that owns an entry point.

    Works with both the stdlib ``importlib.metadata`` (``ep.dist``)
    and the ``importlib_metadata`` backport (which may expose
    ``ep.distribution``).  The name is returned exactly as recorded in
    the distribution metadata; callers compare it verbatim.
    """
    dist = getattr(ep, 'dist', None)
    if dist is None:
        dist = getattr(ep, 'distribution', None)
    if dist is None:
        return None
    dist_metadata = getattr(dist, 'metadata', None)
    if dist_metadata is not None:
        if hasattr(dist_metadata, 'get'):
            name = dist_metadata.get('Name')
        else:
            name = dist_metadata['Name']
        if isinstance(name, str) and name:
            return name
    name = getattr(dist, 'name', None)
    return name if isinstance(name, str) and name else None


def _required_string(item: dict[str, typing.Any], key: str, index: int) -> str:
    value = item.get(key)
    if not isinstance(value, str) or value == '':
        raise errors.BackendPolicyError(
            f"policy manifest entry #{index} field {key!r} must be a non-empty string"
        )
    return value


def _read_manifest(path: StrPath) -> list[dict[str, typing.Any]]:
    """
    Read and structurally validate the manifest without resolving any
    entry points or classes.
    """
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            text = handle.read()
    except (OSError, UnicodeError) as exc:
        raise errors.BackendPolicyError(
            f"cannot read backend policy manifest {os.fspath(path)!r}: {exc}"
        ) from exc

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise errors.BackendPolicyError(
            f"backend policy manifest {os.fspath(path)!r} is not valid "
            f"UTF-8 JSON: {exc}"
        ) from exc

    if not isinstance(data, list):
        raise errors.BackendPolicyError(
            "backend policy manifest must be a JSON array of entries"
        )

    items: list[dict[str, typing.Any]] = []
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise errors.BackendPolicyError(
                f"backend policy manifest entry #{index} must be a JSON object"
            )
        distribution = _required_string(item, 'distribution', index)
        entry_point = _required_string(item, 'entry_point', index)

        raw_classes = item.get('classes')
        if not isinstance(raw_classes, list) or not raw_classes:
            raise errors.BackendPolicyError(
                f"backend policy manifest entry #{index} ({entry_point!r}) "
                "has no non-empty 'classes' array"
            )

        class_names: list[str] = []
        for class_index, name in enumerate(raw_classes):
            if not isinstance(name, str) or name == '':
                raise errors.BackendPolicyError(
                    f"backend policy entry #{index} class #{class_index} "
                    "must be a non-empty string"
                )
            module_name, separator, class_name = name.rpartition('.')
            if not separator or not module_name or not class_name:
                raise errors.BackendPolicyError(
                    f"policy class {name!r} must carry its module path, "
                    "e.g. 'package.module.BackendClass'"
                )
            class_names.append(name)

        items.append(
            dict(
                distribution=distribution,
                entry_point=entry_point,
                classes=class_names,
            )
        )
    return items


def _config_default_keyring() -> str | None:
    """
    Return the ``default-keyring`` value from keyringrc.cfg, if any.

    Unlike :func:`keyring.core.load_config`, this never honours the
    ``keyring-path`` option: a policy forbids adding search paths.
    The config path is resolved through ``keyring.core._config_path`` so
    test fixtures that redirect it keep working.
    """
    from . import core

    path = core._config_path()
    try:
        if not path.exists():
            return None
    except OSError:
        return None

    config = configparser.RawConfigParser()
    try:
        config.read(path, encoding='utf-8')
    except (configparser.Error, OSError, UnicodeError):
        return None

    if not config.has_section('backend'):
        return None
    try:
        return config.get('backend', 'default-keyring').strip()
    except configparser.NoOptionError:
        return None


def _match_entry_point(
    distribution: str,
    entry_name: str,
    entry_points: list[typing.Any],
) -> typing.Any:
    """Find the unique entry point matching distribution and name verbatim."""
    matches = [
        ep
        for ep in entry_points
        if _distribution_name(ep) == distribution and ep.name == entry_name
    ]
    if not matches:
        raise errors.BackendPolicyError(
            f"no {_POLICY_GROUP} entry point named {entry_name!r} from "
            f"distribution {distribution!r} is installed"
        )
    if len(matches) > 1:
        raise errors.BackendPolicyError(
            f"{_POLICY_GROUP} entry point {entry_name!r} from "
            f"distribution {distribution!r} is not unique "
            f"({len(matches)} matching entry points)"
        )
    return matches[0]


def _load_entry_point(ep: typing.Any, distribution: str, entry_name: str) -> str:
    """
    Load the matched entry point and run its optional initializer.

    Returns the module name the entry point targets.  Only this entry is
    loaded; the rest of the group is never touched.
    """
    try:
        loaded = ep.load()
        if callable(loaded):
            loaded()
    except errors.BackendPolicyError:
        raise
    except Exception as exc:
        raise errors.BackendPolicyError(
            f"failed to load or initialize entry point {entry_name!r} "
            f"from distribution {distribution!r}: {exc}"
        ) from exc

    try:
        module_name = ep.module
    except Exception as exc:
        raise errors.BackendPolicyError(
            f"entry point {entry_name!r} has an unresolvable target: {exc}"
        ) from exc

    try:
        importlib.import_module(module_name)
    except Exception as exc:
        raise errors.BackendPolicyError(
            f"entry point {entry_name!r} module {module_name!r} could "
            f"not be imported: {exc}"
        ) from exc
    return module_name


def _resolve_entry_classes(
    module_name: str,
    class_names: list[str],
    entry_name: str,
    distribution: str,
) -> list[type[KeyringBackend]]:
    """Resolve the listed FQNs against the entry module's exports."""
    entry_module = importlib.import_module(module_name)
    resolved: list[type[KeyringBackend]] = []
    for fqn in class_names:
        module_part, _, class_part = fqn.rpartition('.')
        if module_part != module_name:
            raise errors.BackendPolicyError(
                f"listed class {fqn!r} is not exported by the entry "
                f"point module {module_name!r} "
                f"(entry {entry_name!r} of distribution {distribution!r})"
            )
        try:
            cls = getattr(entry_module, class_part)
        except AttributeError as exc:
            raise errors.BackendPolicyError(
                f"listed class {fqn!r} is missing from entry module {module_name!r}"
            ) from exc
        if not inspect.isclass(cls) or not issubclass(cls, backend.KeyringBackend):
            raise errors.BackendPolicyError(
                f"listed class {fqn!r} is not a KeyringBackend subclass"
            )
        resolved.append(cls)
    return resolved


class _Grant:
    """One resolved manifest item: a matched entry and its classes."""

    def __init__(
        self,
        distribution: str,
        entry_name: str,
        ep: typing.Any,
        module_name: str,
        classes: list[type[KeyringBackend]],
        class_names: list[str],
    ) -> None:
        self.distribution = distribution
        self.entry_name = entry_name
        self.ep = ep
        self.module_name = module_name
        self.classes = classes
        self.class_names = class_names


class PolicyChainer(ChainerBackend):
    """
    A ``ChainerBackend`` restricted to the members of one policy scope.

    The member tuple is captured when the chainer is created.  The
    inherited operation methods iterate ``self.backends``, which is
    overridden here to return that fixed tuple; consequently a chainer
    carried out of its scope still only consults the backends that were
    permitted when the scope was active.
    """

    def __init__(self, members: list[KeyringBackend]) -> None:
        super().__init__()
        self._policy_members = tuple(members)

    @property
    def backends(self) -> list[KeyringBackend]:
        return list(self._policy_members)

    @property
    def priority(self) -> float:
        return 10 if len(self._policy_members) > 1 else fail.Keyring.priority - 1

    def __str__(self) -> str:
        cls = type(self)
        return (
            f"{cls.__module__}.{cls.__name__} "
            f"(policy-restricted chain, priority: {self.priority:g})"
        )


class Policy:
    """
    A resolved backend policy scope.

    Instances are created by :func:`backend_policy` and pushed onto the
    current thread's stack for the duration of the ``with`` block.
    """

    def __init__(self, path: StrPath) -> None:
        self.path: str = os.fspath(path)
        self.grants: list[_Grant] = []
        #: Fully-qualified class name -> resolved backend class.
        self.fqn_to_class: dict[str, type[KeyringBackend]] = {}
        #: All permitted classes in manifest order, de-duplicated.
        self.classes: list[type[KeyringBackend]] = []
        #: Per-scope backend instances; instances are never shared
        #: between scopes.
        self._instances: dict[type[KeyringBackend], KeyringBackend] = {}
        self._lock = threading.RLock()
        self._active: KeyringBackend | None = None
        #: Class FQN pinned by the CLI ``-b`` option, if any.
        self._cli_override: str | None = None

    # -- resolution -------------------------------------------------

    def open(self) -> None:
        """Read, validate and resolve the manifest (called on enter)."""
        items = _read_manifest(self.path)

        seen_entries: set[tuple[str, str]] = set()
        seen_class_names: set[str] = set()
        for item in items:
            entry_key = (item['distribution'], item['entry_point'])
            if entry_key in seen_entries:
                raise errors.BackendPolicyError(
                    f"duplicate policy entry for distribution "
                    f"{item['distribution']!r} and entry point "
                    f"{item['entry_point']!r}"
                )
            seen_entries.add(entry_key)
            for class_name in item['classes']:
                if class_name in seen_class_names:
                    raise errors.BackendPolicyError(
                        f"class {class_name!r} is listed more than once "
                        "in the backend policy manifest"
                    )
                seen_class_names.add(class_name)

        try:
            entry_points = list(metadata.entry_points(group=_POLICY_GROUP))
        except Exception as exc:  # pragma: no cover - metadata failure
            raise errors.BackendPolicyError(
                f"failed to enumerate {_POLICY_GROUP} entry points: {exc}"
            ) from exc

        seen_class_objects: set[type[KeyringBackend]] = set()
        for item in items:
            grant = self._resolve_grant(item, entry_points)
            self.grants.append(grant)
            for fqn, cls in zip(grant.class_names, grant.classes):
                if cls in seen_class_objects:
                    raise errors.BackendPolicyError(
                        f"backend class {cls.__module__}.{cls.__name__} "
                        "is granted by more than one manifest class entry"
                    )
                seen_class_objects.add(cls)
                self.fqn_to_class[fqn] = cls
                if cls not in self.classes:
                    self.classes.append(cls)

    def _resolve_grant(
        self,
        item: dict[str, typing.Any],
        entry_points: list[typing.Any],
    ) -> _Grant:
        distribution = item['distribution']
        entry_name = item['entry_point']
        class_names: list[str] = item['classes']

        ep = _match_entry_point(distribution, entry_name, entry_points)
        module_name = _load_entry_point(ep, distribution, entry_name)
        resolved_classes = _resolve_entry_classes(
            module_name, class_names, entry_name, distribution
        )

        return _Grant(
            distribution=distribution,
            entry_name=entry_name,
            ep=ep,
            module_name=module_name,
            classes=resolved_classes,
            class_names=list(class_names),
        )

    # -- backend selection ------------------------------------------

    def select_named_backend(self, name: str) -> None:
        """Pin the scope to a listed class FQN (the CLI ``-b`` option)."""
        if name not in self.fqn_to_class:
            raise errors.BackendPolicyError(
                f"backend {name!r} is not permitted by policy manifest {self.path!r}"
            )
        with self._lock:
            self._cli_override = name
            self._active = None

    def _configured_name(self) -> str | None:
        env_name = os.environ.get('PYTHON_KEYRING_BACKEND')
        if env_name is not None:
            return env_name
        return _config_default_keyring()

    @staticmethod
    def _is_viable(cls: type[KeyringBackend]) -> bool:
        """Mirror ``KeyringBackend.viable``: priority must not raise."""
        try:
            cls.priority  # noqa: B018
        except Exception:
            return False
        return True

    def _instantiate(self, cls: type[KeyringBackend]) -> KeyringBackend:
        """Return the scope-cached instance of ``cls`` (at most one)."""
        with self._lock:
            instance = self._instances.get(cls)
            if instance is None:
                try:
                    instance = cls()
                except errors.BackendPolicyError:
                    raise
                except Exception as exc:
                    raise errors.BackendPolicyError(
                        f"failed to initialize permitted backend "
                        f"{cls.__module__}.{cls.__name__}: {exc}"
                    ) from exc
                self._instances[cls] = instance
            return instance

    def _explicit_backend(self, fqn: str) -> KeyringBackend:
        cls = self.fqn_to_class[fqn]
        try:
            cls.priority  # noqa: B018 - viability check, like load_keyring
        except Exception as exc:
            raise errors.BackendPolicyError(
                f"permitted backend {fqn!r} is not available: {exc}"
            ) from exc
        return self._instantiate(cls)

    def chain_members(self) -> list[KeyringBackend]:
        """
        Return the permitted, viable leaf backends ordered by their
        original priority (highest first), as the Chainer would.
        """
        members: list[KeyringBackend] = []
        for cls in self.classes:
            # The scope always provides its own restricted chainer; a
            # granted ChainerBackend would otherwise discover backends
            # outside the manifest through the global registry.
            if issubclass(cls, ChainerBackend):
                continue
            if not self._is_viable(cls):
                continue
            member = self._instantiate(cls)
            try:
                if member.priority <= 0:
                    # Match ChainerBackend.allow: degenerate backends
                    # (priority 0 or lower) are not chain members.
                    continue
            except Exception:
                continue
            members.append(member)
        members.sort(key=backend.by_priority, reverse=True)
        return members

    def list_backends(self) -> list[KeyringBackend]:
        """
        Return every permitted concrete backend that is currently
        viable, ordered by priority descending, for ``--list-backends``.

        Unlike :meth:`chain_members` this includes any granted
        ChainerBackend class: listing reports the concrete backends the
        manifest admits, while routing always builds the scope's own
        restricted chain from leaf backends.
        """
        listed: list[KeyringBackend] = []
        for cls in self.classes:
            if not self._is_viable(cls):
                continue
            listed.append(self._instantiate(cls))
        listed.sort(key=backend.by_priority, reverse=True)
        return listed

    def active_backend(self) -> KeyringBackend:
        """
        Return the backend that module-level keyring operations use in
        this scope.

        Precedence mirrors ``keyring.core._detect_backend``:
        the CLI ``-b`` pin wins, then ``PYTHON_KEYRING_BACKEND``, then
        the config file; the named class must be one of the manifest
        classes.  Without an explicit name, a restricted
        :class:`PolicyChainer` over the permitted viable backends is
        used.  Raises :class:`keyring.errors.BackendPolicyError` when no
        permitted backend is available.
        """
        with self._lock:
            if self._active is not None:
                return self._active

            if self._cli_override is not None:
                self._active = self._explicit_backend(self._cli_override)
                return self._active

            configured = self._configured_name()
            if configured is not None:
                if configured not in self.fqn_to_class:
                    raise errors.BackendPolicyError(
                        "configured backend "
                        f"{configured!r} is not permitted by policy "
                        f"manifest {self.path!r}"
                    )
                self._active = self._explicit_backend(configured)
                return self._active

            members = self.chain_members()
            if not members:
                raise errors.BackendPolicyError(
                    "no permitted and available keyring backend in policy "
                    f"manifest {self.path!r}"
                )
            self._active = PolicyChainer(members)
            return self._active


@contextlib.contextmanager
def backend_policy(path: StrPath) -> typing.Iterator[Policy]:
    """
    Enter a backend policy scope described by the UTF-8 JSON manifest at
    *path*.

    The manifest is read and resolved on entry.  Inside the block all
    keyring credential operations and automatic backend selection are
    restricted to the granted entries and classes.  Scopes are
    thread-local and nest innermost-first; leaving the block (normally
    or via an exception) restores the enclosing scope.

    All manifest, loading and policy-routing failures raise
    :class:`keyring.errors.BackendPolicyError`.

    >>> import json, tempfile, pathlib
    >>> with tempfile.TemporaryDirectory() as tmp:
    ...     manifest = pathlib.Path(tmp) / 'policy.json'
    ...     with manifest.open('w', encoding='utf-8') as handle:
    ...         json.dump([], handle)
    ...     with backend_policy(manifest) as policy:
    ...         policy.grants
    []
    """
    policy = Policy(path)
    policy.open()
    stack = _stack()
    stack.append(policy)
    try:
        yield policy
    finally:
        stack.pop()
