"""
Core API functions and initialization routines.
"""

from __future__ import annotations

import configparser
import logging
import os
import sys
import typing

from . import backend, credentials, errors, migration, policy
from .backends import fail
from .util import platform_ as platform

LimitCallable = typing.Callable[[backend.KeyringBackend], bool]

log = logging.getLogger(__name__)

_keyring_backend = None


def set_keyring(keyring: backend.KeyringBackend) -> None:
    """Set current keyring backend."""
    if policy.active_policy() is not None:
        raise errors.BackendPolicyError(
            "set_keyring() is not allowed inside a backend policy scope; "
            "the policy manifest controls backend selection"
        )
    global _keyring_backend
    if not isinstance(keyring, backend.KeyringBackend):
        raise TypeError("The keyring must be an instance of KeyringBackend")
    _keyring_backend = keyring
    migration.note_backend_changed()


def get_keyring() -> backend.KeyringBackend:
    """Get current keyring backend."""
    active = policy.active_policy()
    if active is not None:
        # Policy scopes route through their own restricted selection and
        # never touch the process-global backend slot.
        return active.active_backend()
    if _keyring_backend is None:
        init_backend()
    return typing.cast(backend.KeyringBackend, _keyring_backend)


def disable() -> None:
    """
    Configure the null keyring as the default.

    >>> fs = getfixture('fs')
    >>> disable()
    >>> disable()
    Traceback (most recent call last):
    ...
    RuntimeError: Refusing to overwrite...
    """
    root = platform.config_root()
    try:
        os.makedirs(root)
    except OSError:
        pass
    filename = os.path.join(root, 'keyringrc.cfg')
    if os.path.exists(filename):
        msg = f"Refusing to overwrite {filename}"
        raise RuntimeError(msg)
    with open(filename, 'w', encoding='utf-8') as file:
        file.write('[backend]\ndefault-keyring=keyring.backends.null.Keyring')


def get_password(service_name: str, username: str) -> str | None:
    """Get password from the specified service."""
    owner = migration.routed_backend(service_name, username)
    if owner is not None:
        return owner.get_password(service_name, username)
    return get_keyring().get_password(service_name, username)


def set_password(service_name: str, username: str, password: str) -> None:
    """Set password for the user in the specified service."""
    owner = migration.routed_backend(service_name, username)
    if owner is not None:
        owner.set_password(service_name, username, password)
        return
    get_keyring().set_password(service_name, username, password)


def delete_password(service_name: str, username: str) -> None:
    """Delete the password for the user in the specified service."""
    owner = migration.routed_backend(service_name, username)
    if owner is not None:
        owner.delete_password(service_name, username)
        return
    get_keyring().delete_password(service_name, username)


def get_credential(
    service_name: str, username: str | None
) -> credentials.Credential | None:
    """Get a Credential for the specified service."""
    if username is not None:
        owner = migration.routed_backend(service_name, username)
        if owner is not None:
            password = owner.get_password(service_name, username)
            if password is None:
                return None
            return credentials.SimpleCredential(username, password)
    return get_keyring().get_credential(service_name, username)


def migrate_passwords(
    target: backend.KeyringBackend, entries: list[tuple[str, str]]
) -> None:
    """
    Migrate a batch of passwords to a new, dedicated backend.

    Copies the passwords for *entries* from the currently active
    :class:`~keyring.backends.chainer.ChainerBackend` to *target* while
    ordinary keyring operations keep working against the source chain,
    then atomically switches ownership of the whole batch: afterwards,
    the module-level entry points and any ChainerBackend instance serve
    those keys exclusively from *target*, with no fallback to the
    source chain.

    *target* must be a KeyringBackend instance dedicated to this
    migration: it must not be a ChainerBackend and must not be a member
    of the active fallback chain. *entries* must be a non-empty list of
    ``(service, username)`` tuples of two non-empty strings. An empty
    string is a valid password value and is migrated as such.

    Returns None on success. Raises ValueError if the backend or the
    entries are invalid, if entries are duplicated, or if a key was
    already migrated. Raises RuntimeError if another migration is in
    progress, if a backend operation fails while copying, or if
    :func:`set_keyring` is called before the migration completes; in
    those cases ownership of the batch is left unchanged and the call
    may be retried.

    Calling this inside a :func:`keyring.backend_policy` scope raises
    :class:`keyring.errors.BackendPolicyError`.
    """
    if policy.active_policy() is not None:
        raise errors.BackendPolicyError(
            "migrate_passwords() is not allowed inside a backend policy scope"
        )
    return migration.migrate(get_keyring(), target, entries)


def recommended(backend) -> bool:
    return backend.priority >= 1


def init_backend(limit: LimitCallable | None = None):
    """
    Load a detected backend.
    """
    set_keyring(_detect_backend(limit))


def _detect_backend(limit: LimitCallable | None = None):
    """
    Return a keyring specified in the config file or infer the best available.

    Limit, if supplied, should be a callable taking a backend and returning
    True if that backend should be included for consideration.
    """

    # save the limit for the chainer to honor
    backend._limit = limit
    return (
        load_env()
        or load_config()
        or max(
            # all keyrings passing the limit filter
            filter(limit, backend.get_all_keyring()),
            default=fail.Keyring(),
            key=backend.by_priority,
        )
    )


def _load_keyring_class(keyring_name: str) -> type[backend.KeyringBackend]:
    """
    Load the keyring class indicated by name.

    These popular names are tested to ensure their presence.

    >>> popular_names = [
    ...      'keyring.backends.Windows.WinVaultKeyring',
    ...      'keyring.backends.macOS.Keyring',
    ...      'keyring.backends.kwallet.DBusKeyring',
    ...      'keyring.backends.SecretService.Keyring',
    ...  ]
    >>> list(map(_load_keyring_class, popular_names))
    [...]
    """
    module_name, sep, class_name = keyring_name.rpartition('.')
    __import__(module_name)
    module = sys.modules[module_name]
    return getattr(module, class_name)


def load_keyring(keyring_name: str) -> backend.KeyringBackend:
    """
    Load the specified keyring by name (a fully-qualified name to the
    keyring, such as 'keyring.backends.file.PlaintextKeyring')
    """
    class_ = _load_keyring_class(keyring_name)
    # invoke the priority to ensure it is viable, or raise a RuntimeError
    class_.priority  # noqa: B018
    return class_()


def load_env() -> backend.KeyringBackend | None:
    """Load a keyring configured in the environment variable."""
    try:
        return load_keyring(os.environ['PYTHON_KEYRING_BACKEND'])
    except KeyError:
        return None


def _config_path():
    return platform.config_root() / 'keyringrc.cfg'


def _ensure_path(path):
    if not path.exists():
        raise FileNotFoundError(path)
    return path


def load_config() -> backend.KeyringBackend | None:
    """Load a keyring using the config file in the config root."""

    config = configparser.RawConfigParser()
    try:
        config.read(_ensure_path(_config_path()), encoding='utf-8')
    except FileNotFoundError:
        return None
    _load_keyring_path(config)

    # load the keyring class name, and then load this keyring
    try:
        if config.has_section("backend"):
            keyring_name = config.get("backend", "default-keyring").strip()
        else:
            return None

    except (configparser.NoOptionError, ImportError):
        logger = logging.getLogger('keyring')
        logger.warning(
            "Keyring config file contains incorrect values.\n"
            + f"Config file: {_config_path()}"
        )
        return None

    return load_keyring(keyring_name)


def _load_keyring_path(config: configparser.RawConfigParser) -> None:
    "load the keyring-path option (if present)"
    try:
        path = config.get("backend", "keyring-path").strip()
        sys.path.insert(0, os.path.expanduser(path))
    except (configparser.NoOptionError, configparser.NoSectionError):
        pass
