"""
Live migration of passwords between keyring backends.

This module implements the machinery behind
:func:`keyring.migrate_passwords`, which moves ownership of a selected
batch of ``(service, username)`` keys from the currently active
:class:`~keyring.backends.chainer.ChainerBackend` to a new, dedicated
backend while the application keeps running.

While a migration copies the passwords, ordinary keyring operations
keep working against the source chain. Once every key is faithfully
replicated on the target, ownership of the whole batch is published
atomically: from that point on, the module-level entry points and any
:class:`~keyring.backends.chainer.ChainerBackend` instance serve those
keys exclusively from the target, with no fallback to the source chain.
"""

from __future__ import annotations

import contextlib
import threading
import typing

if typing.TYPE_CHECKING:
    from .backend import KeyringBackend
    from .backends.chainer import ChainerBackend

_Key = tuple[str, str]

_lock = threading.Lock()
_cond = threading.Condition(_lock)

# Published ownership: key -> backend that exclusively owns it.
_routes: dict[_Key, KeyringBackend] = {}

# The one migration currently in flight, if any.
_active: _Migration | None = None

# Bumped on every successful core.set_keyring call so a running
# migration can tell that the active backend was replaced underneath it.
_generation = 0

# Number of in-flight mutating operations against source chains.
_inflight_mutations = 0


def routed_backend(service: str, username: str) -> KeyringBackend | None:
    """
    Return the backend that exclusively owns the (service, username) key,
    or None if the key was never migrated and still belongs to the
    active backend.
    """
    with _lock:
        return _routes.get((service, username))


@contextlib.contextmanager
def dispatch_mutation(
    service: str, username: str
) -> typing.Iterator[KeyringBackend | None]:
    """
    Route a mutating operation for (service, username).

    Yields the owning backend if the key was migrated. Otherwise yields
    None and registers the operation as an in-flight source-chain
    mutation so a running migration observes it. The routing check and
    the registration happen atomically with respect to the publication
    of ownership, so a mutation always lands entirely before or entirely
    after the switch.
    """
    global _inflight_mutations
    key = (service, username)
    with _cond:
        owner = _routes.get(key)
        migration = None
        if owner is None:
            _inflight_mutations += 1
            migration = _active
            if migration is not None and key in migration.versions:
                migration.versions[key] += 1
                migration.inflight[key] += 1
    try:
        yield owner
    finally:
        if owner is None:
            with _cond:
                _inflight_mutations -= 1
                if migration is not None and key in migration.inflight:
                    migration.inflight[key] -= 1
                _cond.notify_all()


def note_backend_changed() -> None:
    """
    Record that the active keyring backend was replaced.

    Called by ``keyring.core.set_keyring`` after every successful call.
    """
    global _generation
    with _cond:
        _generation += 1
        _cond.notify_all()


class _Migration:
    """State for a single in-flight migration."""

    def __init__(
        self,
        source: ChainerBackend,
        target: KeyringBackend,
        keys: list[_Key],
    ) -> None:
        self.source = source
        self.target = target
        self.keys = tuple(keys)
        # Bumped as each source-chain mutation of the key begins.
        self.versions = dict.fromkeys(self.keys, 0)
        # In-flight source-chain mutations per key.
        self.inflight = dict.fromkeys(self.keys, 0)
        # Version of each key known to be reflected on the target.
        self.synced: dict[_Key, int] = {}

    def sync(self, key: _Key) -> None:
        """
        Copy one key from the source chain to the target, best effort.

        Backend reads and writes happen without holding the registry
        lock, so ordinary keyring operations are never blocked by a
        slow or stuck target.
        """
        service, username = key
        with _cond:
            # Wait for a quiet moment so the value read below cannot be
            # torn by a mutation that is still in flight.
            while self.inflight[key]:
                _cond.wait()
            version = self.versions[key]
        value = self.source.get_password(service, username)
        with _cond:
            if self.versions[key] != version:
                # Raced with a source-chain mutation; retry later.
                return
        if value is None:
            # The source chain no longer holds the key; make sure no
            # stale value survives on the target.
            if self.target.get_password(service, username) is not None:
                self.target.delete_password(service, username)
        else:
            self.target.set_password(service, username, value)
        with _cond:
            if self.versions[key] == version:
                self.synced[key] = version

    def run(self, generation: int) -> None:
        """
        Copy every key and then publish ownership of the whole batch.

        Raises RuntimeError if a backend operation fails or if the
        active keyring backend was replaced while copying.
        """
        pending = list(self.keys)
        while True:
            for key in pending:
                try:
                    self.sync(key)
                except Exception as exc:
                    msg = f"migration failed while copying {key!r}"
                    raise RuntimeError(msg) from exc
            with _cond:
                if _generation != generation:
                    msg = "the active keyring backend changed during migration"
                    raise RuntimeError(msg)
                pending = [
                    key
                    for key in self.keys
                    if self.synced.get(key) != self.versions[key]
                    or self.inflight[key]
                ]
                if not pending:
                    # Publish ownership of the whole batch at once.
                    _routes.update(dict.fromkeys(self.keys, self.target))
                    return


def _validate_entries(entries: object) -> list[_Key]:
    if not isinstance(entries, list) or not entries:
        raise ValueError(
            "entries must be a non-empty list of (service, username) tuples"
        )
    for entry in entries:
        if not (
            isinstance(entry, tuple)
            and len(entry) == 2
            and all(isinstance(part, str) and part for part in entry)
        ):
            raise ValueError(
                "each entry must be a (service, username) tuple "
                "of two non-empty strings"
            )
    keys = list(entries)
    if len(set(keys)) != len(keys):
        raise ValueError("entries must not contain duplicate keys")
    return keys


def migrate(
    source: ChainerBackend,
    target: KeyringBackend,
    entries: list[tuple[str, str]],
) -> None:
    """
    Migrate a batch of passwords from the source chain to the target.

    See keyring.migrate_passwords for the full contract.
    """
    # imported here to avoid a circular import at module load time
    from .backend import KeyringBackend
    from .backends.chainer import ChainerBackend

    keys = _validate_entries(entries)
    if not isinstance(source, ChainerBackend):
        raise ValueError(
            "migration requires the active backend to be a ChainerBackend"
        )
    if not isinstance(target, KeyringBackend):
        raise ValueError("target must be a KeyringBackend instance")
    if isinstance(target, ChainerBackend):
        raise ValueError("target must not be a ChainerBackend")
    if any(target is chained for chained in source.backends):
        raise ValueError("target must not be part of the source fallback chain")

    global _active
    with _cond:
        if _active is not None:
            raise RuntimeError("another password migration is in progress")
        migrated = [key for key in keys if key in _routes]
        if migrated:
            raise ValueError(f"these keys were already migrated: {migrated!r}")
        migration = _Migration(source, target, keys)
        _active = migration
        generation = _generation
        # Wait out source-chain mutations that started before this
        # migration and are therefore not tracked per key.
        while _inflight_mutations:
            _cond.wait()
    try:
        migration.run(generation)
    finally:
        with _cond:
            if _active is migration:
                _active = None
