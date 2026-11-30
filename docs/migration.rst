Migrating passwords between backends
====================================

When an application resolves passwords through the
:class:`~keyring.backends.chainer.ChainerBackend` (the fallback chain)
and the storage backend is being replaced, it is often desirable to
move a known set of passwords to the new backend *before* cutting
over, all while the application keeps reading and writing passwords
as usual. :func:`keyring.migrate_passwords` performs such a live
migration for a batch of keys.

Basic usage
-----------

.. code-block:: python

    import keyring
    import keyring.backends.chainer
    from keyring.backends.file import PlaintextKeyring

    # the active backend must be a ChainerBackend
    assert isinstance(
        keyring.get_keyring(), keyring.backends.chainer.ChainerBackend
    )

    target = PlaintextKeyring()  # any non-chainer backend instance

    keyring.migrate_passwords(
        target,
        [
            ('my-service', 'alice'),
            ('my-service', 'bob'),
        ],
    )

    # from now on, these two keys are served exclusively from target
    assert keyring.get_password('my-service', 'alice') is not None

The call copies the current value of each ``(service, username)`` pair
from the source chain to ``target`` and then, in one atomic step,
switches ownership of the whole batch. It returns ``None`` on success.

Semantics
---------

* **Atomic switch.** All entries switch ownership at the same point in
  time. Until the switch, reads, writes, and deletes for those keys
  follow the normal ChainerBackend rules; at the switch, every key on
  the target equals the value last read from the source chain,
  including writes and deletes that happened while copying. Keys that
  no longer exist in the source chain have any stale value removed
  from the target.
* **No fallback after the switch.** Afterwards, the module-level
  entry points (:func:`keyring.get_password`,
  :func:`keyring.set_password`, :func:`keyring.delete_password`,
  :func:`keyring.get_credential`) and any ChainerBackend instance
  serve the migrated keys exclusively from the target. If the target
  has no value for a key, ``None`` is returned — the source chain is
  not consulted again. ``get_credential`` returns a credential with
  the requested username and the stored password, or ``None`` when
  the target has no value.
* **Operations during the copy.** Ordinary keyring operations are
  never blocked by a slow or stuck target: reads, writes, and deletes
  on the source chain, as well as :func:`keyring.set_keyring`, keep
  working while the copy is in progress. An operation that races the
  switch lands entirely before or entirely after it; no write is lost
  or leaked to the old backend afterwards.
* **Other keys are unaffected.** Keys that were migrated earlier keep
  their owning backend; keys that were never migrated continue to use
  the fallback chain.
* **Empty strings** are valid password values and are migrated as
  such.

Requirements and errors
-----------------------

* ``target`` must be a :class:`~keyring.backend.KeyringBackend`
  instance dedicated to the migration: it must not be a
  ChainerBackend and it must not be a member of the active fallback
  chain. The active backend must be a ChainerBackend.
* ``entries`` must be a non-empty list of ``(service, username)``
  tuples of two non-empty strings.
* :class:`ValueError` is raised for invalid backends or entries, for
  duplicate keys, and for keys that were already migrated.
* :class:`RuntimeError` is raised when another migration is already
  in progress.
* If a backend operation fails while copying, or if
  :func:`keyring.set_keyring` is called (even with the same instance)
  before the migration publishes the new ownership, the call raises
  :class:`RuntimeError` and ownership of the batch is left unchanged.
  The target may keep partially copied values; simply call
  ``migrate_passwords`` again — the retry always copies the values
  current in the source chain at that time.

Caveats
-------

* Only one migration may run at a time.
* While a migration is running, only the migration itself may use the
  target backend, and operations on the source chain must go through
  the module-level entry points or the ChainerBackend instance so the
  migration can observe them.
* Migration state is process-local: it is not shared across processes
  and does not persist across restarts.
