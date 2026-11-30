Added ``keyring.migrate_passwords`` for live migration of a batch of
passwords from the active ``ChainerBackend`` to a new, dedicated
backend. While the copy runs, ordinary keyring operations keep working
against the source chain; once every key is replicated, ownership of
the whole batch switches atomically and the migrated keys are served
exclusively from the new backend.
