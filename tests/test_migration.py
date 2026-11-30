import threading
import time

import pytest

import keyring.backends.chainer
import keyring.core
import keyring.migration
from keyring import backend, errors


class DictKeyring(backend.KeyringBackend):
    """Simple in-memory backend."""

    priority = 1

    def __init__(self):
        super().__init__()
        self.storage = {}

    def get_password(self, service, username):
        return self.storage.get((service, username))

    def set_password(self, service, username, password):
        self.storage[(service, username)] = password

    def delete_password(self, service, username):
        try:
            del self.storage[(service, username)]
        except KeyError:
            raise errors.PasswordDeleteError('not found') from None


class BlockingKeyring(DictKeyring):
    """A backend whose writes block until released."""

    def __init__(self):
        super().__init__()
        self.entered = threading.Event()
        self.release = threading.Event()

    def set_password(self, service, username, password):
        self.entered.set()
        assert self.release.wait(10), 'timed out waiting for release'
        super().set_password(service, username, password)


class FailingKeyring(DictKeyring):
    """A backend whose writes fail until allowed."""

    fail = True

    def set_password(self, service, username, password):
        if self.fail:
            raise errors.PasswordSetError('boom')
        super().set_password(service, username, password)


@pytest.fixture(autouse=True)
def clean_migration_state():
    with keyring.migration._cond:
        keyring.migration._routes.clear()
        keyring.migration._active = None
    yield
    with keyring.migration._cond:
        keyring.migration._routes.clear()
        keyring.migration._active = None


@pytest.fixture
def source_backends(monkeypatch):
    rings = DictKeyring(), DictKeyring()
    monkeypatch.setattr(
        'keyring.backend.get_all_keyring', lambda: list(rings)
    )
    return rings


@pytest.fixture
def chainer(source_backends):
    previous = keyring.core._keyring_backend
    instance = keyring.backends.chainer.ChainerBackend()
    keyring.set_keyring(instance)
    yield instance
    keyring.core._keyring_backend = previous


def run_in_thread(fn):
    """Run fn in a daemon thread, capturing exceptions."""
    outcome = []

    def wrapper():
        try:
            fn()
        except Exception as exc:
            outcome.append(exc)
        else:
            outcome.append(None)

    thread = threading.Thread(target=wrapper, daemon=True)
    thread.start()
    return thread, outcome


class TestMigration:
    def test_basic_migration(self, chainer, source_backends):
        ring, _ = source_backends
        keyring.set_password('svc', 'user1', 'pw1')
        keyring.set_password('svc', 'user2', 'pw2')
        target = DictKeyring()

        result = keyring.migrate_passwords(
            target, [('svc', 'user1'), ('svc', 'user2')]
        )

        assert result is None
        assert target.get_password('svc', 'user1') == 'pw1'
        assert target.get_password('svc', 'user2') == 'pw2'
        # module entry points and the chainer instance read the target
        assert keyring.get_password('svc', 'user1') == 'pw1'
        assert chainer.get_password('svc', 'user2') == 'pw2'
        # the source chain is no longer consulted
        ring.storage.clear()
        assert keyring.get_password('svc', 'user1') == 'pw1'
        assert chainer.get_password('svc', 'user2') == 'pw2'

    def test_writes_and_deletes_after_switch_hit_target_only(
        self, chainer, source_backends
    ):
        ring, _ = source_backends
        keyring.set_password('svc', 'user', 'pw')
        target = DictKeyring()
        keyring.migrate_passwords(target, [('svc', 'user')])

        keyring.set_password('svc', 'user', 'new')
        assert target.get_password('svc', 'user') == 'new'
        assert ring.get_password('svc', 'user') == 'pw'

        chainer.delete_password('svc', 'user')
        assert target.get_password('svc', 'user') is None
        # no fallback to the source chain
        assert keyring.get_password('svc', 'user') is None
        assert chainer.get_password('svc', 'user') is None

    def test_get_credential_uses_target(self, chainer):
        keyring.set_password('svc', 'user', 'pw')
        target = DictKeyring()
        keyring.migrate_passwords(target, [('svc', 'user')])

        for getter in (keyring.get_credential, chainer.get_credential):
            cred = getter('svc', 'user')
            assert (cred.username, cred.password) == ('user', 'pw')

        target.delete_password('svc', 'user')
        assert keyring.get_credential('svc', 'user') is None
        assert chainer.get_credential('svc', 'user') is None

    def test_empty_string_is_a_password_value(self, chainer):
        keyring.set_password('svc', 'user', '')
        target = DictKeyring()
        keyring.migrate_passwords(target, [('svc', 'user')])
        assert target.get_password('svc', 'user') == ''
        assert keyring.get_password('svc', 'user') == ''
        cred = keyring.get_credential('svc', 'user')
        assert cred is not None
        assert cred.password == ''

    def test_stale_target_value_cleared(self, chainer):
        target = DictKeyring()
        target.set_password('svc', 'gone', 'stale')
        keyring.migrate_passwords(target, [('svc', 'gone')])
        assert target.get_password('svc', 'gone') is None
        assert keyring.get_password('svc', 'gone') is None

    def test_unmigrated_keys_keep_original_ownership(
        self, chainer, source_backends
    ):
        ring, _ = source_backends
        keyring.set_password('svc', 'migrated', 'pw')
        keyring.set_password('svc', 'plain', 'chain-pw')
        target = DictKeyring()
        keyring.migrate_passwords(target, [('svc', 'migrated')])

        assert keyring.get_password('svc', 'plain') == 'chain-pw'
        keyring.set_password('svc', 'plain', 'chain-new')
        assert ring.get_password('svc', 'plain') == 'chain-new'
        assert target.get_password('svc', 'plain') is None

    def test_multiple_batches_keep_their_targets(self, chainer):
        keyring.set_password('svc', 'a', 'pa')
        keyring.set_password('svc', 'b', 'pb')
        first, second = DictKeyring(), DictKeyring()
        keyring.migrate_passwords(first, [('svc', 'a')])
        keyring.migrate_passwords(second, [('svc', 'b')])

        keyring.set_password('svc', 'a', 'pa2')
        assert first.get_password('svc', 'a') == 'pa2'
        assert second.get_password('svc', 'a') is None
        assert keyring.get_password('svc', 'b') == 'pb'


class TestValidation:
    @pytest.mark.parametrize(
        'entries',
        [
            [],
            (),
            None,
            'svc',
            ['svc'],
            [('svc',)],
            [('svc', 'user', 'extra')],
            [('', 'user')],
            [('svc', '')],
            [(None, 'user')],
            [('svc', 42)],
            [['svc', 'user']],
            [('svc', 'user'), ('svc', 'user')],
        ],
    )
    def test_invalid_entries(self, chainer, entries):
        with pytest.raises(ValueError):
            keyring.migrate_passwords(DictKeyring(), entries)

    def test_target_must_be_a_backend(self, chainer):
        with pytest.raises(ValueError):
            keyring.migrate_passwords(object(), [('svc', 'user')])

    def test_target_must_not_be_a_chainer(self, chainer):
        target = keyring.backends.chainer.ChainerBackend()
        with pytest.raises(ValueError):
            keyring.migrate_passwords(target, [('svc', 'user')])

    def test_target_must_not_be_in_fallback_chain(
        self, chainer, source_backends
    ):
        ring, _ = source_backends
        with pytest.raises(ValueError):
            keyring.migrate_passwords(ring, [('svc', 'user')])

    def test_active_backend_must_be_a_chainer(self, chainer):
        keyring.set_keyring(DictKeyring())
        with pytest.raises(ValueError):
            keyring.migrate_passwords(DictKeyring(), [('svc', 'user')])

    def test_already_migrated_keys(self, chainer):
        keyring.set_password('svc', 'user', 'pw')
        keyring.migrate_passwords(DictKeyring(), [('svc', 'user')])
        with pytest.raises(ValueError):
            keyring.migrate_passwords(DictKeyring(), [('svc', 'user')])


class TestConcurrency:
    def test_concurrent_migration_rejected(self, chainer):
        keyring.set_password('svc', 'user', 'pw')
        blocker = BlockingKeyring()
        thread, outcome = run_in_thread(
            lambda: keyring.migrate_passwords(blocker, [('svc', 'user')])
        )
        try:
            assert blocker.entered.wait(5), 'migration did not reach target'
            with pytest.raises(RuntimeError, match='in progress'):
                keyring.migrate_passwords(DictKeyring(), [('other', 'o')])
        finally:
            blocker.release.set()
            thread.join(10)
        assert outcome == [None]
        assert blocker.get_password('svc', 'user') == 'pw'

    def test_source_operations_continue_while_target_stuck(
        self, chainer, source_backends
    ):
        keyring.set_password('svc', 'user1', 'pw1')
        keyring.set_password('svc', 'user2', 'pw2')
        blocker = BlockingKeyring()
        entries = [('svc', 'user1'), ('svc', 'user2')]
        thread, outcome = run_in_thread(
            lambda: keyring.migrate_passwords(blocker, entries)
        )
        try:
            assert blocker.entered.wait(5), 'migration did not reach target'
            # the target is stuck; the source chain keeps working
            keyring.set_password('svc', 'user1', 'updated')
            assert keyring.get_password('svc', 'user1') == 'updated'
            chainer.delete_password('svc', 'user2')
            assert keyring.get_password('svc', 'user2') is None
        finally:
            blocker.release.set()
            thread.join(10)
        assert outcome == [None]
        # writes and deletes after the copy started are reflected
        assert blocker.get_password('svc', 'user1') == 'updated'
        assert blocker.get_password('svc', 'user2') is None
        assert keyring.get_password('svc', 'user1') == 'updated'
        assert keyring.get_password('svc', 'user2') is None

    def test_set_keyring_aborts_migration(self, chainer, source_backends):
        ring, _ = source_backends
        keyring.set_password('svc', 'user', 'pw')
        blocker = BlockingKeyring()
        thread, outcome = run_in_thread(
            lambda: keyring.migrate_passwords(blocker, [('svc', 'user')])
        )
        try:
            assert blocker.entered.wait(5), 'migration did not reach target'
            # even setting back the same instance aborts the migration
            keyring.set_keyring(chainer)
        finally:
            blocker.release.set()
            thread.join(10)
        assert len(outcome) == 1
        assert isinstance(outcome[0], RuntimeError)
        # ownership of the batch is unchanged
        assert keyring.get_password('svc', 'user') == 'pw'
        keyring.set_password('svc', 'user', 'pw2')
        assert ring.get_password('svc', 'user') == 'pw2'

    def test_backend_error_aborts_migration(self, chainer, source_backends):
        ring, _ = source_backends
        keyring.set_password('svc', 'user', 'pw')
        with pytest.raises(RuntimeError):
            keyring.migrate_passwords(FailingKeyring(), [('svc', 'user')])
        # ownership of the batch is unchanged
        assert keyring.get_password('svc', 'user') == 'pw'
        keyring.set_password('svc', 'user', 'pw2')
        assert ring.get_password('svc', 'user') == 'pw2'

    def test_retry_uses_current_source_values(self, chainer):
        keyring.set_password('svc', 'user', 'pw1')
        target = FailingKeyring()
        with pytest.raises(RuntimeError):
            keyring.migrate_passwords(target, [('svc', 'user')])
        target.fail = False
        keyring.set_password('svc', 'user', 'pw2')
        keyring.migrate_passwords(target, [('svc', 'user')])
        assert target.get_password('svc', 'user') == 'pw2'
        assert keyring.get_password('svc', 'user') == 'pw2'

    def test_in_flight_write_completes_before_switch(self, chainer, monkeypatch):
        class SlowSource(DictKeyring):
            def __init__(self):
                super().__init__()
                self.entered = threading.Event()
                self.release = threading.Event()
                self.slow = False

            def set_password(self, service, username, password):
                if self.slow:
                    self.entered.set()
                    assert self.release.wait(10)
                super().set_password(service, username, password)

        ring = SlowSource()
        monkeypatch.setattr(
            'keyring.backend.get_all_keyring', lambda: [ring]
        )
        keyring.set_password('svc', 'user', 'old')
        ring.slow = True
        writer, writer_outcome = run_in_thread(
            lambda: keyring.set_password('svc', 'user', 'new')
        )
        assert ring.entered.wait(5), 'writer did not reach the source'
        target = DictKeyring()
        migration, migration_outcome = run_in_thread(
            lambda: keyring.migrate_passwords(target, [('svc', 'user')])
        )
        try:
            # the migration must wait for the in-flight write
            time.sleep(0.2)
            assert migration.is_alive()
            assert target.get_password('svc', 'user') is None
        finally:
            ring.release.set()
            writer.join(10)
            migration.join(10)
        assert writer_outcome == [None]
        assert migration_outcome == [None]
        # the in-flight write did not leak past the switch
        assert target.get_password('svc', 'user') == 'new'
        assert keyring.get_password('svc', 'user') == 'new'

    def test_continuous_writes_during_migration(self, chainer):
        keyring.set_password('svc', 'user', 'v0')
        stop = threading.Event()

        def writer():
            i = 0
            while not stop.is_set():
                i += 1
                keyring.set_password('svc', 'user', f'v{i}')

        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        try:
            target = DictKeyring()
            keyring.migrate_passwords(target, [('svc', 'user')])
        finally:
            stop.set()
            thread.join(10)
        keyring.set_password('svc', 'user', 'final')
        assert target.get_password('svc', 'user') == 'final'
        assert keyring.get_password('svc', 'user') == 'final'
