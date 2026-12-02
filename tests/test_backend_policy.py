"""
Tests for the ``keyring.backend_policy`` scope and the
``keyring --backend-policy`` command-line option.

The in-memory backend fixtures follow the style of
``tests/test_migration.py`` (a dict-backed KeyringBackend), and the
config-fixture style follows ``tests/test_core.py``
(``monkeypatch keyring.core._config_path`` to a tmp file).
"""

from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import sys
import threading
import types
from unittest import mock

import pytest

import keyring
import keyring.backend
import keyring.cli
import keyring.core
import keyring.migration
import keyring.policy
from keyring import backend, errors
from keyring.compat.py312 import metadata

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# In-memory backend fixtures (same shape as tests/test_migration.py)
# ---------------------------------------------------------------------------


class MemoryRing(backend.KeyringBackend):
    """Simple dict-backed in-memory backend."""

    priority = 1

    def __init__(self):
        super().__init__()
        self.storage: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.storage.get((service, username))

    def set_password(self, service, username, password):
        self.storage[(service, username)] = password

    def delete_password(self, service, username):
        try:
            del self.storage[(service, username)]
        except KeyError:
            raise errors.PasswordDeleteError('not found') from None


class HighRing(MemoryRing):
    priority = 2


class LowRing(MemoryRing):
    priority = 1


class SharedMemoryRing(backend.KeyringBackend):
    """In-memory backend with class-level storage (survives instances)."""

    priority = 1
    storage: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.storage.get((service, username))

    def set_password(self, service, username, password):
        self.storage[(service, username)] = password

    def delete_password(self, service, username):
        try:
            del self.storage[(service, username)]
        except KeyError:
            raise errors.PasswordDeleteError('not found') from None


class NotImplementedRing(MemoryRing):
    """A backend that refuses writes/deletes (Chainer falls through)."""

    priority = 3

    def set_password(self, service, username, password):
        raise NotImplementedError

    def delete_password(self, service, username):
        raise NotImplementedError


class UnviableRing(MemoryRing):
    """A backend whose priority reports it is unavailable."""

    @backend.properties.classproperty
    def priority(cls):
        raise RuntimeError('no suitable environment')


class SneakyRing(MemoryRing):
    """A permitted-by-nobody class whose priority must never be queried."""

    priority_queried = False

    @backend.properties.classproperty
    def priority(cls):
        SneakyRing.priority_queried = True
        return 5


class NotABackend:
    pass


# ---------------------------------------------------------------------------
# Fake entry-point machinery
# ---------------------------------------------------------------------------


class FakeEntryPoint:
    """Duck-typed ``keyring.backends`` entry point for policy tests."""

    def __init__(
        self,
        name,
        *,
        dist_name='fake-dist',
        module=__name__,
        loader=None,
        load_result=None,
        load_error=None,
    ):
        self.name = name
        self.value = f'{module}:{name}'
        self.group = 'keyring.backends'
        self._module = module
        self._loader = loader
        self._load_result = (
            load_result if load_result is not None else sys.modules[__name__]
        )
        self._load_error = load_error
        self.load_calls = 0
        self.dist = types.SimpleNamespace(metadata={'Name': dist_name}, name=dist_name)

    @property
    def module(self):
        return self._module

    def load(self):
        self.load_calls += 1
        if self._load_error is not None:
            raise self._load_error
        if self._loader is not None:
            return self._loader()
        return self._load_result


@pytest.fixture
def fake_entry_points(monkeypatch):
    """
    Patch the metadata entry-point enumeration used by keyring.policy
    with a mutable list of fake entry points.
    """
    eps: list[FakeEntryPoint] = []

    def _entry_points(group=None, **kwargs):
        assert group == 'keyring.backends'
        return list(eps)

    monkeypatch.setattr(metadata, 'entry_points', _entry_points)
    return eps


def write_manifest(tmp_path, payload, name='policy.json'):
    path = tmp_path / name
    if isinstance(payload, (list, dict)):
        path.write_text(json.dumps(payload), encoding='utf-8')
    else:
        path.write_text(payload, encoding='utf-8')
    return path


def grant(
    distribution='fake-dist', entry_point='mem', classes=(f'{__name__}.MemoryRing',)
):
    return {
        'distribution': distribution,
        'entry_point': entry_point,
        'classes': list(classes),
    }


@pytest.fixture(autouse=True)
def clean_policy_and_migration_state():
    # Ensure no thread-local policy leaks between tests in this thread.
    stack = getattr(keyring.policy._local, 'stack', None)
    if stack is not None:
        stack.clear()
    with keyring.migration._cond:
        keyring.migration._routes.clear()
        keyring.migration._active = None
    SharedMemoryRing.storage.clear()
    SneakyRing.priority_queried = False
    yield
    stack = getattr(keyring.policy._local, 'stack', None)
    if stack is not None:
        stack.clear()
    with keyring.migration._cond:
        keyring.migration._routes.clear()
        keyring.migration._active = None
    SharedMemoryRing.storage.clear()
    SneakyRing.priority_queried = False


@pytest.fixture
def config_path(tmp_path, monkeypatch):
    path = tmp_path / 'keyringrc.cfg'
    monkeypatch.setattr(keyring.core, '_config_path', lambda: path)
    return path


def run_in_thread(fn):
    outcome = []

    def wrapper():
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - captured for assertions
            outcome.append(exc)
        else:
            outcome.append(None)

    thread = threading.Thread(target=wrapper, daemon=True)
    thread.start()
    return thread, outcome


# ---------------------------------------------------------------------------
# Manifest validation and policy errors
# ---------------------------------------------------------------------------


class TestManifestValidation:
    def test_empty_manifest_is_legal(self, tmp_path, fake_entry_points):
        path = write_manifest(tmp_path, [])
        with keyring.backend_policy(path) as policy:
            assert policy.grants == []
            assert keyring.policy.active_policy() is policy
        assert keyring.policy.active_policy() is None

    def test_missing_file_raises_policy_error(self, tmp_path):
        with pytest.raises(errors.BackendPolicyError):
            with keyring.backend_policy(tmp_path / 'nope.json'):
                pass

    def test_unreadable_file_raises_policy_error(self, tmp_path):
        if os.geteuid() == 0:
            pytest.skip('root bypasses file permissions')
        path = write_manifest(tmp_path, [])
        path.chmod(0o000)
        try:
            with pytest.raises(errors.BackendPolicyError):
                with keyring.backend_policy(path):
                    pass
        finally:
            path.chmod(0o644)

    @pytest.mark.parametrize(
        'payload',
        [
            '{not json',
            '{"a": 1}',
            '"a string"',
            '42',
            'null',
            '[42]',
            ['not-an-object'],
            [{}],
            [{'distribution': '', 'entry_point': 'mem', 'classes': ['x.y.C']}],
            [{'distribution': 'd', 'entry_point': '', 'classes': ['x.y.C']}],
            [{'distribution': 'd', 'entry_point': 'mem', 'classes': []}],
            [{'distribution': 'd', 'entry_point': 'mem', 'classes': ['Foo']}],
            [{'distribution': 'd', 'entry_point': 'mem', 'classes': ['.Foo']}],
            [{'distribution': 'd', 'entry_point': 'mem', 'classes': ['pkg.']}],
            [{'distribution': 'd', 'entry_point': 'mem', 'classes': [123]}],
            [{'distribution': 1, 'entry_point': 'mem', 'classes': ['x.y.C']}],
        ],
    )
    def test_malformed_manifests_raise(self, tmp_path, fake_entry_points, payload):
        path = write_manifest(tmp_path, payload)
        with pytest.raises(errors.BackendPolicyError):
            with keyring.backend_policy(path):
                pass

    def test_duplicate_entry_raises(self, tmp_path, fake_entry_points):
        item = grant(classes=[f'{__name__}.MemoryRing'])
        path = write_manifest(tmp_path, [item, dict(item)])
        with pytest.raises(errors.BackendPolicyError, match='duplicate policy entry'):
            with keyring.backend_policy(path):
                pass

    def test_duplicate_class_within_item_raises(self, tmp_path, fake_entry_points):
        fqn = f'{__name__}.MemoryRing'
        path = write_manifest(tmp_path, [grant(classes=[fqn, fqn])])
        with pytest.raises(errors.BackendPolicyError, match='listed more than once'):
            with keyring.backend_policy(path):
                pass

    def test_duplicate_class_across_items_raises(self, tmp_path, fake_entry_points):
        fqn = f'{__name__}.MemoryRing'
        path = write_manifest(
            tmp_path,
            [
                grant(entry_point='mem1', classes=[fqn]),
                grant(entry_point='mem2', classes=[f'{__name__}.HighRing']),
            ],
        )
        fake_entry_points.extend([
            FakeEntryPoint('mem1'),
            FakeEntryPoint('mem2'),
        ])
        # Same FQN string repeated -> duplicate class error before matching.
        path.write_text(
            json.dumps([
                grant(entry_point='mem1', classes=[fqn]),
                grant(entry_point='mem2', classes=[fqn]),
            ]),
            encoding='utf-8',
        )
        with pytest.raises(errors.BackendPolicyError, match='listed more than once'):
            with keyring.backend_policy(path):
                pass

    def test_entry_missing_raises(self, tmp_path, fake_entry_points):
        path = write_manifest(tmp_path, [grant(entry_point='ghost')])
        with pytest.raises(errors.BackendPolicyError, match='no keyring.backends'):
            with keyring.backend_policy(path):
                pass

    def test_entry_not_unique_raises(self, tmp_path, fake_entry_points):
        fake_entry_points.extend([
            FakeEntryPoint('mem', dist_name='fake-dist'),
            FakeEntryPoint('mem', dist_name='fake-dist'),
        ])
        path = write_manifest(tmp_path, [grant()])
        with pytest.raises(errors.BackendPolicyError, match='not unique'):
            with keyring.backend_policy(path):
                pass

    def test_distribution_and_name_matched_verbatim(self, tmp_path, fake_entry_points):
        # Case-sensitive, exact match against metadata Name.
        fake_entry_points.append(FakeEntryPoint('mem', dist_name='Fake-Dist'))
        path = write_manifest(tmp_path, [grant(distribution='fake-dist')])
        with pytest.raises(errors.BackendPolicyError, match='no keyring.backends'):
            with keyring.backend_policy(path):
                pass

        path = write_manifest(
            tmp_path, [grant(distribution='Fake-Dist')], name='p2.json'
        )
        with keyring.backend_policy(path) as policy:
            assert len(policy.grants) == 1

    def test_entry_load_failure_raises(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem', load_error=ImportError('boom')))
        path = write_manifest(tmp_path, [grant()])
        with pytest.raises(errors.BackendPolicyError, match='failed to load'):
            with keyring.backend_policy(path):
                pass

    def test_entry_init_failure_raises(self, tmp_path, fake_entry_points):
        def bad_init():
            raise RuntimeError('init exploded')

        fake_entry_points.append(
            FakeEntryPoint('mem', loader=bad_init, load_result=bad_init)
        )
        path = write_manifest(tmp_path, [grant()])
        with pytest.raises(
            errors.BackendPolicyError, match='failed to load or initialize'
        ):
            with keyring.backend_policy(path):
                pass

    def test_missing_listed_class_raises(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant(classes=[f'{__name__}.DoesNotExist'])])
        with pytest.raises(
            errors.BackendPolicyError, match='missing from entry module'
        ):
            with keyring.backend_policy(path):
                pass

    def test_class_from_other_module_rejected(self, tmp_path, fake_entry_points):
        # The entry module is the test module; a class FQN pointing at
        # keyring.backends.null is not exported by it.
        fake_entry_points.append(FakeEntryPoint('mem', module=__name__))
        path = write_manifest(
            tmp_path, [grant(classes=['keyring.backends.null.Keyring'])]
        )
        with pytest.raises(
            errors.BackendPolicyError, match='not exported by the entry'
        ):
            with keyring.backend_policy(path):
                pass

    def test_listed_non_backend_class_rejected(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant(classes=[f'{__name__}.NotABackend'])])
        with pytest.raises(errors.BackendPolicyError, match='KeyringBackend subclass'):
            with keyring.backend_policy(path):
                pass


# ---------------------------------------------------------------------------
# Loading isolation and class selection
# ---------------------------------------------------------------------------


class TestLoadingAndSelection:
    def test_only_matching_entry_is_loaded(self, tmp_path, fake_entry_points):
        matching = FakeEntryPoint('mem')
        other = FakeEntryPoint('other')
        fake_entry_points.extend([matching, other])
        path = write_manifest(tmp_path, [grant()])

        with mock.patch('keyring.backend._load_plugins') as load_all:
            with keyring.backend_policy(path):
                pass
        assert matching.load_calls == 1
        assert other.load_calls == 0
        load_all.assert_not_called()

    def test_entry_initializer_runs_once_per_scope(self, tmp_path, fake_entry_points):
        calls = []

        def initialize():
            calls.append(1)

        ep = FakeEntryPoint('mem', loader=initialize, load_result=initialize)
        fake_entry_points.append(ep)
        path = write_manifest(tmp_path, [grant()])

        with keyring.backend_policy(path):
            with keyring.backend_policy(path):
                pass
        # Each scope resolves its own grant/initializer once; the nested
        # scope is a separate policy reading the same manifest.
        assert len(calls) == 2
        assert ep.load_calls == 2

    def test_file_changes_after_entry_are_ignored(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant(classes=[f'{__name__}.MemoryRing'])])
        with keyring.backend_policy(path) as policy:
            path.write_text('[]', encoding='utf-8')
            assert [c.__name__ for c in policy.classes] == ['MemoryRing']
            assert len(policy.chain_members()) == 1
        # A fresh scope reads the new content.
        with keyring.backend_policy(path) as policy:
            assert policy.classes == []

    def test_other_registered_classes_are_never_queried(
        self, tmp_path, fake_entry_points
    ):
        # SneakyRing is already registered through the backend metaclass.
        assert SneakyRing in keyring.backend.KeyringBackend._classes
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant(classes=[f'{__name__}.MemoryRing'])])
        with keyring.backend_policy(path) as policy:
            assert policy.list_backends()
            keyring.get_password('svc', 'user')  # no value -> chain runs
        assert SneakyRing.priority_queried is False

    def test_only_listed_class_is_selected(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(
            tmp_path,
            [grant(classes=[f'{__name__}.MemoryRing', f'{__name__}.HighRing'])],
        )
        with keyring.backend_policy(path) as policy:
            assert {c.__name__ for c in policy.classes} == {
                'MemoryRing',
                'HighRing',
            }
            members = policy.chain_members()
            assert [type(m).__name__ for m in members] == ['HighRing', 'MemoryRing']

    def test_real_entrypoint_objects_with_distribution(
        self, tmp_path, fake_entry_points
    ):
        # Use genuine importlib.metadata EntryPoint objects (the shape a
        # test plugin fixture or an installed distribution produces),
        # with the owning distribution attached via EntryPoint._for.
        ep = metadata.EntryPoint(
            name='mem',
            value=f'{__name__}:MemoryRing',
            group='keyring.backends',
        )
        ep._for(
            types.SimpleNamespace(
                metadata={'Name': 'real-ep-dist'}, name='real-ep-dist'
            )
        )
        fake_entry_points.append(ep)
        path = write_manifest(
            tmp_path,
            [grant(distribution='real-ep-dist', classes=[f'{__name__}.MemoryRing'])],
        )
        with keyring.backend_policy(path) as policy:
            assert policy.fqn_to_class[f'{__name__}.MemoryRing'] is MemoryRing
            chainer = keyring.get_keyring()
            assert isinstance(chainer, keyring.backends.chainer.ChainerBackend)
            keyring.set_password('svc', 'real', 'pw')
            assert keyring.get_password('svc', 'real') == 'pw'


# ---------------------------------------------------------------------------
# Routing, priority and Chainer behavior
# ---------------------------------------------------------------------------


class TestRouting:
    def test_set_get_delete_and_credential(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant()])
        with keyring.backend_policy(path):
            assert keyring.get_password('svc', 'alice') is None
            keyring.set_password('svc', 'alice', 'pw')
            assert keyring.get_password('svc', 'alice') == 'pw'
            cred = keyring.get_credential('svc', 'alice')
            assert (cred.username, cred.password) == ('alice', 'pw')
            keyring.delete_password('svc', 'alice')
            assert keyring.get_password('svc', 'alice') is None
            assert keyring.get_credential('svc', 'alice') is None

    def test_priority_order_and_fallback(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(
            tmp_path,
            [grant(classes=[f'{__name__}.LowRing', f'{__name__}.HighRing'])],
        )
        with keyring.backend_policy(path):
            chainer = keyring.get_keyring()
            assert isinstance(chainer, keyring.backends.chainer.ChainerBackend)
            high, low = chainer.backends
            assert isinstance(high, HighRing)
            assert isinstance(low, LowRing)

            # Writes land in the highest-priority viable member.
            keyring.set_password('svc', 'u', 'v')
            assert high.storage[('svc', 'u')] == 'v'
            assert ('svc', 'u') not in low.storage

            # Reads fall back to lower members when the high one misses.
            high.storage.clear()
            low.storage[('svc', 'u')] = 'low-value'
            assert keyring.get_password('svc', 'u') == 'low-value'

    def test_write_falls_through_not_implemented(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(
            tmp_path,
            [
                grant(
                    classes=[
                        f'{__name__}.NotImplementedRing',
                        f'{__name__}.MemoryRing',
                    ]
                )
            ],
        )
        with keyring.backend_policy(path):
            # NotImplementedRing has priority 3 and refuses; the chain
            # must fall through to MemoryRing (priority 1).
            keyring.set_password('svc', 'u', 'pw')
            chainer = keyring.get_keyring()
            _, memory = chainer.backends
            assert memory.get_password('svc', 'u') == 'pw'
            keyring.delete_password('svc', 'u')
            assert memory.get_password('svc', 'u') is None

    def test_empty_manifest_operations_raise_policy_error(
        self, tmp_path, fake_entry_points
    ):
        path = write_manifest(tmp_path, [])
        with keyring.backend_policy(path):
            for call in (
                lambda: keyring.get_password('s', 'u'),
                lambda: keyring.set_password('s', 'u', 'p'),
                lambda: keyring.delete_password('s', 'u'),
                lambda: keyring.get_credential('s', 'u'),
            ):
                with pytest.raises(errors.BackendPolicyError):
                    call()

    def test_no_viable_backend_operations_raise(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant(classes=[f'{__name__}.UnviableRing'])])
        with keyring.backend_policy(path) as policy:
            assert policy.list_backends() == []
            with pytest.raises(errors.BackendPolicyError):
                keyring.get_password('s', 'u')

    def test_set_keyring_inside_scope_rejected(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        sentinel = MemoryRing()
        keyring.core._keyring_backend = sentinel
        path = write_manifest(tmp_path, [grant()])
        try:
            with keyring.backend_policy(path):
                with pytest.raises(errors.BackendPolicyError):
                    keyring.set_keyring(MemoryRing())
            # The global slot is untouched.
            assert keyring.core._keyring_backend is sentinel
        finally:
            keyring.core._keyring_backend = None

    def test_migrate_passwords_inside_scope_rejected(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant()])
        with keyring.backend_policy(path):
            with pytest.raises(errors.BackendPolicyError):
                keyring.migrate_passwords(MemoryRing(), [('s', 'u')])
        assert keyring.migration._active is None


class TestConfigurationOverrides:
    def test_env_noncompliant_class_rejected_before_import(
        self, tmp_path, fake_entry_points, monkeypatch
    ):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant(classes=[f'{__name__}.MemoryRing'])])
        monkeypatch.setenv('PYTHON_KEYRING_BACKEND', f'{__name__}.HighRing')
        with mock.patch(
            'keyring.core.load_keyring', side_effect=AssertionError('imported!')
        ):
            with keyring.backend_policy(path):
                with pytest.raises(errors.BackendPolicyError, match='not permitted'):
                    keyring.get_password('s', 'u')

    def test_env_compliant_class_used_directly(
        self, tmp_path, fake_entry_points, monkeypatch
    ):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant(classes=[f'{__name__}.MemoryRing'])])
        monkeypatch.setenv('PYTHON_KEYRING_BACKEND', f'{__name__}.MemoryRing')
        with keyring.backend_policy(path) as policy:
            backend = keyring.get_keyring()
            assert isinstance(backend, MemoryRing)
            assert not isinstance(backend, keyring.backends.chainer.ChainerBackend)
            backend.set_password('s', 'u', 'env-pw')
            assert keyring.get_password('s', 'u') == 'env-pw'
            assert policy._instances[MemoryRing] is backend

    def test_config_noncompliant_class_rejected(
        self, tmp_path, fake_entry_points, config_path
    ):
        fake_entry_points.append(FakeEntryPoint('mem'))
        config_path.write_text(
            '[backend]\n'
            'keyring-path = /nonexistent/policy/path\n'
            f'default-keyring = {__name__}.HighRing\n',
            encoding='utf-8',
        )
        path = write_manifest(tmp_path, [grant(classes=[f'{__name__}.MemoryRing'])])
        with keyring.backend_policy(path):
            with pytest.raises(errors.BackendPolicyError, match='not permitted'):
                keyring.get_password('s', 'u')
        # keyring-path must never be added to sys.path.
        assert '/nonexistent/policy/path' not in sys.path

    def test_config_compliant_class_used(
        self, tmp_path, fake_entry_points, config_path
    ):
        fake_entry_points.append(FakeEntryPoint('mem'))
        config_path.write_text(
            f'[backend]\ndefault-keyring = {__name__}.SharedMemoryRing\n',
            encoding='utf-8',
        )
        path = write_manifest(
            tmp_path, [grant(classes=[f'{__name__}.SharedMemoryRing'])]
        )
        with keyring.backend_policy(path):
            backend = keyring.get_keyring()
            assert isinstance(backend, SharedMemoryRing)
            keyring.set_password('svc', 'u', 'cfg-pw')
            assert keyring.get_password('svc', 'u') == 'cfg-pw'


class TestMigrationRouting:
    @pytest.fixture
    def chainer_with_rings(self, monkeypatch):
        ring_a, ring_b = MemoryRing(), MemoryRing()
        monkeypatch.setattr('keyring.backend.get_all_keyring', lambda: [ring_a, ring_b])
        previous = keyring.core._keyring_backend
        chainer = keyring.backends.chainer.ChainerBackend()
        keyring.set_keyring(chainer)
        yield chainer, ring_a, ring_b
        keyring.core._keyring_backend = previous

    def test_migrated_keys_still_route_inside_policy(
        self, tmp_path, fake_entry_points, chainer_with_rings
    ):
        chainer, ring_a, ring_b = chainer_with_rings
        keyring.set_password('svc', 'migrated', 'old-pw')
        target = MemoryRing()
        keyring.migrate_passwords(target, [('svc', 'migrated')])

        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant(classes=[f'{__name__}.HighRing'])])
        with keyring.backend_policy(path) as policy:
            # Migrated key keeps owning target, even though the policy
            # grants a completely different backend.
            assert keyring.get_password('svc', 'migrated') == 'old-pw'
            keyring.set_password('svc', 'migrated', 'new-pw')
            assert target.get_password('svc', 'migrated') == 'new-pw'
            assert keyring.get_credential('svc', 'migrated').password == 'new-pw'
            keyring.delete_password('svc', 'migrated')
            assert target.get_password('svc', 'migrated') is None
            # Unmigrated keys follow the policy chain, not the outside
            # source chain used by the migration setup.
            keyring.set_password('svc', 'plain', 'policy-pw')
            high = policy.chain_members()[0]
            assert isinstance(high, HighRing)
            assert high.get_password('svc', 'plain') == 'policy-pw'
            assert keyring.get_password('svc', 'plain') == 'policy-pw'
            # The pre-scope source rings never received the in-scope write.
            assert ring_a.get_password('svc', 'plain') is None
            assert ring_b.get_password('svc', 'plain') is None


# ---------------------------------------------------------------------------
# Nesting, threads and instance scope
# ---------------------------------------------------------------------------


class TestScopeLifecycle:
    def test_nesting_innermost_wins_and_restores(self, tmp_path, fake_entry_points):
        fake_entry_points.extend([FakeEntryPoint('outer'), FakeEntryPoint('inner')])
        outer = write_manifest(
            tmp_path,
            [grant(entry_point='outer', classes=[f'{__name__}.LowRing'])],
            name='outer.json',
        )
        inner = write_manifest(
            tmp_path,
            [grant(entry_point='inner', classes=[f'{__name__}.HighRing'])],
            name='inner.json',
        )
        assert keyring.policy.active_policy() is None
        with keyring.backend_policy(outer) as outer_policy:
            assert keyring.policy.active_policy() is outer_policy
            assert type(keyring.get_keyring().backends[0]).__name__ == 'LowRing'
            with keyring.backend_policy(inner) as inner_policy:
                assert keyring.policy.active_policy() is inner_policy
                assert type(keyring.get_keyring().backends[0]).__name__ == 'HighRing'
            assert keyring.policy.active_policy() is outer_policy
            assert type(keyring.get_keyring().backends[0]).__name__ == 'LowRing'
        assert keyring.policy.active_policy() is None

    def test_nesting_exception_restores_outer(self, tmp_path, fake_entry_points):
        fake_entry_points.extend([FakeEntryPoint('outer'), FakeEntryPoint('inner')])
        outer = write_manifest(
            tmp_path,
            [grant(entry_point='outer', classes=[f'{__name__}.LowRing'])],
            name='outer.json',
        )
        inner = write_manifest(
            tmp_path,
            [grant(entry_point='inner', classes=[f'{__name__}.HighRing'])],
            name='inner.json',
        )
        with keyring.backend_policy(outer) as outer_policy:
            with pytest.raises(RuntimeError, match='boom'):
                with keyring.backend_policy(inner):
                    raise RuntimeError('boom')
            assert keyring.policy.active_policy() is outer_policy
        assert keyring.policy.active_policy() is None

    def test_thread_scopes_are_independent(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path_a = write_manifest(
            tmp_path, [grant(classes=[f'{__name__}.LowRing'])], name='a.json'
        )
        path_b = write_manifest(
            tmp_path, [grant(classes=[f'{__name__}.HighRing'])], name='b.json'
        )

        def thread_b():
            with keyring.backend_policy(path_b):
                assert isinstance(keyring.policy.active_policy(), keyring.policy.Policy)
                keyring.set_password('svc', 'u', 'from-b')
                assert keyring.get_password('svc', 'u') == 'from-b'

        with keyring.backend_policy(path_a):
            thread, outcome = run_in_thread(thread_b)
            keyring.set_password('svc', 'u', 'from-a')
            assert keyring.get_password('svc', 'u') == 'from-a'
            thread.join(10)
            assert not thread.is_alive()
            assert outcome == [None]
            # Main scope still sees its own value.
            assert keyring.get_password('svc', 'u') == 'from-a'

    def test_chainer_carried_out_keeps_allowed_members(
        self, tmp_path, fake_entry_points
    ):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(
            tmp_path,
            [grant(classes=[f'{__name__}.LowRing', f'{__name__}.HighRing'])],
        )
        with keyring.backend_policy(path):
            chainer = keyring.get_keyring()
            members = list(chainer.backends)
            keyring.set_password('svc', 'carried', 'inside')
        # Scope exited; the carried chainer still only knows its members.
        assert [type(m) for m in chainer.backends] == [type(m) for m in members]
        assert chainer.get_password('svc', 'carried') == 'inside'
        chainer.set_password('svc', 'carried2', 'outside-use')
        assert chainer.get_password('svc', 'carried2') == 'outside-use'

    def test_instances_cached_per_scope_and_not_shared(
        self, tmp_path, fake_entry_points
    ):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant()])
        with keyring.backend_policy(path) as p1:
            chainer1 = keyring.get_keyring()
            ring1 = chainer1.backends[0]
            assert keyring.get_keyring() is chainer1
            assert p1._instances[MemoryRing] is ring1
        with keyring.backend_policy(path) as p2:
            chainer2 = keyring.get_keyring()
            ring2 = chainer2.backends[0]
            assert chainer2 is not chainer1
            assert ring2 is not ring1
            assert p2._instances[MemoryRing] is ring2

    def test_stuck_entry_does_not_block_other_scope(self, tmp_path, fake_entry_points):
        entered = threading.Event()
        release = threading.Event()

        def stuck_load():
            entered.set()
            assert release.wait(10), 'stuck entry was never released'
            return sys.modules[__name__]

        slow = FakeEntryPoint('slow', loader=stuck_load)
        fast = FakeEntryPoint('fast')
        fake_entry_points.extend([slow, fast])
        slow_manifest = write_manifest(
            tmp_path,
            [grant(entry_point='slow', classes=[f'{__name__}.MemoryRing'])],
            name='slow.json',
        )
        fast_manifest = write_manifest(
            tmp_path,
            [grant(entry_point='fast', classes=[f'{__name__}.MemoryRing'])],
            name='fast.json',
        )

        def slow_scope():
            with keyring.backend_policy(slow_manifest):
                pass

        thread, outcome = run_in_thread(slow_scope)
        try:
            assert entered.wait(5), 'slow entry did not start loading'
            # A different scope depending only on the fast entry completes
            # discovery and credential operations despite the stuck entry.
            with keyring.backend_policy(fast_manifest):
                listed = keyring.policy.active_policy().list_backends()
                assert len(listed) == 1
                keyring.set_password('svc', 'u', 'fast-ok')
                assert keyring.get_password('svc', 'u') == 'fast-ok'
        finally:
            release.set()
            thread.join(10)
        assert not thread.is_alive()
        assert outcome == [None]


# ---------------------------------------------------------------------------
# Command line interface
# ---------------------------------------------------------------------------


class TestCLI:
    def run_cli(self, argv, monkeypatch=None, stdin=None):
        if monkeypatch is not None and stdin is not None:
            monkeypatch.setattr(sys, 'stdin', io.StringIO(stdin))
        return keyring.cli.main(argv)

    def test_list_backends_policy(self, tmp_path, fake_entry_points, capsys):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(
            tmp_path,
            [grant(classes=[f'{__name__}.HighRing', f'{__name__}.LowRing'])],
        )
        keyring.cli.main(['--backend-policy', str(path), '--list-backends'])
        out = capsys.readouterr().out
        assert 'HighRing (priority: 2)' in out
        assert 'LowRing (priority: 1)' in out
        assert 'SneakyRing' not in out

    def test_list_backends_empty_policy(self, tmp_path, fake_entry_points, capsys):
        path = write_manifest(tmp_path, [])
        keyring.cli.main(['--backend-policy', str(path), '--list-backends'])
        assert capsys.readouterr().out == ''

    def test_policy_error_exits_2(self, tmp_path, fake_entry_points, capsys):
        path = write_manifest(tmp_path, 'not json')
        with pytest.raises(SystemExit) as exc:
            keyring.cli.main(['--backend-policy', str(path), '--list-backends'])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert 'BackendPolicyError' in err or 'backend policy error' in err

    def test_missing_policy_file_exits_2(self, tmp_path, capsys):
        with pytest.raises(SystemExit) as exc:
            keyring.cli.main([
                '--backend-policy',
                str(tmp_path / 'missing.json'),
                '--list-backends',
            ])
        assert exc.value.code == 2

    def test_p_rejected_with_policy(self, tmp_path, fake_entry_points):
        path = write_manifest(tmp_path, [])
        with pytest.raises(SystemExit) as exc:
            keyring.cli.main([
                '--backend-policy',
                str(path),
                '-p',
                '/tmp/some/path',
                '--list-backends',
            ])
        assert exc.value.code == 2

    def test_get_set_del_through_cli(
        self, tmp_path, fake_entry_points, capsys, monkeypatch
    ):
        fake_entry_points.append(FakeEntryPoint('mem'))
        fqn = f'{__name__}.SharedMemoryRing'
        path = write_manifest(tmp_path, [grant(classes=[fqn])])

        self.run_cli(
            ['--backend-policy', str(path), 'set', 'svc', 'cliuser'],
            monkeypatch=monkeypatch,
            stdin='cli-secret\n',
        )
        assert SharedMemoryRing.storage[('svc', 'cliuser')] == 'cli-secret'

        self.run_cli(
            ['--backend-policy', str(path), 'get', 'svc', 'cliuser'],
        )
        assert 'cli-secret' in capsys.readouterr().out

        self.run_cli(
            ['--backend-policy', str(path), 'del', 'svc', 'cliuser'],
        )
        assert ('svc', 'cliuser') not in SharedMemoryRing.storage

        with pytest.raises(SystemExit) as exc:
            self.run_cli(
                ['--backend-policy', str(path), 'get', 'svc', 'cliuser'],
            )
        assert exc.value.code == 1

    def test_b_compliant_backend(
        self, tmp_path, fake_entry_points, capsys, monkeypatch
    ):
        fake_entry_points.append(FakeEntryPoint('mem'))
        fqn = f'{__name__}.SharedMemoryRing'
        path = write_manifest(tmp_path, [grant(classes=[fqn])])
        self.run_cli(
            ['--backend-policy', str(path), '-b', fqn, 'set', 'svc', 'buser'],
            monkeypatch=monkeypatch,
            stdin='b-pw\n',
        )
        self.run_cli(
            ['--backend-policy', str(path), '-b', fqn, 'get', 'svc', 'buser'],
        )
        assert 'b-pw' in capsys.readouterr().out

    def test_b_noncompliant_backend_exits_2(self, tmp_path, fake_entry_points):
        fake_entry_points.append(FakeEntryPoint('mem'))
        path = write_manifest(tmp_path, [grant(classes=[f'{__name__}.MemoryRing'])])
        with pytest.raises(SystemExit) as exc:
            keyring.cli.main([
                '--backend-policy',
                str(path),
                '-b',
                f'{__name__}.HighRing',
                'get',
                'svc',
                'u',
            ])
        assert exc.value.code == 2

    def test_without_policy_uses_original_listing(self, monkeypatch, capsys):
        ring = MemoryRing()
        monkeypatch.setattr(keyring.backend, 'get_all_keyring', lambda: [ring])
        keyring.cli.main(['--list-backends'])
        out = capsys.readouterr().out
        assert 'MemoryRing' in out


# ---------------------------------------------------------------------------
# Real installed-distribution integration via subprocess
# ---------------------------------------------------------------------------


PLUGIN_RING_SOURCE = '''
from keyring import backend


class RealRing(backend.KeyringBackend):
    priority = 1

    def __init__(self):
        super().__init__()
        self.storage = {}

    def get_password(self, service, username):
        return self.storage.get((service, username))

    def set_password(self, service, username, password):
        self.storage[(service, username)] = password

    def delete_password(self, service, username):
        self.storage.pop((service, username), None)
'''


class TestSubprocessRealDistribution:
    def _build_plugin(self, tmp_path):
        plugin_dir = tmp_path / 'plugindir'
        pkg_dir = plugin_dir / 'realplug'
        pkg_dir.mkdir(parents=True)
        (pkg_dir / '__init__.py').write_text('', encoding='utf-8')
        (pkg_dir / 'ring.py').write_text(PLUGIN_RING_SOURCE, encoding='utf-8')
        dist_info = plugin_dir / 'real-policy-plugin-1.0.dist-info'
        dist_info.mkdir()
        (dist_info / 'METADATA').write_text(
            'Metadata-Version: 2.1\nName: real-policy-plugin\nVersion: 1.0\n',
            encoding='utf-8',
        )
        (dist_info / 'entry_points.txt').write_text(
            '[keyring.backends]\nreal = realplug.ring\n',
            encoding='utf-8',
        )
        manifest = tmp_path / 'real-policy.json'
        manifest.write_text(
            json.dumps([
                {
                    'distribution': 'real-policy-plugin',
                    'entry_point': 'real',
                    'classes': ['realplug.ring.RealRing'],
                }
            ]),
            encoding='utf-8',
        )
        return plugin_dir, manifest

    def _run_keyring(self, plugin_dir, *args):
        env = dict(os.environ)
        env['PYTHONPATH'] = str(REPO_ROOT) + os.pathsep + str(plugin_dir)
        return subprocess.run(
            [sys.executable, '-m', 'keyring', *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )

    def test_list_only_granted_real_backend(self, tmp_path):
        plugin_dir, manifest = self._build_plugin(tmp_path)
        result = self._run_keyring(
            plugin_dir, '--backend-policy', str(manifest), '--list-backends'
        )
        assert result.returncode == 0, result.stderr
        assert 'realplug.ring.RealRing' in result.stdout
        # Built-in backends are not granted and must not be listed.
        assert 'ChainerBackend' not in result.stdout

    def test_wrong_distribution_exits_2(self, tmp_path):
        plugin_dir, manifest = self._build_plugin(tmp_path)
        wrong = tmp_path / 'wrong.json'
        wrong.write_text(
            json.dumps([
                {
                    'distribution': 'uninstalled-dist',
                    'entry_point': 'real',
                    'classes': ['realplug.ring.RealRing'],
                }
            ]),
            encoding='utf-8',
        )
        result = self._run_keyring(
            plugin_dir, '--backend-policy', str(wrong), '--list-backends'
        )
        assert result.returncode == 2
        assert (
            'BackendPolicyError' in result.stderr
            or 'backend policy error' in result.stderr
        )

    def test_missing_manifest_exits_2(self, tmp_path):
        plugin_dir, _ = self._build_plugin(tmp_path)
        result = self._run_keyring(
            plugin_dir,
            '--backend-policy',
            str(tmp_path / 'absent.json'),
            '--list-backends',
        )
        assert result.returncode == 2
