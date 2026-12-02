Restricting backends with a policy manifest
============================================

A process may host code that must use different Keyring backends, and a
newly installed plugin should only run inside the scope that explicitly
permits it. :func:`keyring.backend_policy` provides such a scope: while
the context manager is active, keyring loads and uses only the entry
points and backend classes named in a UTF-8 JSON manifest.

The manifest
------------

The manifest is a JSON array. Each item grants one
``keyring.backends`` entry point and lists the backend classes that may
be selected from the module exported by that entry point:

.. code-block:: json

    [
        {
            "distribution": "my-plugin-dist",
            "entry_point": "memory",
            "classes": [
                "my_plugin.memory.MemoryKeyring",
                "my_plugin.memory.HighPriorityKeyring"
            ]
        },
        {
            "distribution": "keyring",
            "entry_point": "chainer",
            "classes": [
                "keyring.backends.chainer.ChainerBackend"
            ]
        }
    ]

* ``distribution`` is the distribution (package) name recorded in the
  installed metadata, matched **exactly as written** (no case
  folding or name normalization).
* ``entry_point`` is the name of the entry point in the
  ``keyring.backends`` group, matched exactly.
* ``classes`` is a non-empty array of fully qualified class names; each
  name carries its module path (``package.module.Class``). Every class
  must be exported by the module that the matched entry point targets
  and must be a :class:`~keyring.backend.KeyringBackend` subclass.

An empty array (``[]``) is a valid manifest and grants nothing.

The manifest is read once when the ``with`` block is entered. Editing
the file while the scope is active has no effect; a later scope reads
the current contents.

Python API
----------

.. code-block:: python

    import keyring

    with keyring.backend_policy('/etc/keyring/policy.json'):
        # Only the granted entry points are loaded and initialized, and
        # only the listed classes are considered.
        keyring.set_password('my-service', 'alice', 'secret')
        print(keyring.get_password('my-service', 'alice'))

Inside the scope every module-level operation
(:func:`keyring.get_password`, :func:`keyring.set_password`,
:func:`keyring.delete_password`, :func:`keyring.get_credential`) is
routed through the restricted selection. Automatic selection and the
``ChainerBackend`` fallback keep the original priority ordering, but
only among the permitted backends that are currently viable (their
``priority`` does not raise).

Environment and configuration overrides are checked against the manifest
before any import: ``PYTHON_KEYRING_BACKEND`` and the
``default-keyring`` option in ``keyringrc.cfg`` may name only a listed
class; anything else raises :class:`keyring.errors.BackendPolicyError`.
The ``keyring-path`` config option is never honoured inside a policy
scope, so a policy cannot extend the module search path.

The CLI ``-b`` option obeys the same rule (see below).

Scope rules
-----------

* **Nested scopes.** Scopes nest; the innermost manifest is the active
  one. Leaving a block — normally or because an exception propagated —
  restores the enclosing scope.
* **Thread independence.** The active scope is stored per thread. A
  scope entered in one thread does not affect another thread, and each
  thread maintains its own scope state and backend instances.
* **Per-scope instances.** Within one scope each granted entry point is
  loaded and its optional initializer invoked at most once, and each
  listed backend class is instantiated at most once. Backend instances
  are never shared between scopes.
* **Carried-out Chainers.** The Chainer returned by
  :func:`keyring.get_keyring` inside a scope captures the permitted
  member list. Using that Chainer after the scope has exited still
  traverses only those members.
* **Migration routes.** Passwords moved earlier with
  :func:`keyring.migrate_passwords` keep their exclusive owning
  backend; those routes are still honoured inside a policy scope.
* **Forbidden operations.** Calling :func:`keyring.set_keyring` to
  switch backend manually, or calling
  :func:`keyring.migrate_passwords`, inside a policy scope raises
  :class:`keyring.errors.BackendPolicyError`. Performing a credential
  operation when the manifest grants no viable backend raises the same
  exception.
* **Isolation from the global registry.** Classes already registered in
  the ``KeyringBackend._classes`` registry but not listed in the
  manifest are never priority-queried or instantiated by the scope.
  Only the matched entry points are loaded; keyring's usual
  load-all-plugins path is not used.

Errors
------

Every policy failure raises
:class:`keyring.errors.BackendPolicyError`, including:

* the manifest file cannot be read or is not valid UTF-8 JSON;
* the top-level value is not an array or an item has invalid fields;
* a manifest entry (``distribution``/``entry_point`` pair) or class is
  duplicated;
* no matching ``keyring.backends`` entry point exists or more than one
  matches;
* loading an entry point or running its initializer fails;
* a listed class is missing from the entry module, is outside that
  module, or is not a backend class;
* an environment/config/``-b`` backend is not a permitted class;
* :func:`keyring.set_keyring` or :func:`keyring.migrate_passwords` is
  called within a scope;
* a credential operation is attempted with no permitted viable backend.

Command line
------------

The ``keyring`` command accepts ``--backend-policy FILE`` with
``--list-backends`` and with the ordinary ``get``, ``set`` and ``del``
operations, and together with ``-b``:

.. code-block:: console

    $ keyring --backend-policy policy.json --list-backends
    my_plugin.memory.HighPriorityKeyring (priority: 2)
    my_plugin.memory.MemoryKeyring (priority: 1)

    $ keyring --backend-policy policy.json get my-service alice
    secret

    $ keyring --backend-policy policy.json set my-service alice
    Password for 'alice' in 'my-service':

    $ keyring --backend-policy policy.json del my-service alice

    $ keyring --backend-policy policy.json -b \
        my_plugin.memory.MemoryKeyring get my-service alice

``--list-backends`` prints only the permitted, viable concrete
backends. The ``-p``/``--keyring-path`` option cannot be combined with
``--backend-policy``. Any :class:`~keyring.errors.BackendPolicyError`
makes the command exit with status ``2``; without
``--backend-policy`` the command behaves exactly as before.
