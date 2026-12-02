Added ``keyring.backend_policy(path)``, a thread-local nested context
that restricts keyring to the ``keyring.backends`` entry points and
backend classes granted by a UTF-8 JSON manifest. Only matching
entries are loaded and initialized and only the listed classes
exported by their modules are selected; automatic selection and
Chainer fallback keep the original priority order among permitted,
viable backends. The ``keyring`` CLI gains ``--backend-policy FILE``
for ``--list-backends``, ``get``, ``set``, ``del`` and ``-b``; it
rejects ``-p`` and exits with status 2 on
``keyring.errors.BackendPolicyError``.
