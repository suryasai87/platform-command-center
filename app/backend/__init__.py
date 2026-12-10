"""Platform Command Center — FastAPI backend.

Importable as ``backend`` (``app/app.py`` puts ``app/`` on ``sys.path``). Sub-packages:

* ``backend.core``      settings, identity, roles, errors, Lakebase pool, warehouse client, THE read choke point,
                        tamper-evident audit chain, governed-write guard, migrations (every track imports these —
                        interface in ``core/README.md``)
* ``backend.platform``  /api/health, /api/me, /api/platform/resources (Where it runs)
* ``backend.routers``   ``CORE_ROUTERS`` — always mounted by app.py
* ``backend.data``      the synthetic tier: a deterministic fictional estate ("Northwind Health (synthetic)")
* optional packages     ``security``, ``admin``, ``alerts``, ``remediation``, ``certification``, ``audit``, ``cost``,
                        ``genie`` — each exposes ``router`` (and optionally ``on_startup()``); app.py mounts whichever
                        imports cleanly, so a missing or broken package never stops the app
"""

__version__ = "0.1.0"
