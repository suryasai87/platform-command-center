"""Core services shared by every backend track — the published interface is in ``core/README.md``.

Modules: ``config`` (settings, workspace client), ``errors`` (typed HTTP errors), ``lakebase`` (pool, serving/app
queries, transactions), ``warehouse`` (statement execution), ``catalog`` (table contract), ``reader`` (THE read choke
point: Lakebase → warehouse → synthetic), ``identity`` (User, get_user, require_roles), ``roles`` (effective roles,
grant/revoke), ``audit`` (hash-chained trail), ``writes`` (400 → 503 → 403 → 409 guard), ``migrations``
(``migrations/NNN_*.sql``), ``jsonutil``, ``breakers``.
"""
