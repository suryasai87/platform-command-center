"""Unity Catalog helpers shared by setup_uc and grant_app: the gold row-filter function and the app SP lookup."""
from __future__ import annotations

import re
import sys
from typing import Iterable, Optional

from .args import split_list
from .spark_io import q, sql_str

_READER_RE = re.compile(r"^[A-Za-z0-9._%+@-]+$")


def normalize_readers(readers: Iterable[str]) -> list[str]:
    """Lower-cased, de-duplicated, sorted reader identities (emails / SP application ids). Rejects odd input."""
    out = set()
    for r in readers:
        r = (r or "").strip().lower()
        if not r:
            continue
        if not _READER_RE.match(r):
            raise ValueError(f"invalid reader identity {r!r}")
        out.add(r)
    return sorted(out)


def reader_function_sql(catalog: str, schema: str, readers: Iterable[str]) -> str:
    """CREATE OR REPLACE the zero-argument row filter `<schema>.pcc_reader()`.

    admins always pass; everyone else only if lower(current_user()) is in the reader list (deployer, app SP
    application id, --readers). current_user() is the application id for service principals.
    """
    names = normalize_readers(readers)
    body = "is_member('admins')"
    if names:
        body += " OR lower(current_user()) IN (" + ", ".join(sql_str(n) for n in names) + ")"
    return (f"CREATE OR REPLACE FUNCTION {q(catalog)}.{q(schema)}.{q('pcc_reader')}() RETURNS BOOLEAN "
            f"COMMENT 'platform-command-center row filter: workspace admins + listed readers (deployer, app SP, "
            f"--readers)' RETURN {body}")


def app_sp_client_id(w, app_name: str) -> Optional[str]:
    """The app's service principal application id, or None when the app does not exist (yet)."""
    try:
        app = w.api_client.do("GET", f"/api/2.0/apps/{app_name}")
    except Exception as e:  # noqa: BLE001
        msg = str(e)
        if "does not exist" in msg or "RESOURCE_DOES_NOT_EXIST" in msg or "404" in msg or "not found" in msg.lower():
            return None
        raise
    return app.get("service_principal_client_id") or None


def gold_readers(w, args, *, app_sp: Optional[str] = None) -> list[str]:
    """Deployer (caller) + --readers + the app SP (if it exists)."""
    me = w.current_user.me()
    readers = [me.user_name] + split_list(getattr(args, "readers", ""))
    if app_sp is None:
        try:
            app_sp = app_sp_client_id(w, args.app_name)
        except Exception as e:  # noqa: BLE001
            print(f"[uc] WARN app lookup failed: {e}", file=sys.stderr)
    if app_sp:
        readers.append(app_sp)
    return normalize_readers(readers)
