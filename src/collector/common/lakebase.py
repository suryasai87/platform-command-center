"""Lakebase (autoscale) connection as the job identity — no databricks-sdk upgrade needed.

Uses the PREINSTALLED databricks-sdk (serverless env 5 ships 0.67, which has no `w.postgres`) through
`WorkspaceClient().api_client.do(...)` against the Postgres REST API:

    GET  /api/2.0/postgres/projects/{project}/branches/{branch}/endpoints/{endpoint}   → status.hosts.host
    POST /api/2.0/postgres/credentials  {"endpoint": "projects/…/endpoints/…"}         → {"token", "expire_time"}
    GET  /api/2.0/postgres/projects/{project}/branches/{branch}/roles                  → roles[]
    POST /api/2.0/postgres/projects/{project}/branches/{branch}/roles?role_id=<id>     → create a role (operation)

The Postgres user is the caller's identity: the user's email, or a service principal's application id.
Only `psycopg[binary]` must be installed in the task environment, so Spark keeps working in the same task.
"""
from __future__ import annotations

import sys
import time
from typing import Any, Optional

API = "/api/2.0/postgres"


def _client(w=None):
    if w is not None:
        return w
    from databricks.sdk import WorkspaceClient

    return WorkspaceClient()


def endpoint_name(project: str, branch: str = "production", endpoint: str = "primary") -> str:
    return f"projects/{project}/branches/{branch}/endpoints/{endpoint}"


def branch_name(project: str, branch: str = "production") -> str:
    return f"projects/{project}/branches/{branch}"


def get_endpoint(project: str, branch: str = "production", endpoint: str = "primary", *, w=None) -> dict:
    return _client(w).api_client.do("GET", f"{API}/{endpoint_name(project, branch, endpoint)}")


def endpoint_host(project: str, branch: str = "production", endpoint: str = "primary", *, w=None) -> str:
    ep = get_endpoint(project, branch, endpoint, w=w)
    host = ((ep.get("status") or {}).get("hosts") or {}).get("host")
    if not host:
        raise RuntimeError(f"endpoint {endpoint_name(project, branch, endpoint)} has no host yet: {ep.get('status')}")
    return host


def generate_credential(project: str, branch: str = "production", endpoint: str = "primary", *, w=None) -> dict:
    """{"token": <OAuth token usable as the Postgres password>, "expire_time": "…Z"} (≈ 1 h)."""
    return _client(w).api_client.do("POST", f"{API}/credentials",
                                    body={"endpoint": endpoint_name(project, branch, endpoint)})


def current_identity(w=None) -> str:
    """Postgres role name of the caller: userName (email) for users, applicationId for service principals."""
    me = _client(w).current_user.me()
    return getattr(me, "user_name", None) or me.as_dict().get("userName")


def list_roles(project: str, branch: str = "production", *, w=None) -> list[dict]:
    out, token = [], None
    while True:
        query = {"page_token": token} if token else None
        r = _client(w).api_client.do("GET", f"{API}/{branch_name(project, branch)}/roles", query=query)
        out.extend(r.get("roles", []))
        token = r.get("next_page_token")
        if not token:
            return out


def find_role(project: str, postgres_role: str, branch: str = "production", *, w=None) -> Optional[dict]:
    for r in list_roles(project, branch, w=w):
        if (r.get("status") or {}).get("postgres_role") == postgres_role or r.get("role_id") == postgres_role:
            return r
    return None


def create_sp_role(project: str, application_id: str, branch: str = "production", *, role_id: Optional[str] = None,
                   w=None, wait_s: int = 120) -> dict:
    """Create a LAKEBASE_OAUTH_V1 role for a service principal (no membership roles = least privilege)."""
    c = _client(w)
    rid = role_id or application_id
    body = {"spec": {"identity_type": "SERVICE_PRINCIPAL", "postgres_role": application_id,
                     "auth_method": "LAKEBASE_OAUTH_V1"}}
    op = c.api_client.do("POST", f"{API}/{branch_name(project, branch)}/roles", query={"role_id": rid}, body=body)
    deadline = time.time() + wait_s
    while not op.get("done") and op.get("name") and time.time() < deadline:
        time.sleep(3)
        op = c.api_client.do("GET", f"{API}/{op['name']}")
    if op.get("error"):
        raise RuntimeError(f"create role {rid} failed: {op['error']}")
    return op


def connect(project: str, branch: str = "production", endpoint: str = "primary",
            database: str = "databricks_postgres", *, w=None, user: Optional[str] = None, retries: int = 5,
            connect_timeout: int = 20, autocommit: bool = False, application_name: str = "pcc-collector") -> Any:
    """psycopg3 connection to the Lakebase endpoint as the job identity (OAuth credential as the password).

    Retries while the endpoint wakes from scale-to-zero or the network flaps.
    """
    import psycopg

    c = _client(w)
    host = endpoint_host(project, branch, endpoint, w=c)
    user = user or current_identity(c)
    last: Optional[Exception] = None
    delay = 2.0
    for attempt in range(1, retries + 1):
        try:
            token = generate_credential(project, branch, endpoint, w=c)["token"]
            conn = psycopg.connect(host=host, port=5432, dbname=database, user=user, password=token,
                                   sslmode="require", connect_timeout=connect_timeout,
                                   application_name=application_name, autocommit=autocommit)
            return conn
        except Exception as e:  # noqa: BLE001
            last = e
            print(f"[lakebase] connect attempt {attempt}/{retries} to {host} as {user} failed: {e}", file=sys.stderr)
            time.sleep(delay)
            delay = min(delay * 2, 20)
    raise RuntimeError(f"could not connect to Lakebase {endpoint_name(project, branch, endpoint)}: {last}")
