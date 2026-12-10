"""Shared command-line flags for every collector / setup entry script.

    args = parse_args()                                     # shared flags only
    args = parse_args(lambda p: p.add_argument("--tables", default="all"))   # + track flags

Unknown flags are reported on stderr and ignored (a job may pass a parameter before the script learns it), so a
task never fails on an extra parameter. Values are stripped; an empty string means "not set".
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import Callable, Optional, Sequence

DEFAULTS = {
    "schema": "platform_cc",
    "sandbox_schema": "platform_cc_sandbox",
    "serving_schema": "pcc_serving",
    "project": "platform-command-center",
    "app_name": "platform-command-center",
    "workspaces": "self",
}


def build_parser(extra: Optional[Callable[[argparse.ArgumentParser], None]] = None) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="platform-command-center collector task")
    p.add_argument("--root", default=None, help="bundle root (${workspace.file_path}); <root>/src goes on sys.path")
    p.add_argument("--catalog", default=None, help="UC catalog (e.g. demo_catalog)")
    p.add_argument("--schema", default=DEFAULTS["schema"], help="gold schema")
    p.add_argument("--sandbox-schema", dest="sandbox_schema", default=DEFAULTS["sandbox_schema"])
    p.add_argument("--serving-schema", dest="serving_schema", default=DEFAULTS["serving_schema"])
    p.add_argument("--project", default=DEFAULTS["project"], help="Lakebase autoscale project id")
    p.add_argument("--app-name", dest="app_name", default=DEFAULTS["app_name"])
    p.add_argument("--warehouse-id", dest="warehouse_id", default=None)
    p.add_argument("--workspaces", default=DEFAULTS["workspaces"],
                   help='comma list of monitored workspace ids; "self" = this workspace')
    p.add_argument("--mode", default=None, help="task mode (install|dry-run|backfill|incremental …)")
    p.add_argument("--readers", default="", help="comma list of extra gold readers (emails / SP application ids)")
    if extra is not None:
        extra(p)
    return p


def _ensure_src_on_path(root: Optional[str]) -> None:
    candidates = []
    if root:
        candidates.append(os.path.join(root, "src"))
    # this file lives in <root>/src/collector/common/args.py
    candidates.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
    for c in candidates:
        if os.path.isdir(c) and c not in sys.path:
            sys.path.insert(0, c)


def parse_args(extra: Optional[Callable[[argparse.ArgumentParser], None]] = None,
               argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = build_parser(extra)
    args, unknown = parser.parse_known_args(list(argv) if argv is not None else None)
    if unknown:
        print(f"[args] WARN ignoring unknown arguments: {unknown}", file=sys.stderr)
    for k, v in vars(args).items():
        if isinstance(v, str):
            v = v.strip()
            # an unresolved job/task-value reference arrives literally ("{{tasks.x.values.y}}") → treat as unset
            if v.startswith("{{") and v.endswith("}}"):
                print(f"[args] WARN --{k} is an unresolved reference {v!r}; using the default", file=sys.stderr)
                v = parser.get_default(k) or ""
            setattr(args, k, v)
    if not args.workspaces:
        args.workspaces = DEFAULTS["workspaces"]
    _ensure_src_on_path(args.root)
    return args


def split_list(value: Optional[str]) -> list[str]:
    """'a, b,,c' → ['a','b','c'] (order kept, duplicates removed)."""
    out: list[str] = []
    for part in (value or "").replace(";", ",").split(","):
        part = part.strip()
        if part and part not in out:
            out.append(part)
    return out
