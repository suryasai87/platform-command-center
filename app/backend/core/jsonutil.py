"""JSON-safe values for rows coming from Postgres, the warehouse, the synthetic fixture or numpy.

Every tier is normalised to the same primitive shapes so views never care where a row came from:
DATE → ``"YYYY-MM-DD"``, TIMESTAMP → ``"YYYY-MM-DDTHH:MM:SSZ"`` (UTC), DOUBLE → float (NaN/inf → None),
INT/BIGINT → int, BOOLEAN → bool, STRING → str.
"""
from __future__ import annotations

import datetime as dt
import decimal
import json
import math
from typing import Any


def iso_ts(value: dt.datetime) -> str:
    if value.tzinfo is not None:
        value = value.astimezone(dt.timezone.utc).replace(tzinfo=None)
    return value.replace(microsecond=0).isoformat() + "Z"


def parse_ts(value: Any) -> dt.datetime | None:
    """Parse any timestamp representation into a naive-UTC datetime (None on failure)."""
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        if value.tzinfo is not None:
            value = value.astimezone(dt.timezone.utc).replace(tzinfo=None)
        return value
    if isinstance(value, dt.date):
        return dt.datetime(value.year, value.month, value.day)
    text = str(value).strip()
    if not text:
        return None
    text = text.replace(" ", "T", 1)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = dt.datetime.fromisoformat(text[:19])
        except ValueError:
            return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(dt.timezone.utc).replace(tzinfo=None)
    return parsed


def parse_date(value: Any) -> dt.date | None:
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        return parse_ts(value).date()  # type: ignore[union-attr]
    if isinstance(value, dt.date):
        return value
    text = str(value).strip()
    if len(text) >= 10:
        try:
            return dt.date.fromisoformat(text[:10])
        except ValueError:
            return None
    return None


def clean(obj: Any) -> Any:
    """Recursively convert to JSON primitives (generic — no column contract)."""
    if obj is None or isinstance(obj, (str, bool)):
        return obj
    if isinstance(obj, int):
        return int(obj)
    if isinstance(obj, dict):
        return {str(k): clean(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [clean(v) for v in obj]
    if isinstance(obj, float):
        return None if math.isnan(obj) or math.isinf(obj) else obj
    if isinstance(obj, decimal.Decimal):
        f = float(obj)
        return None if math.isnan(f) or math.isinf(f) else f
    if isinstance(obj, dt.datetime):
        return iso_ts(obj)
    if isinstance(obj, dt.date):
        return obj.isoformat()
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).decode("utf-8", errors="replace")
    item = getattr(obj, "item", None)          # numpy scalars
    if callable(item):
        try:
            return clean(item())
        except (TypeError, ValueError):
            pass
    tolist = getattr(obj, "tolist", None)      # numpy arrays
    if callable(tolist):
        return clean(tolist())
    return str(obj)


def coerce(value: Any, spark_type: str) -> Any:
    """Normalise one value to the contract type (shared by every tier)."""
    if value is None:
        return None
    t = spark_type.upper()
    try:
        if t in ("STRING",):
            if isinstance(value, (dt.datetime, dt.date)):
                return clean(value)
            return value if isinstance(value, str) else str(clean(value))
        if t in ("DOUBLE", "FLOAT", "DECIMAL"):
            f = float(value)
            return None if math.isnan(f) or math.isinf(f) else f
        if t in ("INT", "BIGINT", "SMALLINT", "TINYINT", "LONG"):
            if isinstance(value, bool):
                return int(value)
            return int(float(value))
        if t == "BOOLEAN":
            if isinstance(value, bool):
                return value
            if isinstance(value, (int, float)):
                return bool(value)
            return str(value).strip().lower() in ("true", "t", "1", "yes")
        if t == "DATE":
            d = parse_date(value)
            return d.isoformat() if d else None
        if t.startswith("TIMESTAMP"):
            ts = parse_ts(value)
            return iso_ts(ts) if ts else None
        if t in ("JSONB", "JSON"):
            if isinstance(value, str):
                try:
                    return json.loads(value)
                except ValueError:
                    return value
            return clean(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return clean(value)


def loads(text: Any, default: Any = None) -> Any:
    if text is None:
        return default
    if isinstance(text, (dict, list)):
        return text
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


def _canon(obj: Any) -> Any:
    """JSON value normalised so it round-trips through Postgres ``jsonb`` unchanged: integral floats → int
    (jsonb prints ``1.0``/``1e16`` as integers), everything else via ``clean``."""
    obj = clean(obj)
    if isinstance(obj, float) and obj.is_integer():
        return int(obj)
    if isinstance(obj, dict):
        return {k: _canon(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_canon(v) for v in obj]
    return obj


def canonical(obj: Any) -> Any:
    """The normalised value ``canonical_json`` serialises (store this, hash ``canonical_json`` of it)."""
    return _canon(obj)


def canonical_json(obj: Any) -> str:
    """Deterministic JSON text: keys sorted, no whitespace, UTF-8 (not ASCII-escaped), jsonb-stable numbers."""
    return json.dumps(_canon(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
