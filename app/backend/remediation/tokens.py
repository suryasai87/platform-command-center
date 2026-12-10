"""Signed one-use confirm tokens (contracts/actions.md). Pure stdlib — the executor notebook verifies with this code.

Format::

    pcc1.<base64url(canonical JSON claims)>.<base64url(HMAC-SHA256(key, "pcc1." + body))>

Claims: ``{"v": 1, "request_id", "request_version", "plan_hash", "actor", "iat", "exp", "jti"}`` (``iat``/``exp`` =
epoch seconds, TTL 600 s; ``jti`` = 32 hex chars). The key is the app secret ``action-confirm-key``
(``PCC_ACTION_CONFIRM_KEY``) — never logged, never returned.

The signature proves the server issued the token for exactly that request version, plan and actor. One use is NOT
the signature's job: ``pcc.action_token`` (partial UNIQUE index on ``request_id WHERE used_at IS NOT NULL``) records
the jti in the same transaction as the status change, so a replay is refused or returns the recorded result.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

PREFIX = "pcc1"
TTL_S = 600
MIN_KEY_LEN = 16


class TokenError(ValueError):
    """``code``: missing_key | malformed | signature | expired | binding."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _key(key: str | bytes | None) -> bytes:
    raw = key.encode("utf-8") if isinstance(key, str) else (key or b"")
    if len(raw) < MIN_KEY_LEN:
        raise TokenError("missing_key", "the action confirm key (secret action-confirm-key → PCC_ACTION_CONFIRM_KEY) "
                                        "is not configured — tokens cannot be issued or verified")
    return raw


def _sign(key: bytes, body: str) -> str:
    return _b64(hmac.new(key, f"{PREFIX}.{body}".encode("ascii"), hashlib.sha256).digest())


def mint(key: str | bytes | None, *, request_id: str, request_version: int, plan_hash: str, actor: str,
         ttl_s: int = TTL_S, now: float | None = None) -> tuple[str, dict]:
    """→ (token, claims)."""
    k = _key(key)
    if not 1 <= int(ttl_s) <= 3600:
        raise ValueError("token TTL must be 1–3600 s")
    iat = int(now if now is not None else time.time())
    claims = {"v": 1, "request_id": str(request_id), "request_version": int(request_version),
              "plan_hash": str(plan_hash), "actor": str(actor).strip().lower(), "iat": iat, "exp": iat + int(ttl_s),
              "jti": secrets.token_hex(16)}
    body = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return f"{PREFIX}.{body}.{_sign(k, body)}", claims


def decode_unverified(token: str) -> dict:
    """Claims WITHOUT checking the signature (logging / error messages only)."""
    try:
        prefix, body, _sig = str(token).split(".")
        if prefix != PREFIX:
            raise ValueError
        out = json.loads(_unb64(body))
        if not isinstance(out, dict):
            raise ValueError
        return out
    except Exception as exc:  # noqa: BLE001
        raise TokenError("malformed", "the confirm token is malformed") from exc


def verify(token: str, key: str | bytes | None, *, now: float | None = None, grace_s: int = 0) -> dict:
    """Check the signature (constant time) and expiry (``exp + grace_s``); return the claims."""
    k = _key(key)
    if not token or not isinstance(token, str):
        raise TokenError("malformed", "a confirm token is required")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != PREFIX:
        raise TokenError("malformed", "the confirm token is malformed")
    _, body, sig = parts
    if not hmac.compare_digest(sig, _sign(k, body)):
        raise TokenError("signature", "the confirm token signature is invalid (tampered, or issued with another key)")
    claims = decode_unverified(token)
    for name in ("request_id", "request_version", "plan_hash", "actor", "exp", "jti"):
        if name not in claims:
            raise TokenError("malformed", f"the confirm token lacks {name}")
    t = now if now is not None else time.time()
    if t > int(claims["exp"]) + int(grace_s):
        raise TokenError("expired", "the confirm token has expired — preview the execution again")
    return claims


def check_bindings(claims: dict, **expected: Any) -> None:
    """Every keyword must equal the claim (``actor`` compared case-insensitively). Raises TokenError('binding')."""
    for name, want in expected.items():
        have = claims.get(name)
        if name == "actor":
            have, want = str(have or "").lower(), str(want or "").lower()
        if have != want:
            label = name.replace("_", " ")
            raise TokenError("binding", f"the confirm token does not match this {label}")
