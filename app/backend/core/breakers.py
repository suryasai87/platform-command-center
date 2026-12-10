"""Circuit breakers per store (``lakebase`` live branch, ``warehouse``): 2 transient failures open the circuit for
30 s, so a dead store costs at most two slow calls per half minute instead of one per request."""
from __future__ import annotations

import threading
import time

FAILURES_TO_OPEN = 2
COOL_DOWN_S = 30.0


class Breaker:
    def __init__(self, name: str) -> None:
        self.name = name
        self._lock = threading.Lock()
        self.fails = 0
        self.until = 0.0
        self.last_error: str | None = None
        self.last_ok: float | None = None

    def is_open(self) -> bool:
        return time.time() < self.until

    def fail(self, reason: str) -> None:
        with self._lock:
            self.fails += 1
            self.last_error = reason
            if self.fails >= FAILURES_TO_OPEN:
                self.until = time.time() + COOL_DOWN_S

    def ok(self) -> None:
        with self._lock:
            self.fails = 0
            self.until = 0.0
            self.last_ok = time.time()

    def reset(self) -> None:
        with self._lock:
            self.fails, self.until, self.last_error = 0, 0.0, None

    def state(self) -> dict:
        is_open = self.is_open()
        return {"open": is_open, "fails": self.fails, "last_error": self.last_error,
                "open_for_s": max(0.0, round(self.until - time.time(), 1)) if is_open else 0.0}


BREAKERS: dict[str, Breaker] = {"lakebase": Breaker("lakebase"), "warehouse": Breaker("warehouse")}
