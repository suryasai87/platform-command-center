"""Security posture score (0–100) and grade — a documented, testable formula.

    score = 100 − Σ_s  M_s · (1 − exp(−w_s · n_s / M_s))          (rounded, clamped to 0…100)

* ``n_s`` = open findings of severity ``s`` (status open / in_review / remediating, sandbox demo findings excluded,
  SoD violations included) + ½ × accepted-risk findings of that severity (accepted risk is still risk);
  false positives and remediated findings count 0.
* ``w_s`` = the points the FIRST finding of that severity costs: critical 15 · high 6 · medium 2 · low 0.5.
* ``M_s`` = the most that severity can ever cost (diminishing returns): critical 45 · high 30 · medium 15 · low 10
  (Σ M = 100, so a score of 0 needs findings at every severity; 1 000 low findings alone never drop below 90).

Grade: A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 60 · F < 60.
"""
from __future__ import annotations

import math

WEIGHTS = {"critical": 15.0, "high": 6.0, "medium": 2.0, "low": 0.5}
CAPS = {"critical": 45.0, "high": 30.0, "medium": 15.0, "low": 10.0}
ACCEPTED_FACTOR = 0.5
GRADES = ((90, "A"), (80, "B"), (70, "C"), (60, "D"))
METHOD = ("100 − Σ severity cap × (1 − e^(−weight × n / cap)); weights critical 15, high 6, medium 2, low 0.5; "
          "caps 45/30/15/10; n = open findings (sandbox excluded, SoD included) + ½ × accepted risk")


def penalty(severity: str, n: float) -> float:
    w, m = WEIGHTS[severity], CAPS[severity]
    return m * (1.0 - math.exp(-w * max(0.0, n) / m))


def score(open_by_severity: dict[str, int], accepted_by_severity: dict[str, int] | None = None) -> dict:
    """``{score, grade, method, breakdown: {severity: {open, accepted, effective, weight, cap, penalty}}}``."""
    accepted = accepted_by_severity or {}
    breakdown = {}
    total = 0.0
    for s in WEIGHTS:
        n_open = int(open_by_severity.get(s) or 0)
        n_acc = int(accepted.get(s) or 0)
        eff = n_open + ACCEPTED_FACTOR * n_acc
        p = penalty(s, eff)
        total += p
        breakdown[s] = {"open": n_open, "accepted": n_acc, "effective": eff, "weight": WEIGHTS[s], "cap": CAPS[s],
                        "penalty": round(p, 2)}
    value = int(max(0, min(100, round(100.0 - total))))
    return {"score": value, "grade": grade(value), "method": METHOD, "breakdown": breakdown}


def grade(value: int | None) -> str | None:
    if value is None:
        return None
    for floor, letter in GRADES:
        if value >= floor:
            return letter
    return "F"
