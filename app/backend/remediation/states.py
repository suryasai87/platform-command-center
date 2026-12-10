"""Request state machine (contracts/actions.md) + approval-policy evaluation. Pure.

::

    draft ──submit──▶ pending_approval ──approve──▶ approved ──execute(token)──▶ executing ──▶ executed
       │                    │  └─reject──▶ rejected                          │          └──▶ failed
       └─cancel─▶ cancelled └─expire (72 h)─▶ expired                        └─ rolled back by a new request ─▶ rolled_back
    submit_for_review (no change requested) ──▶ in_review ──close──▶ closed

``approved`` may also be cancelled (before execution). ``stale`` is a flag (plan drift), not a state: a stale
request cannot be executed; it can only be cancelled (and re-submitted with a fresh plan).
"""
from __future__ import annotations

from dataclasses import dataclass

STATES = ("draft", "pending_approval", "approved", "rejected", "cancelled", "expired", "executing", "executed",
          "failed", "rolled_back", "in_review", "closed")
ACTIVE = ("draft", "pending_approval", "approved", "executing")      # = the partial UNIQUE index predicate
TERMINAL = ("rejected", "cancelled", "expired", "failed", "rolled_back", "closed")
EXPIRE_AFTER_H = 72

TRANSITIONS: dict[str, dict[str, str]] = {
    # state → {event: next state}
    "draft": {"submit": "pending_approval", "cancel": "cancelled", "review": "in_review"},
    "pending_approval": {"approve": "approved", "reject": "rejected", "cancel": "cancelled", "expire": "expired"},
    "approved": {"execute": "executing", "cancel": "cancelled"},
    "executing": {"succeed": "executed", "fail": "failed"},
    "executed": {"roll_back": "rolled_back"},
    "in_review": {"close": "closed"},
    "rejected": {}, "cancelled": {}, "expired": {}, "failed": {}, "rolled_back": {}, "closed": {},
}


class IllegalTransition(ValueError):
    def __init__(self, state: str, event: str) -> None:
        allowed = ", ".join(sorted(TRANSITIONS.get(state, {}))) or "none (terminal)"
        super().__init__(f"cannot {event.replace('_', ' ')} a request that is {state.replace('_', ' ')} "
                         f"(allowed: {allowed})")
        self.state = state
        self.event = event


def next_state(state: str, event: str) -> str:
    try:
        return TRANSITIONS[state][event]
    except KeyError:
        raise IllegalTransition(state, event) from None


def can(state: str, event: str) -> bool:
    return event in TRANSITIONS.get(state, {})


# ---------------------------------------------------------------------------------------------- approval policy

DEFAULT_POLICY = {
    "critical": {"approvals_required": 1, "allow_break_glass": False, "allow_self": False},
    "high": {"approvals_required": 1, "allow_break_glass": False, "allow_self": False},
    "medium": {"approvals_required": 1, "allow_break_glass": True, "allow_self": False},
    "low": {"approvals_required": 1, "allow_break_glass": False, "allow_self": True},
}
BREAK_GLASS_MIN_CHARS = 20


@dataclass(frozen=True)
class ApprovalDecision:
    ok: bool
    code: str            # ok | self_approval | break_glass_not_allowed | break_glass_reason | break_glass_not_self | already_decided
    message: str
    break_glass: bool = False


def rule_for(risk: str, policy_rows: dict[str, dict] | None) -> dict:
    rows = policy_rows or {}
    base = dict(DEFAULT_POLICY.get(risk, DEFAULT_POLICY["critical"]))
    base.update({k: v for k, v in (rows.get(risk) or {}).items()
                 if k in ("approvals_required", "allow_break_glass", "allow_self") and v is not None})
    return base


def evaluate_approval(*, approver: str, requester: str, risk: str, break_glass: bool, reason: str,
                      policy_rows: dict[str, dict] | None, prior_approvers: set[str] | None = None) -> ApprovalDecision:
    """May ``approver`` approve this request? (requester ≠ approver unless break-glass where the risk's policy allows
    it — justification ≥ 20 chars — or the policy allows self-approval)."""
    rule = rule_for(risk, policy_rows)
    a, r = (approver or "").strip().lower(), (requester or "").strip().lower()
    if a in {x.lower() for x in (prior_approvers or set())}:
        return ApprovalDecision(False, "already_decided", f"{approver} already decided on this request")
    is_self = a == r
    if break_glass:
        if not is_self:
            return ApprovalDecision(False, "break_glass_not_self",
                                    "break-glass is only for self-approval — a second approver approves normally")
        if not rule["allow_break_glass"]:
            return ApprovalDecision(False, "break_glass_not_allowed",
                                    f"break-glass self-approval is not allowed for {risk} risk requests "
                                    f"(a second approver is required)")
        if len(" ".join((reason or "").split())) < BREAK_GLASS_MIN_CHARS:
            return ApprovalDecision(False, "break_glass_reason",
                                    f"break-glass needs a justification of at least {BREAK_GLASS_MIN_CHARS} characters")
        return ApprovalDecision(True, "ok", "break-glass self-approval (flagged BREAK_GLASS; a post-hoc review item is opened)",
                                break_glass=True)
    if is_self and not rule["allow_self"]:
        hint = " — or use break-glass with a justification" if rule["allow_break_glass"] else ""
        return ApprovalDecision(False, "self_approval",
                                f"the requester cannot approve their own {risk} risk request (a second approver holding "
                                f"approver, the domain admin role or platform_admin is required{hint})")
    return ApprovalDecision(True, "ok", "self-approval allowed by policy" if is_self else "second-approver approval")


def satisfied(risk: str, policy_rows: dict[str, dict] | None, approvals: list[dict]) -> bool:
    """Enough approve decisions (and no reject) for the risk's policy."""
    rule = rule_for(risk, policy_rows)
    if any(x.get("decision") == "reject" for x in approvals):
        return False
    n = len({str(x.get("approver") or "").lower() for x in approvals if x.get("decision") == "approve"})
    if any(x.get("decision") == "approve" and x.get("break_glass") for x in approvals):
        return True               # break-glass satisfies the policy on its own (it is audited + reviewed post-hoc)
    return n >= int(rule["approvals_required"] or 0)
