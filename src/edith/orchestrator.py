"""Policy-gated action coordination."""

from __future__ import annotations

from .actions import Action
from .approvals import ApprovalAuthority, ApprovalError, ApprovalRequired
from .audit import AuditLog
from .policy import DecisionKind, PolicyDecision, PolicyEngine
from .tools import SimulatedToolBroker, ToolBroker, ToolResult


class ActionDenied(PermissionError):
    def __init__(self, decision: PolicyDecision):
        super().__init__(decision.reason)
        self.decision = decision


class Orchestrator:
    def __init__(
        self,
        policy: PolicyEngine,
        approvals: ApprovalAuthority,
        audit: AuditLog,
        tools: ToolBroker | None = None,
    ):
        self.policy = policy
        self.approvals = approvals
        self.audit = audit
        self.tools = tools or SimulatedToolBroker()

    def evaluate(self, action: Action) -> PolicyDecision:
        self.audit.append("action_proposed", {"action": action.as_dict()})
        decision = self.policy.evaluate(action)
        self.audit.append(
            "policy_decision",
            {
                "action_id": action.action_id,
                "fingerprint": action.fingerprint(),
                "decision": decision.decision.value,
                "risk": int(decision.risk),
                "reason": decision.reason,
            },
        )
        return decision

    def approve(
        self,
        action: Action,
        decision: PolicyDecision,
        *,
        strong_confirmed: bool = False,
        ttl_seconds: int = 60,
    ) -> str:
        current_decision = self.policy.evaluate(action)
        if current_decision != decision:
            raise ApprovalError("policy decision changed before approval")
        capability = self.approvals.issue(
            action,
            current_decision,
            strong_confirmed=strong_confirmed,
            ttl_seconds=ttl_seconds,
        )
        self.audit.append(
            "approval_issued",
            {
                "action_id": action.action_id,
                "fingerprint": action.fingerprint(),
                "expires_at": capability.expires_at,
                "strong_confirmation": capability.strong_confirmation,
            },
        )
        return capability.token

    def execute(self, action: Action, *, approval_token: str | None = None) -> ToolResult:
        # Re-evaluate immediately before execution so configuration changes can
        # only make a previously proposed action stricter, never silently broader.
        decision = self.policy.evaluate(action)
        if decision.decision is DecisionKind.DENY:
            self.audit.append(
                "action_denied", {"action_id": action.action_id, "reason": decision.reason}
            )
            raise ActionDenied(decision)
        if decision.needs_approval:
            if approval_token is None:
                self.audit.append(
                    "approval_required",
                    {"action_id": action.action_id, "reason": decision.reason},
                )
                raise ApprovalRequired(decision)
            self.approvals.consume(approval_token, action, decision)
            self.audit.append(
                "approval_consumed",
                {"action_id": action.action_id, "fingerprint": action.fingerprint()},
            )
        result = self.tools.execute(action)
        self.audit.append(
            "action_executed",
            {
                "action_id": action.action_id,
                "status": result.status,
                "summary": result.audit_summary,
            },
        )
        return result
