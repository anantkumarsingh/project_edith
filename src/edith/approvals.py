"""Short-lived, exact, single-use approval capabilities."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable

from .actions import Action
from .policy import DecisionKind, PolicyDecision


class ApprovalError(PermissionError):
    """Base error for invalid approval capabilities."""


class ApprovalRequired(ApprovalError):
    def __init__(self, decision: PolicyDecision):
        super().__init__(decision.reason)
        self.decision = decision


@dataclass(frozen=True, slots=True)
class ApprovalCapability:
    token: str
    expires_at: float
    strong_confirmation: bool


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


class ApprovalAuthority:
    def __init__(
        self,
        secret: bytes | None = None,
        *,
        clock: Callable[[], float] = time.time,
        maximum_ttl_seconds: int = 300,
    ):
        self._secret = secret or secrets.token_bytes(32)
        if len(self._secret) < 32:
            raise ValueError("approval secret must contain at least 32 bytes")
        self._clock = clock
        self._maximum_ttl = maximum_ttl_seconds
        self._issued: dict[str, bool] = {}
        self._lock = threading.Lock()

    def issue(
        self,
        action: Action,
        decision: PolicyDecision,
        *,
        ttl_seconds: int = 60,
        strong_confirmed: bool = False,
    ) -> ApprovalCapability:
        if decision.decision not in {
            DecisionKind.REQUIRE_APPROVAL,
            DecisionKind.REQUIRE_STRONG_CONFIRMATION,
        }:
            raise ApprovalError("capabilities are issued only for approval-gated actions")
        if decision.decision is DecisionKind.REQUIRE_STRONG_CONFIRMATION and not strong_confirmed:
            raise ApprovalError("strong confirmation was not provided")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= self._maximum_ttl:
            raise ApprovalError("approval TTL is outside the configured limit")
        now = self._clock()
        nonce = secrets.token_urlsafe(24)
        claims = {
            "action_id": action.action_id,
            "fingerprint": action.fingerprint(),
            "risk": int(decision.risk),
            "issued_at": now,
            "expires_at": now + ttl_seconds,
            "nonce": nonce,
            "strong_confirmation": strong_confirmed,
        }
        payload = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(self._secret, payload, hashlib.sha256).digest()
        token = f"{_b64encode(payload)}.{_b64encode(signature)}"
        with self._lock:
            self._issued[nonce] = False
        return ApprovalCapability(token, claims["expires_at"], strong_confirmed)

    def consume(self, token: str, action: Action, decision: PolicyDecision) -> None:
        try:
            payload_part, signature_part = token.split(".", 1)
            payload = _b64decode(payload_part)
            supplied_signature = _b64decode(signature_part)
            expected_signature = hmac.new(self._secret, payload, hashlib.sha256).digest()
            if not hmac.compare_digest(supplied_signature, expected_signature):
                raise ApprovalError("approval signature is invalid")
            claims = json.loads(payload)
        except ApprovalError:
            raise
        except Exception as exc:
            raise ApprovalError("approval token is malformed") from exc
        required_claims = {
            "action_id",
            "fingerprint",
            "risk",
            "issued_at",
            "expires_at",
            "nonce",
            "strong_confirmation",
        }
        if set(claims) != required_claims:
            raise ApprovalError("approval claims are invalid")
        if self._clock() > claims["expires_at"]:
            raise ApprovalError("approval has expired")
        if claims["action_id"] != action.action_id or claims["fingerprint"] != action.fingerprint():
            raise ApprovalError("approval does not match the exact action")
        if claims["risk"] != int(decision.risk):
            raise ApprovalError("action risk changed after approval")
        if (
            decision.decision is DecisionKind.REQUIRE_STRONG_CONFIRMATION
            and claims["strong_confirmation"] is not True
        ):
            raise ApprovalError("strong confirmation is missing")
        nonce = claims["nonce"]
        with self._lock:
            if nonce not in self._issued:
                raise ApprovalError("approval was not issued by this running authority")
            if self._issued[nonce]:
                raise ApprovalError("approval has already been used")
            self._issued[nonce] = True
