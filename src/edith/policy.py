"""Deterministic policy decisions. No model judgment is accepted here."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum
from pathlib import Path
from urllib.parse import urlparse

from .actions import Action, ActionKind
from .scope import PathScope, PathScopeError


class RiskLevel(IntEnum):
    LOCAL_READ_ONLY = 0
    REVERSIBLE_LOCAL_CHANGE = 1
    NETWORK_OR_EXECUTION = 2
    AUTHENTICATED_SENSITIVE_OR_DESTRUCTIVE = 3


class DecisionKind(StrEnum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    REQUIRE_STRONG_CONFIRMATION = "require_strong_confirmation"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    decision: DecisionKind
    risk: RiskLevel
    reason: str

    @property
    def needs_approval(self) -> bool:
        return self.decision in {
            DecisionKind.REQUIRE_APPROVAL,
            DecisionKind.REQUIRE_STRONG_CONFIRMATION,
        }


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    approved_roots: tuple[Path, ...]
    approved_domains: frozenset[str] = frozenset()
    offline: bool = True
    max_command_seconds: int = 120

    @classmethod
    def for_workspace(cls, workspace: Path, *, offline: bool = True) -> "PolicyConfig":
        return cls(approved_roots=(workspace.resolve(),), offline=offline)


_SHELL_EXECUTABLES = {
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "csh",
    "tcsh",
    "osascript",
    "sudo",
    "doas",
}


class PolicyEngine:
    def __init__(self, config: PolicyConfig):
        self.config = config
        self.scope = PathScope(config.approved_roots)

    def evaluate(self, action: Action) -> PolicyDecision:
        if action.kind in {
            ActionKind.READ_FILE,
            ActionKind.LIST_DIRECTORY,
            ActionKind.SEARCH_TEXT,
            ActionKind.GIT_STATUS,
            ActionKind.GIT_DIFF,
        }:
            return self._read_decision(str(action.args["path"]))
        if action.kind is ActionKind.WRITE_FILE:
            return self._write_decision(str(action.args["path"]))
        if action.kind is ActionKind.RUN_COMMAND:
            return self._command_decision(action)
        if action.kind is ActionKind.NETWORK_REQUEST:
            return self._network_decision(str(action.args["url"]))
        if action.kind is ActionKind.PRIVILEGED_COMMAND:
            return PolicyDecision(
                DecisionKind.DENY,
                RiskLevel.AUTHENTICATED_SENSITIVE_OR_DESTRUCTIVE,
                "privileged commands are disabled",
            )
        if action.kind in {
            ActionKind.BROWSER_AUTHENTICATE,
            ActionKind.SEND_MESSAGE,
            ActionKind.DELETE_PATH,
            ActionKind.UPLOAD_FILE,
            ActionKind.INSTALL_DEPENDENCY,
        }:
            return PolicyDecision(
                DecisionKind.REQUIRE_STRONG_CONFIRMATION,
                RiskLevel.AUTHENTICATED_SENSITIVE_OR_DESTRUCTIVE,
                f"{action.kind.value} has sensitive or externally visible side effects",
            )
        return PolicyDecision(
            DecisionKind.DENY,
            RiskLevel.AUTHENTICATED_SENSITIVE_OR_DESTRUCTIVE,
            "action kind is not governed by policy",
        )

    def _path_scope_error(self, raw_path: str) -> str | None:
        try:
            self.scope.resolve(raw_path)
        except PathScopeError as exc:
            return str(exc)
        return None

    def _read_decision(self, path: str) -> PolicyDecision:
        error = self._path_scope_error(path)
        if error:
            return PolicyDecision(DecisionKind.DENY, RiskLevel.LOCAL_READ_ONLY, error)
        return PolicyDecision(
            DecisionKind.ALLOW,
            RiskLevel.LOCAL_READ_ONLY,
            "read-only action is inside an approved workspace",
        )

    def _write_decision(self, path: str) -> PolicyDecision:
        error = self._path_scope_error(path)
        if error:
            return PolicyDecision(
                DecisionKind.DENY, RiskLevel.REVERSIBLE_LOCAL_CHANGE, error
            )
        return PolicyDecision(
            DecisionKind.REQUIRE_APPROVAL,
            RiskLevel.REVERSIBLE_LOCAL_CHANGE,
            "workspace write requires exact one-time approval",
        )

    def _command_decision(self, action: Action) -> PolicyDecision:
        error = self._path_scope_error(str(action.args["cwd"]))
        if error:
            return PolicyDecision(DecisionKind.DENY, RiskLevel.NETWORK_OR_EXECUTION, error)
        command = action.args["command"]
        executable = Path(str(command[0])).name.lower()
        if executable in _SHELL_EXECUTABLES:
            return PolicyDecision(
                DecisionKind.DENY,
                RiskLevel.NETWORK_OR_EXECUTION,
                "shell, privilege, and script-bridge executables are disabled",
            )
        if bool(action.args.get("network", False)):
            return PolicyDecision(
                DecisionKind.DENY,
                RiskLevel.NETWORK_OR_EXECUTION,
                "commands cannot request network access in Phase 0",
            )
        timeout = int(action.args.get("timeout_seconds", 30))
        if timeout > self.config.max_command_seconds:
            return PolicyDecision(
                DecisionKind.DENY,
                RiskLevel.NETWORK_OR_EXECUTION,
                "command timeout exceeds policy maximum",
            )
        return PolicyDecision(
            DecisionKind.REQUIRE_APPROVAL,
            RiskLevel.NETWORK_OR_EXECUTION,
            "process execution requires exact one-time approval",
        )

    def _network_decision(self, url: str) -> PolicyDecision:
        parsed = urlparse(url)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            return PolicyDecision(
                DecisionKind.DENY,
                RiskLevel.NETWORK_OR_EXECUTION,
                "only explicit HTTP(S) destinations are valid",
            )
        if self.config.offline:
            return PolicyDecision(
                DecisionKind.DENY,
                RiskLevel.NETWORK_OR_EXECUTION,
                "network tools are disabled in offline mode",
            )
        host = parsed.hostname.lower()
        if host not in self.config.approved_domains:
            return PolicyDecision(
                DecisionKind.DENY,
                RiskLevel.NETWORK_OR_EXECUTION,
                "destination domain is not approved",
            )
        return PolicyDecision(
            DecisionKind.REQUIRE_APPROVAL,
            RiskLevel.NETWORK_OR_EXECUTION,
            "outbound request requires exact destination and disclosure approval",
        )
