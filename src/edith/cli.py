"""Small local Phase 0 demonstration interface."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .actions import Action
from .approvals import ApprovalAuthority
from .audit import AuditLog
from .config import ToolLimits
from .orchestrator import Orchestrator
from .policy import DecisionKind, PolicyConfig, PolicyEngine
from .scope import PathScope
from .tools import ReadOnlyToolBroker


def _orchestrator(workspace: Path, state_dir: Path) -> Orchestrator:
    return Orchestrator(
        PolicyEngine(PolicyConfig.for_workspace(workspace, offline=True)),
        ApprovalAuthority(),
        AuditLog(state_dir / "audit" / "actions.jsonl"),
    )


def _readonly_orchestrator(workspace: Path, state_dir: Path) -> Orchestrator:
    root = workspace.resolve()
    policy = PolicyEngine(PolicyConfig.for_workspace(root, offline=True))
    return Orchestrator(
        policy,
        ApprovalAuthority(),
        AuditLog(state_dir / "audit" / "actions.jsonl"),
        ReadOnlyToolBroker(PathScope((root,)), ToolLimits()),
    )


def _present(orchestrator: Orchestrator, action: Action, *, auto_approve: bool) -> int:
    decision = orchestrator.evaluate(action)
    print(json.dumps({"action": action.as_dict(), "policy": {
        "decision": decision.decision.value,
        "risk": int(decision.risk),
        "reason": decision.reason,
    }}, indent=2))
    if decision.decision is DecisionKind.DENY:
        print("Denied; nothing executed.")
        return 2
    token = None
    if decision.needs_approval:
        if not auto_approve:
            print("Approval required; nothing executed. Pass --approve for this simulation.")
            return 3
        strong = decision.decision is DecisionKind.REQUIRE_STRONG_CONFIRMATION
        token = orchestrator.approve(action, decision, strong_confirmed=strong)
    result = orchestrator.execute(action, approval_token=token)
    print(json.dumps({"result": result.output, "status": result.status}, indent=2))
    return 0


def _demo(args: argparse.Namespace) -> int:
    orchestrator = _orchestrator(args.workspace.resolve(), args.state_dir.resolve())
    read_action = Action.create("read_file", {"path": str(args.workspace / "CODEX_CONTEXT")})
    print("\nRead-only action:\n")
    _present(orchestrator, read_action, auto_approve=False)
    write_action = Action.create(
        "write_file", {"path": str(args.workspace / "example.txt"), "content": "simulation"}
    )
    print("\nWrite action (still simulated):\n")
    return _present(orchestrator, write_action, auto_approve=args.approve)


def _inspect(args: argparse.Namespace) -> int:
    orchestrator = _readonly_orchestrator(args.workspace, args.state_dir.resolve())
    target = args.path.resolve() if args.path else args.workspace.resolve()
    action_args: dict[str, object] = {"path": str(target)}
    if args.kind == "search_text":
        if not args.query:
            raise SystemExit("--query is required for search_text")
        action_args.update(
            {
                "query": args.query,
                "case_sensitive": args.case_sensitive,
                "max_results": args.max_results,
            }
        )
    if args.kind == "git_diff":
        action_args["staged"] = args.staged
    action = Action.create(args.kind, action_args)
    decision = orchestrator.evaluate(action)
    if decision.decision is not DecisionKind.ALLOW:
        print(json.dumps({"decision": decision.decision.value, "reason": decision.reason}, indent=2))
        return 2
    result = orchestrator.execute(action)
    print(json.dumps({"status": result.status, "output": result.output}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Project Edith local safety and read-only CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)
    demo = subparsers.add_parser("demo", help="evaluate two built-in simulated actions")
    demo.add_argument("--workspace", type=Path, required=True)
    demo.add_argument("--state-dir", type=Path, required=True)
    demo.add_argument(
        "--approve",
        action="store_true",
        help="issue one exact approval for the simulated write action",
    )
    demo.set_defaults(handler=_demo)
    inspect = subparsers.add_parser("inspect", help="run one real bounded read-only tool")
    inspect.add_argument("--workspace", type=Path, required=True)
    inspect.add_argument("--state-dir", type=Path, required=True)
    inspect.add_argument(
        "--kind",
        required=True,
        choices=["read_file", "list_directory", "search_text", "git_status", "git_diff"],
    )
    inspect.add_argument("--path", type=Path)
    inspect.add_argument("--query")
    inspect.add_argument("--case-sensitive", action="store_true")
    inspect.add_argument("--max-results", type=int, default=50)
    inspect.add_argument("--staged", action="store_true")
    inspect.set_defaults(handler=_inspect)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.handler(args)
