"""Side-effect-free simulation and bounded real read-only tools."""

from __future__ import annotations

import os
import subprocess
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Protocol

from .actions import Action
from .config import ToolLimits
from .scope import PathScope, PathScopeError, SENSITIVE_COMPONENTS, SENSITIVE_FILENAMES


class ToolError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class ToolResult:
    action_id: str
    status: str
    output: Mapping[str, Any]
    audit_summary: Mapping[str, Any]


class ToolBroker(Protocol):
    def execute(self, action: Action) -> ToolResult: ...


class SimulatedToolBroker:
    """Records what would happen without reading, writing, executing, or networking."""

    def execute(self, action: Action) -> ToolResult:
        return ToolResult(
            action_id=action.action_id,
            status="simulated",
            output={
                "kind": action.kind.value,
                "message": "Phase 0 simulation: no external side effect occurred",
                "normalized_action": action.normalized_payload(),
            },
            audit_summary={"kind": action.kind.value, "mode": "simulated"},
        )


_SKIP_SEARCH_DIRECTORIES = frozenset(
    {".git", ".venv", "node_modules", "__pycache__", "build", "dist", ".cache"}
)


class ReadOnlyToolBroker:
    """Read local project data without write, shell, or network authority."""

    def __init__(self, scope: PathScope, limits: ToolLimits | None = None):
        self.scope = scope
        self.limits = limits or ToolLimits()

    def execute(self, action: Action) -> ToolResult:
        handlers = {
            "read_file": self._read_file,
            "list_directory": self._list_directory,
            "search_text": self._search_text,
            "git_status": self._git_status,
            "git_diff": self._git_diff,
        }
        handler = handlers.get(action.kind.value)
        if handler is None:
            raise ToolError(f"real tool is unavailable for action: {action.kind.value}")
        return handler(action)

    def _resolve(self, raw_path: str) -> Path:
        try:
            return self.scope.resolve(raw_path)
        except PathScopeError as exc:
            raise ToolError(str(exc)) from exc

    def _read_file(self, action: Action) -> ToolResult:
        path = self._resolve(str(action.args["path"]))
        try:
            stat = path.stat()
        except OSError as exc:
            raise ToolError(f"cannot stat file: {exc}") from exc
        if not path.is_file():
            raise ToolError("read_file target is not a regular file")
        if stat.st_size > self.limits.max_file_bytes:
            raise ToolError("file exceeds configured read limit")
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise ToolError(f"cannot read file: {exc}") from exc
        if b"\x00" in raw:
            raise ToolError("binary files are not exposed through read_file")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ToolError("file is not valid UTF-8 text") from exc
        return ToolResult(
            action.action_id,
            "ok",
            {"path": str(path), "content": text, "bytes": len(raw)},
            {"kind": action.kind.value, "path": str(path), "bytes": len(raw)},
        )

    def _list_directory(self, action: Action) -> ToolResult:
        path = self._resolve(str(action.args["path"]))
        if not path.is_dir():
            raise ToolError("list_directory target is not a directory")
        try:
            entries = sorted(path.iterdir(), key=lambda item: item.name.casefold())
        except OSError as exc:
            raise ToolError(f"cannot list directory: {exc}") from exc
        truncated = len(entries) > self.limits.max_directory_entries
        visible = entries[: self.limits.max_directory_entries]
        output_entries = []
        for entry in visible:
            try:
                kind = "symlink" if entry.is_symlink() else "directory" if entry.is_dir() else "file"
            except OSError:
                kind = "unreadable"
            output_entries.append({"name": entry.name, "kind": kind})
        return ToolResult(
            action.action_id,
            "ok",
            {"path": str(path), "entries": output_entries, "truncated": truncated},
            {
                "kind": action.kind.value,
                "path": str(path),
                "entry_count": len(output_entries),
                "truncated": truncated,
            },
        )

    def _search_text(self, action: Action) -> ToolResult:
        root = self._resolve(str(action.args["path"]))
        if not root.is_dir():
            raise ToolError("search_text target is not a directory")
        query = str(action.args["query"])
        case_sensitive = bool(action.args.get("case_sensitive", False))
        requested = int(action.args.get("max_results", self.limits.max_search_results))
        result_limit = min(requested, self.limits.max_search_results)
        needle = query if case_sensitive else query.casefold()
        matches: list[dict[str, Any]] = []
        scanned = 0
        truncated = False
        for directory, names, filenames in os.walk(root, followlinks=False):
            names[:] = [
                name
                for name in names
                if name.lower() not in _SKIP_SEARCH_DIRECTORIES
                and name.lower() not in SENSITIVE_COMPONENTS
            ]
            for filename in sorted(filenames):
                if scanned >= self.limits.max_search_files:
                    truncated = True
                    break
                if filename.lower() in SENSITIVE_FILENAMES:
                    continue
                path = Path(directory) / filename
                if path.is_symlink():
                    continue
                scanned += 1
                try:
                    if path.stat().st_size > self.limits.max_file_bytes:
                        continue
                    raw = path.read_bytes()
                    if b"\x00" in raw:
                        continue
                    text = raw.decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                for line_number, line in enumerate(text.splitlines(), 1):
                    haystack = line if case_sensitive else line.casefold()
                    if needle in haystack:
                        matches.append(
                            {
                                "path": str(path),
                                "line": line_number,
                                "text": line[:2_000],
                            }
                        )
                        if len(matches) >= result_limit:
                            truncated = True
                            break
                if truncated:
                    break
            if truncated:
                break
        return ToolResult(
            action.action_id,
            "ok",
            {"query": query, "matches": matches, "files_scanned": scanned, "truncated": truncated},
            {
                "kind": action.kind.value,
                "root": str(root),
                "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
                "matches": len(matches),
                "files_scanned": scanned,
                "truncated": truncated,
            },
        )

    def _run_git(self, path: Path, arguments: list[str]) -> tuple[str, bool]:
        if not path.is_dir():
            raise ToolError("Git target is not a directory")
        command = ["git", "-C", str(path), *arguments]
        environment = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
            "LANG": "C.UTF-8",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=self.limits.git_timeout_seconds,
                env=environment,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ToolError(f"fixed Git inspection failed: {exc}") from exc
        combined = completed.stdout
        if completed.returncode != 0:
            detail = completed.stderr.strip()[:500]
            raise ToolError(f"Git inspection returned {completed.returncode}: {detail}")
        encoded = combined.encode("utf-8")
        truncated = len(encoded) > self.limits.max_output_bytes
        if truncated:
            combined = encoded[: self.limits.max_output_bytes].decode("utf-8", errors="ignore")
        return combined, truncated

    def _git_status(self, action: Action) -> ToolResult:
        path = self._resolve(str(action.args["path"]))
        output, truncated = self._run_git(path, ["status", "--short", "--branch", "--untracked-files=all"])
        return ToolResult(
            action.action_id,
            "ok",
            {"path": str(path), "status": output, "truncated": truncated},
            {"kind": action.kind.value, "path": str(path), "bytes": len(output.encode()), "truncated": truncated},
        )

    def _git_diff(self, action: Action) -> ToolResult:
        path = self._resolve(str(action.args["path"]))
        arguments = ["diff", "--no-ext-diff", "--no-textconv"]
        if bool(action.args.get("staged", False)):
            arguments.append("--cached")
        output, truncated = self._run_git(path, arguments)
        return ToolResult(
            action.action_id,
            "ok",
            {"path": str(path), "diff": output, "truncated": truncated},
            {"kind": action.kind.value, "path": str(path), "bytes": len(output.encode()), "truncated": truncated},
        )
