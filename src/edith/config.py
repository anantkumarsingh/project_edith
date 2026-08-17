"""Strict local configuration loading with no environment or network discovery."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ToolLimits:
    max_file_bytes: int = 1_048_576
    max_output_bytes: int = 2_097_152
    max_directory_entries: int = 2_000
    max_search_results: int = 200
    max_search_files: int = 10_000
    git_timeout_seconds: int = 15

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ConfigError(f"{name} must be a positive integer")


@dataclass(frozen=True, slots=True)
class EdithConfig:
    workspace_roots: tuple[Path, ...]
    state_dir: Path
    offline: bool = True
    limits: ToolLimits = field(default_factory=ToolLimits)

    def __post_init__(self) -> None:
        if not self.workspace_roots:
            raise ConfigError("workspace_roots cannot be empty")
        roots = tuple(path.expanduser().resolve(strict=False) for path in self.workspace_roots)
        object.__setattr__(self, "workspace_roots", roots)
        object.__setattr__(self, "state_dir", self.state_dir.expanduser().resolve(strict=False))
        if type(self.offline) is not bool:
            raise ConfigError("offline must be a boolean")

    @classmethod
    def for_workspace(cls, workspace: Path, state_dir: Path) -> "EdithConfig":
        return cls((workspace,), state_dir, offline=True)

    @classmethod
    def load(cls, path: Path) -> "EdithConfig":
        try:
            raw: Any = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"cannot read configuration: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError("configuration must be a JSON object")
        allowed = {"workspace_roots", "state_dir", "offline", "limits"}
        unknown = set(raw) - allowed
        if unknown:
            raise ConfigError(f"unknown configuration fields: {sorted(unknown)}")
        if "workspace_roots" not in raw or "state_dir" not in raw:
            raise ConfigError("workspace_roots and state_dir are required")
        roots = raw["workspace_roots"]
        if not isinstance(roots, list) or not roots or not all(isinstance(item, str) for item in roots):
            raise ConfigError("workspace_roots must be a non-empty string list")
        if not isinstance(raw["state_dir"], str):
            raise ConfigError("state_dir must be a string")
        limits_raw = raw.get("limits", {})
        if not isinstance(limits_raw, dict):
            raise ConfigError("limits must be an object")
        limit_names = set(ToolLimits.__dataclass_fields__)
        unknown_limits = set(limits_raw) - limit_names
        if unknown_limits:
            raise ConfigError(f"unknown limit fields: {sorted(unknown_limits)}")
        try:
            limits = ToolLimits(**limits_raw)
        except TypeError as exc:
            raise ConfigError(f"invalid limits: {exc}") from exc
        return cls(
            tuple(Path(item) for item in roots),
            Path(raw["state_dir"]),
            offline=raw.get("offline", True),
            limits=limits,
        )
