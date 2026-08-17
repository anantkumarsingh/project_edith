"""Shared path confinement used by policy and tool implementations."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


class PathScopeError(PermissionError):
    """Raised when a path is outside the owner's approved local scope."""


SENSITIVE_COMPONENTS = frozenset(
    {
        ".git",
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        "keychains",
        "cookies",
    }
)
SENSITIVE_FILENAMES = frozenset(
    {
        ".env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "credentials",
        "credentials.json",
        "id_rsa",
        "id_ed25519",
    }
)


@dataclass(frozen=True, slots=True)
class PathScope:
    approved_roots: tuple[Path, ...]

    def __post_init__(self) -> None:
        if not self.approved_roots:
            raise ValueError("at least one approved workspace root is required")
        normalized = tuple(root.expanduser().resolve(strict=False) for root in self.approved_roots)
        object.__setattr__(self, "approved_roots", normalized)

    def resolve(self, raw_path: str | Path) -> Path:
        path = Path(raw_path).expanduser().resolve(strict=False)
        lowered_parts = {part.lower() for part in path.parts}
        if lowered_parts & SENSITIVE_COMPONENTS or path.name.lower() in SENSITIVE_FILENAMES:
            raise PathScopeError("sensitive paths are denied by default")
        for root in self.approved_roots:
            try:
                path.relative_to(root)
                return path
            except ValueError:
                continue
        raise PathScopeError("path is outside all approved workspace roots")

    def contains(self, raw_path: str | Path) -> bool:
        try:
            self.resolve(raw_path)
        except PathScopeError:
            return False
        return True
