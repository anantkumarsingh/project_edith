"""Runtime-neutral local inference contract.

No implementation in Phase 1a can contact a model or network service.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol, Sequence


class InferenceError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class ChatMessage:
    role: str
    content: str

    def __post_init__(self) -> None:
        if self.role not in {"system", "user", "assistant", "tool"}:
            raise ValueError("unsupported message role")
        if not isinstance(self.content, str):
            raise ValueError("message content must be text")


@dataclass(frozen=True, slots=True)
class InferenceResponse:
    text: str
    structured: Mapping[str, Any] | None = None
    model_id: str = "disabled"


class InferenceAdapter(Protocol):
    def health(self) -> Mapping[str, Any]: ...

    def generate(
        self,
        messages: Sequence[ChatMessage],
        *,
        action_schemas: Sequence[Mapping[str, Any]] = (),
    ) -> InferenceResponse: ...


class DisabledInferenceAdapter:
    """Safe default until a pinned local llama.cpp backend is approved."""

    def health(self) -> Mapping[str, Any]:
        return {"available": False, "backend": "disabled", "network": False}

    def generate(
        self,
        messages: Sequence[ChatMessage],
        *,
        action_schemas: Sequence[Mapping[str, Any]] = (),
    ) -> InferenceResponse:
        del messages, action_schemas
        raise InferenceError("local inference is not installed; Phase 1b has not been approved")


class ScriptedInferenceAdapter:
    """Deterministic test adapter; never performs I/O."""

    def __init__(self, responses: Sequence[InferenceResponse]):
        self._responses = list(responses)

    def health(self) -> Mapping[str, Any]:
        return {"available": True, "backend": "scripted-test", "network": False}

    def generate(
        self,
        messages: Sequence[ChatMessage],
        *,
        action_schemas: Sequence[Mapping[str, Any]] = (),
    ) -> InferenceResponse:
        del messages, action_schemas
        if not self._responses:
            raise InferenceError("scripted inference responses are exhausted")
        return self._responses.pop(0)
