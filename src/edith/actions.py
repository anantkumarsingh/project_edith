"""Strict, inert action proposals.

Actions are data. They deliberately contain no execute method and cannot turn
free-form model text into shell commands.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
import uuid
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Mapping


class ActionValidationError(ValueError):
    """Raised when an action does not exactly match its public schema."""


class ActionKind(StrEnum):
    READ_FILE = "read_file"
    LIST_DIRECTORY = "list_directory"
    SEARCH_TEXT = "search_text"
    GIT_STATUS = "git_status"
    GIT_DIFF = "git_diff"
    WRITE_FILE = "write_file"
    RUN_COMMAND = "run_command"
    NETWORK_REQUEST = "network_request"
    BROWSER_AUTHENTICATE = "browser_authenticate"
    SEND_MESSAGE = "send_message"
    DELETE_PATH = "delete_path"
    UPLOAD_FILE = "upload_file"
    INSTALL_DEPENDENCY = "install_dependency"
    PRIVILEGED_COMMAND = "privileged_command"


def _path(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and "\x00" not in value


def _text(value: Any) -> bool:
    return isinstance(value, str) and "\x00" not in value


def _nonempty_text(value: Any) -> bool:
    return _text(value) and bool(value.strip())


def _command(value: Any) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and len(value) <= 128
        and all(_nonempty_text(part) and len(part) <= 32_768 for part in value)
    )


def _timeout(value: Any) -> bool:
    return type(value) is int and 1 <= value <= 300


def _result_limit(value: Any) -> bool:
    return type(value) is int and 1 <= value <= 200


def _boolean(value: Any) -> bool:
    return type(value) is bool


def _http_method(value: Any) -> bool:
    return isinstance(value, str) and value in {"GET", "POST"}


def _sha256_or_none(value: Any) -> bool:
    return value is None or (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


_SCHEMAS: dict[ActionKind, tuple[dict[str, Any], dict[str, Any]]] = {
    ActionKind.READ_FILE: ({"path": _path}, {}),
    ActionKind.LIST_DIRECTORY: ({"path": _path}, {}),
    ActionKind.SEARCH_TEXT: (
        {"path": _path, "query": _nonempty_text},
        {"case_sensitive": _boolean, "max_results": _result_limit},
    ),
    ActionKind.GIT_STATUS: ({"path": _path}, {}),
    ActionKind.GIT_DIFF: ({"path": _path}, {"staged": _boolean}),
    ActionKind.WRITE_FILE: (
        {"path": _path, "content": _text},
        {"expected_previous_sha256": _sha256_or_none},
    ),
    ActionKind.RUN_COMMAND: (
        {"command": _command, "cwd": _path},
        {"timeout_seconds": _timeout, "network": _boolean},
    ),
    ActionKind.NETWORK_REQUEST: (
        {"url": _nonempty_text, "method": _http_method},
        {"data_summary": _text},
    ),
    ActionKind.BROWSER_AUTHENTICATE: ({"domain": _nonempty_text}, {}),
    ActionKind.SEND_MESSAGE: (
        {"recipient": _nonempty_text, "message": _text},
        {},
    ),
    ActionKind.DELETE_PATH: ({"path": _path}, {}),
    ActionKind.UPLOAD_FILE: ({"path": _path, "url": _nonempty_text}, {}),
    ActionKind.INSTALL_DEPENDENCY: ({"package": _nonempty_text}, {}),
    ActionKind.PRIVILEGED_COMMAND: ({"command": _command}, {}),
}


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _validate_json_value(value: Any) -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ActionValidationError("non-finite numbers are not valid action data")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_value(item)
        return
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        for item in value.values():
            _validate_json_value(item)
        return
    raise ActionValidationError("action arguments must contain only JSON values")


@dataclass(frozen=True, slots=True)
class Action:
    action_id: str
    kind: ActionKind
    args: Mapping[str, Any]
    created_at: float

    @classmethod
    def create(
        cls,
        kind: ActionKind | str,
        args: Mapping[str, Any],
        *,
        action_id: str | None = None,
        created_at: float | None = None,
    ) -> "Action":
        try:
            parsed_kind = ActionKind(kind)
        except (TypeError, ValueError) as exc:
            raise ActionValidationError(f"unknown action kind: {kind!r}") from exc
        if not isinstance(args, Mapping):
            raise ActionValidationError("action args must be an object")
        mutable_args = dict(args)
        _validate_json_value(mutable_args)
        required, optional = _SCHEMAS[parsed_kind]
        supplied = set(mutable_args)
        missing = set(required) - supplied
        unknown = supplied - set(required) - set(optional)
        if missing:
            raise ActionValidationError(f"missing action fields: {sorted(missing)}")
        if unknown:
            raise ActionValidationError(f"unknown action fields: {sorted(unknown)}")
        for name, validator in {**required, **optional}.items():
            if name in mutable_args and not validator(mutable_args[name]):
                raise ActionValidationError(f"invalid value for action field: {name}")
        normalized_id = action_id or str(uuid.uuid4())
        try:
            uuid.UUID(normalized_id)
        except (ValueError, AttributeError) as exc:
            raise ActionValidationError("action_id must be a UUID") from exc
        timestamp = time.time() if created_at is None else created_at
        if not isinstance(timestamp, (int, float)) or not math.isfinite(timestamp):
            raise ActionValidationError("created_at must be a finite timestamp")
        return cls(
            action_id=normalized_id,
            kind=parsed_kind,
            args=_freeze(mutable_args),
            created_at=float(timestamp),
        )

    def normalized_payload(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "kind": self.kind.value,
            "args": _thaw(self.args),
        }

    def fingerprint(self) -> str:
        canonical = json.dumps(
            self.normalized_payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def as_dict(self) -> dict[str, Any]:
        return {
            **self.normalized_payload(),
            "created_at": self.created_at,
            "fingerprint": self.fingerprint(),
        }
