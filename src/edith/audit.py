"""Redacted, append-only, hash-chained local audit records."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Mapping


_SENSITIVE_KEYS = {
    "password",
    "passwd",
    "secret",
    "token",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "private_key",
    "content",
    "message",
    "body",
    "data_summary",
}
_BEARER_PATTERN = re.compile(r"(?i)bearer\s+[a-z0-9._~+/=-]+")
_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key)\s*=\s*[^\s,;]+"
)


def redact(value: Any, *, key: str | None = None) -> Any:
    if key is not None and key.lower() in _SENSITIVE_KEYS:
        return "[REDACTED]"
    if isinstance(value, Mapping):
        return {str(item_key): redact(item, key=str(item_key)) for item_key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    if isinstance(value, str):
        cleaned = _BEARER_PATTERN.sub("Bearer [REDACTED]", value)
        return _ASSIGNMENT_PATTERN.sub(lambda match: f"{match.group(1)}=[REDACTED]", cleaned)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return repr(value)


def _canonical(record: Mapping[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


class AuditLog:
    GENESIS_HASH = "0" * 64

    def __init__(self, path: Path, *, clock=time.time):
        self.path = path
        self._clock = clock
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.exists():
            valid, last_hash = self.verify(self.path)
            if not valid:
                raise ValueError("existing audit log failed integrity verification")
            self._previous_hash = last_hash
        else:
            self._previous_hash = self.GENESIS_HASH

    def append(self, event_type: str, data: Mapping[str, Any]) -> dict[str, Any]:
        base_record = {
            "event_id": str(uuid.uuid4()),
            "timestamp": self._clock(),
            "event_type": event_type,
            "previous_hash": self._previous_hash,
            "data": redact(data),
        }
        record_hash = hashlib.sha256(
            self._previous_hash.encode("ascii") + _canonical(base_record)
        ).hexdigest()
        record = {**base_record, "record_hash": record_hash}
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(self.path, 0o600)
        self._previous_hash = record_hash
        return record

    @classmethod
    def verify(cls, path: Path) -> tuple[bool, str]:
        previous_hash = cls.GENESIS_HASH
        if not path.exists():
            return True, previous_hash
        try:
            with path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    record = json.loads(line)
                    record_hash = record.pop("record_hash")
                    if record.get("previous_hash") != previous_hash:
                        return False, previous_hash
                    expected = hashlib.sha256(
                        previous_hash.encode("ascii") + _canonical(record)
                    ).hexdigest()
                    if not isinstance(record_hash, str) or not hmac.compare_digest(
                        record_hash, expected
                    ):
                        return False, previous_hash
                    previous_hash = record_hash
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
            return False, previous_hash
        return True, previous_hash
