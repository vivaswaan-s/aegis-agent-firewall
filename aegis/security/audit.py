"""Tamper-evident audit log (a hash chain, like a tiny blockchain without the hype).

Every entry stores the SHA-256 hash of the previous entry. Editing, deleting
or reordering any line breaks every hash after it, so `aegis audit verify`
pinpoints the first tampered entry. With `AEGIS_AUDIT_KEY` set, entries use
HMAC-SHA256 instead, so someone who can edit the file still cannot forge a
valid chain without the key.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

GENESIS = "0" * 64


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _digest(payload: str, key: bytes | None) -> str:
    if key:
        return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    first_bad_seq: int | None = None
    reason: str = ""

    def to_dict(self) -> dict:
        return {"ok": self.ok, "entries": self.entries, "first_bad_seq": self.first_bad_seq, "reason": self.reason}


class AuditLog:
    def __init__(self, path: str | Path | None = None, key: bytes | None = None) -> None:
        self.path = Path(path) if path else None
        env_key = os.getenv("AEGIS_AUDIT_KEY")
        self.key = key if key is not None else (env_key.encode() if env_key else None)
        self._lock = threading.Lock()
        self._subscribers: list[Callable[[dict], None]] = []
        self.entries: list[dict] = []
        self._prev = GENESIS
        self._seq = 0
        if self.path and self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    entry = json.loads(line)
                    self.entries.append(entry)
                    self._prev, self._seq = entry["hash"], entry["seq"] + 1
        elif self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def subscribe(self, callback: Callable[[dict], None]) -> None:
        self._subscribers.append(callback)

    def append(self, event: str, data: dict[str, Any] | None = None) -> dict:
        with self._lock:
            body = {"seq": self._seq, "ts": round(time.time(), 3), "event": event, "data": data or {}, "prev": self._prev}
            entry = {**body, "hash": _digest(canonical(body), self.key)}
            self.entries.append(entry)
            if self.path:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(canonical(entry) + "\n")
            self._prev, self._seq = entry["hash"], self._seq + 1
        for cb in list(self._subscribers):
            try:
                cb(entry)
            except Exception:
                pass  # a broken listener must never block auditing
        return entry

    def tail(self, n: int = 50) -> list[dict]:
        return self.entries[-n:]

    def verify(self) -> VerifyResult:
        return verify_entries(self.entries, self.key)


def verify_entries(entries: list[dict], key: bytes | None = None) -> VerifyResult:
    prev = GENESIS
    for i, entry in enumerate(entries):
        body = {k: entry.get(k) for k in ("seq", "ts", "event", "data", "prev")}
        if entry.get("seq") != i:
            return VerifyResult(False, len(entries), i, f"sequence gap: expected {i}, found {entry.get('seq')}")
        if entry.get("prev") != prev:
            return VerifyResult(False, len(entries), i, "previous-hash link broken (entry removed or reordered)")
        if not hmac.compare_digest(_digest(canonical(body), key), str(entry.get("hash"))):
            return VerifyResult(False, len(entries), i, "hash mismatch (entry contents were modified)")
        prev = entry["hash"]
    return VerifyResult(True, len(entries))


def verify_file(path: str | Path, key: bytes | None = None) -> VerifyResult:
    if key is None and os.getenv("AEGIS_AUDIT_KEY"):
        key = os.environ["AEGIS_AUDIT_KEY"].encode()
    lines = [ln for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]
    try:
        entries = [json.loads(ln) for ln in lines]
    except json.JSONDecodeError as exc:
        return VerifyResult(False, len(lines), None, f"corrupt JSON: {exc}")
    return verify_entries(entries, key)
