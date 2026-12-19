"""Tamper-evident audit log compatible with the JavaScript implementation.

Entries are JSONL with seq/ts/type/prev/hash. `canonical_json` sorts object keys
recursively and uses compact separators so a Python-written audit log verifies
with `powgate agent verify --audit` (JS) and vice versa.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
from typing import Any, Dict, Iterable, List, Optional, Union

GENESIS_HASH = "0" * 64


def canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    if isinstance(value, dict):
        parts = []
        for k in sorted(value.keys()):
            if value[k] is None and k not in value:
                continue
            parts.append(json.dumps(str(k), ensure_ascii=False) + ":" + canonical_json(value[k]))
        return "{" + ",".join(parts) + "}"
    return json.dumps(str(value), ensure_ascii=False)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_entry_hash(entry: Dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return _sha256_hex(canonical_json(body))


def verify_audit_log(entries: Union[str, Iterable[Dict[str, Any]]]) -> Dict[str, Any]:
    if isinstance(entries, str):
        parsed: List[Any] = []
        lines = entries.splitlines()
        for i, line in enumerate(lines):
            line = line.strip()
            if not line:
                continue
            try:
                parsed.append(json.loads(line))
            except Exception:
                return {"ok": False, "count": len(parsed), "badAt": len(parsed) + 1, "reason": f"line {i + 1} is not valid JSON"}
        entries = parsed
    items = list(entries)
    prev = GENESIS_HASH
    for i, e in enumerate(items):
        where = i + 1
        if not isinstance(e, dict):
            return {"ok": False, "count": len(items), "badAt": where, "reason": "entry is not an object"}
        if e.get("seq") != where:
            return {"ok": False, "count": len(items), "badAt": where, "reason": f"seq mismatch (expected {where}, got {e.get('seq')})"}
        if e.get("prev") != prev:
            return {"ok": False, "count": len(items), "badAt": where, "reason": "prev hash mismatch"}
        expected = compute_entry_hash(e)
        if e.get("hash") != expected:
            return {"ok": False, "count": len(items), "badAt": where, "reason": "entry hash mismatch (content was modified)"}
        prev = e["hash"]
    return {"ok": True, "count": len(items), "badAt": None, "reason": None}


class MemoryAuditLog:
    def __init__(self, entries: Optional[List[Dict[str, Any]]] = None):
        self.entries: List[Dict[str, Any]] = []
        self._prev = GENESIS_HASH
        self._lock = threading.Lock()
        for e in entries or []:
            self._push(dict(e))

    def _push(self, event: Dict[str, Any]) -> Dict[str, Any]:
        body = dict(event)
        body.setdefault("ts", int(__import__("time").time() * 1000))
        entry = {"seq": len(self.entries) + 1, **body, "prev": self._prev}
        entry["hash"] = compute_entry_hash(entry)
        self._prev = entry["hash"]
        self.entries.append(entry)
        return entry

    def append(self, event: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            return self._push(dict(event))

    def verify(self) -> Dict[str, Any]:
        return verify_audit_log(self.entries)


class FileAuditLog:
    """Append-only JSONL file with hash chain; refuses to append to a tampered file."""

    def __init__(self, path: str):
        self.path = path
        self._prev: Optional[str] = None
        self._count = 0
        self._lock = threading.Lock()

    def _load(self) -> None:
        if self._prev is not None:
            return
        text = ""
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                text = f.read()
        except FileNotFoundError:
            self._prev = GENESIS_HASH
            self._count = 0
            return
        lines = [ln for ln in text.split("\n") if ln.strip()]
        if not lines:
            self._prev = GENESIS_HASH
            self._count = 0
            return
        check = verify_audit_log(text)
        if not check["ok"]:
            raise ValueError(f"audit log {self.path} failed verification at entry {check['badAt']}: {check['reason']}")
        last = json.loads(lines[-1])
        self._prev = last["hash"]
        self._count = len(lines)

    def append(self, event: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._load()
            body = dict(event)
            body.setdefault("ts", int(__import__("time").time() * 1000))
            entry = {"seq": self._count + 1, **body, "prev": self._prev}
            entry["hash"] = compute_entry_hash(entry)
            parent = os.path.dirname(self.path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
            self._prev = entry["hash"]
            self._count += 1
            return entry

    def read_all(self) -> List[Dict[str, Any]]:
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                return [json.loads(ln) for ln in f.read().split("\n") if ln.strip()]
        except FileNotFoundError:
            return []

    def verify(self) -> Dict[str, Any]:
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                return verify_audit_log(f.read())
        except FileNotFoundError:
            return {"ok": True, "count": 0, "badAt": None, "reason": None}


def b64url_encode(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> str:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii")).decode("utf-8")


def safe_equal(a: Optional[str], b: Optional[str]) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
