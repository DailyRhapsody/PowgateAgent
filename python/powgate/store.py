"""Stores: MemoryStore (single process) and RedisStore (Upstash-compatible REST).

Interface matches the JavaScript stores: get / set(nx, ex) / del / incr(key, ex_seconds) /
apply_outcome(key, base_arms, apply_fn, ttl_seconds).
"""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from typing import Any, Callable, Dict, Optional

from .policy import normalize_arms_state

INCR_SCRIPT = """
local c = redis.call('INCR', KEYS[1])
if c == 1 and tonumber(ARGV[1]) > 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return c
"""

ARM_SCRIPT = """
local raw = redis.call('GET', KEYS[1])
if not raw then raw = ARGV[6] end
local d = ARGV[1]
local incA = tonumber(ARGV[2])
local incB = tonumber(ARGV[3])
local raised = tonumber(ARGV[4]) or 0
local ttl = tonumber(ARGV[5])
local arms = {}
local ok, obj = pcall(cjson.decode, raw)
if ok and type(obj) == 'table' and type(obj.arms) == 'table' then
  for k, v in pairs(obj.arms) do
    if type(v) == 'table' then arms[tostring(k)] = { tonumber(v[1]) or 1, tonumber(v[2]) or 1 } end
  end
  local r = tonumber(obj.raisedAt)
  if r and r > raised then raised = r end
end
if not arms[d] then arms[d] = { 1, 1 } end
arms[d][1] = arms[d][1] + incA
arms[d][2] = arms[d][2] + incB
local parts = {}
for k, v in pairs(arms) do
  parts[#parts + 1] = string.format('"%s":[%s,%s]', k, tostring(v[1]), tostring(v[2]))
end
local out = '{"arms":{' .. table.concat(parts, ',') .. '},"raisedAt":' .. tostring(raised) .. '}'
redis.call('SET', KEYS[1], out, 'EX', ttl)
return out
"""


class MemoryStore:
    def __init__(self) -> None:
        self._data: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def _live(self, key: str) -> Optional[Dict[str, Any]]:
        hit = self._data.get(key)
        if not hit:
            return None
        if hit.get("exp") and hit["exp"] <= time.time():
            self._data.pop(key, None)
            return None
        return hit

    def get(self, key: str) -> Optional[str]:
        with self._lock:
            hit = self._live(key)
            return None if hit is None else hit["value"]

    def set(self, key: str, value: str, nx: bool = False, ex: Optional[int] = None) -> Optional[str]:
        with self._lock:
            if nx and self._live(key) is not None:
                return None
            self._data[key] = {"value": str(value), "exp": time.time() + ex if ex else 0}
            return "OK"

    def delete(self, key: str) -> int:
        with self._lock:
            return 1 if self._data.pop(key, None) is not None else 0

    # alias used in docs/tests
    del_ = delete

    def incr(self, key: str, ex_seconds: Optional[int] = None) -> int:
        with self._lock:
            hit = self._live(key)
            nxt = (int(hit["value"]) if hit and str(hit["value"]).lstrip("-").isdigit() else 0) + 1
            exp = hit["exp"] if hit and hit.get("exp") else (time.time() + ex_seconds if ex_seconds else 0)
            self._data[key] = {"value": str(nxt), "exp": exp}
            return nxt

    def apply_outcome(self, key: str, base_arms: Dict[str, Any], apply_fn: Callable[[Dict[str, Any]], Dict[str, Any]], ttl_seconds: Optional[int] = None) -> Dict[str, Any]:
        with self._lock:
            hit = self._live(key)
            state = None
            if hit:
                try:
                    state = json.loads(hit["value"])
                except Exception:
                    state = None
            out = apply_fn(state if state is not None else base_arms)
            self._data[key] = {"value": json.dumps(out, separators=(",", ":")), "exp": time.time() + ttl_seconds if ttl_seconds else 0}
            return out


class RedisStore:
    def __init__(self, url: str, token: str, prefix: str = "powgate:"):
        if not url or not token:
            raise ValueError("RedisStore requires url and token")
        self.url = url
        self.token = token
        self.prefix = prefix

    def _key(self, key: str) -> str:
        return self.prefix + key

    def command(self, *args: Any) -> Any:
        req = urllib.request.Request(
            self.url,
            data=json.dumps(list(args)).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, dict) and data.get("error"):
            raise RuntimeError(str(data["error"]))
        return data.get("result") if isinstance(data, dict) else None

    def get(self, key: str) -> Optional[str]:
        v = self.command("GET", self._key(key))
        return None if v is None else str(v)

    def set(self, key: str, value: str, nx: bool = False, ex: Optional[int] = None) -> Optional[str]:
        args = ["SET", self._key(key), str(value)]
        if nx:
            args.append("NX")
        if ex:
            args += ["EX", str(int(ex))]
        v = self.command(*args)
        return None if v is None else str(v)

    def delete(self, key: str) -> Any:
        return self.command("DEL", self._key(key))

    del_ = delete

    def incr(self, key: str, ex_seconds: Optional[int] = None) -> int:
        return int(self.command("EVAL", INCR_SCRIPT, 1, self._key(key), str(ex_seconds or 0)))

    def apply_outcome(self, key: str, base_arms: Dict[str, Any], apply_fn: Callable[[Dict[str, Any]], Dict[str, Any]], ttl_seconds: Optional[int] = None) -> Dict[str, Any]:
        raw = self.get(key)
        try:
            state = json.loads(raw) if raw else None
        except Exception:
            state = None
        prev = state if state is not None else base_arms
        out = apply_fn(prev)
        prev_arms = (prev or {}).get("arms", {}) if isinstance(prev, dict) else {}
        if (prev or {}).get("model") == "contextual" or out.get("model") == "contextual" or not all(
            isinstance(v, list) and len(v) == 2 for v in prev_arms.values()
        ):
            args = ["SET", self._key(key), json.dumps(out, separators=(",", ":"))]
            if ttl_seconds:
                args += ["EX", str(int(ttl_seconds))]
            self.command(*args)
            return out
        keys = set((prev or {}).get("arms", {}).keys()) | set(out.get("arms", {}).keys())
        changed = []
        for k in keys:
            a = (prev or {}).get("arms", {}).get(k, [0, 0])
            b = out.get("arms", {}).get(k, [0, 0])
            if abs(a[0] - b[0]) > 1e-9 or abs(a[1] - b[1]) > 1e-9:
                changed.append((k, b[0] - a[0], b[1] - a[1]))
        if len(changed) == 1:
            d, inc_a, inc_b = changed[0]
            base_json = json.dumps({"arms": base_arms.get("arms", {}), "raisedAt": 0}, separators=(",", ":"))
            v = self.command(
                "EVAL", ARM_SCRIPT, 1, self._key(key),
                str(d), str(inc_a), str(inc_b), str(out.get("raisedAt") or 0), str(ttl_seconds or 604800), base_json,
            )
            try:
                return json.loads(str(v))
            except Exception:
                return out
        args = ["SET", self._key(key), json.dumps(out, separators=(",", ":"))]
        if ttl_seconds:
            args += ["EX", str(int(ttl_seconds))]
        self.command(*args)
        return out
