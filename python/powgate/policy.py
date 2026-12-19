"""Difficulty policy: same semantics as the JS src/policy.js (Thompson sampling + guardrails)."""

from __future__ import annotations

import json
import math
import random
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULT_ADAPTIVE = {
    "enabled": False,
    "shadow": True,
    "min": 4,
    "max": 5,
    "base": 4,
    "violationsToEscalate": 2,
    "cost": 0.1,
    "cooldownMs": 60 * 60 * 1000,
    "learnFromFailures": False,
}


def clamp_difficulty(d: Any, lo: int = 2, hi: int = 6) -> int:
    try:
        n = int(round(float(d)))
    except Exception:
        return 4
    if not math.isfinite(n):
        return 4
    return min(hi, max(lo, n))


def normalize_adaptive(inp: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = dict(DEFAULT_ADAPTIVE)
    if inp:
        cfg.update(inp)
    cfg["enabled"] = cfg.get("enabled") is True
    cfg["shadow"] = cfg.get("shadow") is not False
    cfg["base"] = clamp_difficulty(cfg.get("base"), 2, 6)
    cfg["max"] = clamp_difficulty(cfg.get("max"), cfg["base"], 6)
    cfg["min"] = clamp_difficulty(cfg.get("min"), 2, cfg["base"])
    try:
        raw_v = int(round(float(cfg.get("violationsToEscalate"))))
    except Exception:
        raw_v = 2
    cfg["violationsToEscalate"] = max(1, raw_v)
    try:
        cost = float(cfg.get("cost"))
        if not math.isfinite(cost):
            cost = 0.1
    except Exception:
        cost = 0.1
    cfg["cost"] = max(0.0, cost)
    try:
        cd = float(cfg.get("cooldownMs"))
        cfg["cooldownMs"] = max(0.0, cd) if math.isfinite(cd) else 0.0
    except Exception:
        cfg["cooldownMs"] = 0.0
    cfg["learnFromFailures"] = cfg.get("learnFromFailures") is True
    return cfg


def ladder(cfg: Dict[str, Any]) -> List[int]:
    return list(range(int(cfg["min"]), int(cfg["max"]) + 1))


def empty_arms_state(cfg: Dict[str, Any]) -> Dict[str, Any]:
    arms = {}
    for d in ladder(cfg):
        arms[str(d)] = [6, 1] if d == cfg["base"] else [1, 1]
    return {"arms": arms, "raisedAt": 0}


def normalize_arms_state(raw: Any, cfg: Dict[str, Any]) -> Dict[str, Any]:
    base = empty_arms_state(cfg)
    obj = raw
    if isinstance(raw, str):
        try:
            obj = json.loads(raw)
        except Exception:
            return base
    if not isinstance(obj, dict):
        return base
    out = empty_arms_state(cfg)
    arms = obj.get("arms")
    if isinstance(arms, dict):
        for d in ladder(cfg):
            pair = arms.get(str(d))
            if isinstance(pair, list) and len(pair) == 2:
                try:
                    a, b = float(pair[0]), float(pair[1])
                except Exception:
                    continue
                if math.isfinite(a) and math.isfinite(b) and a > 0 and b > 0:
                    out["arms"][str(d)] = [a, b]
    try:
        raised = float(obj.get("raisedAt", 0))
        if math.isfinite(raised) and raised > 0:
            out["raisedAt"] = raised
    except Exception:
        pass
    return out


def arm_cost(d: int, cfg: Dict[str, Any]) -> float:
    return float(cfg["cost"]) * (d - int(cfg["base"]))


def sample_beta(alpha: float, beta: float, rng: Callable[[], float] = random.random) -> float:
    a = max(0.01, float(alpha))
    b = max(0.01, float(beta))
    x = random.gammavariate(a, 1.0)
    y = random.gammavariate(b, 1.0)
    return x / (x + y) if (x + y) > 0 else 0.5


def recommend_difficulty(features: Dict[str, Any], state: Dict[str, Any], cfg: Dict[str, Any], now_ms: float, rng: Optional[Callable[[], float]] = None) -> Tuple[int, str]:
    if features.get("hasPass"):
        return int(cfg["base"]), "pass"
    if int(features.get("violations") or 0) >= int(cfg["violationsToEscalate"]):
        return int(cfg["max"]), "violations"
    if not cfg.get("enabled") and not cfg.get("shadow"):
        return int(cfg["base"]), "disabled"
    best = int(cfg["base"])
    best_value = float("-inf")
    arms = (state or {}).get("arms") or {}
    for d in ladder(cfg):
        pair = arms.get(str(d)) or ([6, 1] if d == cfg["base"] else [1, 1])
        value = sample_beta(pair[0], pair[1], rng or random.random) - arm_cost(d, cfg)
        if value > best_value:
            best_value = value
            best = d
    raised_at = float((state or {}).get("raisedAt") or 0)
    if best > int(cfg["base"]) and raised_at > 0 and now_ms - raised_at < float(cfg["cooldownMs"]):
        return int(cfg["base"]), "cooldown"
    return best, ("baseline" if best == int(cfg["base"]) else "bandit")


def apply_outcome(state: Any, difficulty: int, success: bool, cfg: Dict[str, Any], now_ms: float) -> Dict[str, Any]:
    d = clamp_difficulty(difficulty, 2, 6)
    nxt = normalize_arms_state(state, cfg)
    key = str(d)
    if key not in nxt["arms"]:
        return nxt
    if not success and not cfg.get("learnFromFailures"):
        return nxt
    a, b = nxt["arms"][key]
    reward = max(0.0, 1.0 - max(0.0, arm_cost(d, cfg))) if success else 0.0
    nxt["arms"][key] = [a + reward, b + (1.0 - reward)]
    if d > int(cfg["base"]):
        nxt["raisedAt"] = max(float(nxt.get("raisedAt") or 0), float(now_ms))
    return nxt


def expected_hashes(difficulty: int) -> int:
    return 16 ** max(0, min(10, int(difficulty)))
