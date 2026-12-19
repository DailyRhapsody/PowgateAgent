"""Difficulty policy: contextual linear Thompson sampling + guardrails (with legacy Beta Thompson model).

Reward redesign (v2.2):
  - reward comes from measured visitor friction, not just "did PoW verify":
    passed:  reward = clamp(1 - cost*(d-base) - frictionWeight * min(1, solveMs / humanBudgetMs), 0, 1)
    abandoned (client reported timeout / give_up): reward = 0 (real human friction signal)
    invalid proof: reward = 0, only learned when learnFromFailures=True
  - contextual model (default): Bayesian linear reward model per arm over context features
    x = [1, suspiciousUa, pressure, hasViolations]; Thompson sampling of theta with covariance.
  - thompson model: legacy Beta arms over solve success (kept for comparison / rollback).
"""

from __future__ import annotations

import json
import math
import random
import re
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
    "learnAbandons": True,
    "model": "contextual",
    "humanBudgetMs": 1500,
    "frictionWeight": 0.3,
}

MODELS = ("contextual", "thompson")
CONTEXT_DIM = 4
PRIOR_STRENGTH = 8.0
EXPLORE_SIGMA = 0.5
BASE_PRIOR_MEAN = 6.0 / 7.0
OTHER_PRIOR_MEAN = 0.5

_SUSPICIOUS_UA = re.compile(
    r"curl|wget|python-requests|python-urllib|aiohttp|httpx|scrapy|go-http-client|okhttp|java/|libwww|"
    r"httpclient|headlesschrome|phantomjs|axios|node-fetch|undici|postmanruntime|insomnia",
    re.I,
)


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
    cfg["learnAbandons"] = cfg.get("learnAbandons") is not False
    model = cfg.get("model")
    cfg["model"] = model if model in MODELS else "contextual"
    try:
        budget = float(cfg.get("humanBudgetMs"))
        cfg["humanBudgetMs"] = budget if math.isfinite(budget) and budget >= 50 else 1500.0
    except Exception:
        cfg["humanBudgetMs"] = 1500.0
    cfg["humanBudgetMs"] = min(60000.0, cfg["humanBudgetMs"])
    try:
        fw = float(cfg.get("frictionWeight"))
        cfg["frictionWeight"] = fw if math.isfinite(fw) else 0.3
    except Exception:
        cfg["frictionWeight"] = 0.3
    cfg["frictionWeight"] = max(0.0, min(1.0, cfg["frictionWeight"]))
    return cfg


def ladder(cfg: Dict[str, Any]) -> List[int]:
    return list(range(int(cfg["min"]), int(cfg["max"]) + 1))


def is_suspicious_ua(ua: Any) -> bool:
    """Empty UA or known script/HTTP-client UA. Used only as a learning feature, never as a bypass."""
    text = "" if ua is None else str(ua)
    if not text.strip():
        return True
    return bool(_SUSPICIOUS_UA.search(text))


def context_vector(features: Optional[Dict[str, Any]]) -> List[float]:
    f = features or {}
    try:
        violations = int(f.get("violations") or 0)
    except Exception:
        violations = 0
    return [
        1.0,
        1.0 if f.get("suspiciousUa") else 0.0,
        1.0 if f.get("pressure") else 0.0,
        1.0 if violations > 0 else 0.0,
    ]


def _eye() -> List[List[float]]:
    return [[1.0 if i == j else 0.0 for j in range(CONTEXT_DIM)] for i in range(CONTEXT_DIM)]


def _new_contextual_arm(prior_mean: float) -> Dict[str, Any]:
    a = [[PRIOR_STRENGTH * (1.0 if i == j else 0.0) for j in range(CONTEXT_DIM)] for i in range(CONTEXT_DIM)]
    b = [PRIOR_STRENGTH * prior_mean] + [0.0] * (CONTEXT_DIM - 1)
    return {"A": a, "b": b}


def _prior_mean_for(d: int, cfg: Dict[str, Any]) -> float:
    return BASE_PRIOR_MEAN if d == int(cfg["base"]) else OTHER_PRIOR_MEAN


def empty_arms_state(cfg: Dict[str, Any]) -> Dict[str, Any]:
    if cfg.get("model") == "thompson":
        arms = {}
        for d in ladder(cfg):
            arms[str(d)] = [6.0, 1.0] if d == cfg["base"] else [1.0, 1.0]
        return {"v": 2, "model": "thompson", "arms": arms, "raisedAt": 0}
    arms = {str(d): _new_contextual_arm(_prior_mean_for(d, cfg)) for d in ladder(cfg)}
    return {"v": 2, "model": "contextual", "arms": arms, "raisedAt": 0}


def _valid_matrix(m: Any) -> bool:
    if not isinstance(m, list) or len(m) != CONTEXT_DIM:
        return False
    for row in m:
        if not isinstance(row, list) or len(row) != CONTEXT_DIM:
            return False
        for x in row:
            if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(float(x)):
                return False
    return True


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
    if not isinstance(arms, dict):
        return out
    stored_model = obj.get("model")
    if cfg.get("model") == "thompson":
        # accept matching model or legacy state without "model" (Beta pairs)
        if stored_model not in (None, "thompson"):
            return out
        for d in ladder(cfg):
            pair = arms.get(str(d))
            if isinstance(pair, list) and len(pair) == 2:
                try:
                    a, b = float(pair[0]), float(pair[1])
                except Exception:
                    continue
                if math.isfinite(a) and math.isfinite(b) and a > 0 and b > 0:
                    out["arms"][str(d)] = [a, b]
    else:
        if stored_model not in (None, "contextual"):
            return out
        for d in ladder(cfg):
            arm = arms.get(str(d))
            mean = _prior_mean_for(d, cfg)
            if isinstance(arm, dict) and _valid_matrix(arm.get("A")):
                bvec = arm.get("b")
                if isinstance(bvec, list) and len(bvec) == CONTEXT_DIM and all(
                    not isinstance(x, bool) and isinstance(x, (int, float)) and math.isfinite(float(x)) for x in bvec
                ):
                    out["arms"][str(d)] = {"A": [[float(x) for x in row] for row in arm["A"]], "b": [float(x) for x in bvec]}
                continue
            if isinstance(arm, list) and len(arm) == 2:
                # migrate legacy Beta pair into a contextual prior with the same mean
                try:
                    a, b = float(arm[0]), float(arm[1])
                    if a > 0 and b > 0 and math.isfinite(a) and math.isfinite(b):
                        mean = a / (a + b)
                except Exception:
                    pass
                out["arms"][str(d)] = _new_contextual_arm(mean)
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


def sample_normal(rng: Callable[[], float]) -> float:
    u1 = max(float(rng()), 1e-12)
    u2 = float(rng())
    return math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)


def _invert(a: List[List[float]]) -> Optional[List[List[float]]]:
    n = len(a)
    aug = [list(a[i]) + [1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]
    for col in range(n):
        pivot = max(range(col, n), key=lambda r: abs(aug[r][col]))
        if abs(aug[pivot][col]) < 1e-12:
            return None
        aug[col], aug[pivot] = aug[pivot], aug[col]
        pv = aug[col][col]
        aug[col] = [v / pv for v in aug[col]]
        for r in range(n):
            if r != col and aug[r][col] != 0.0:
                f = aug[r][col]
                aug[r] = [vr - f * vc for vr, vc in zip(aug[r], aug[col])]
    return [row[n:] for row in aug]


def contextual_score(arm: Dict[str, Any], x: List[float], rng: Callable[[], float]) -> float:
    ainv = _invert(arm["A"])
    if ainv is None:
        ainv = _eye()
    mean = [sum(ainv[i][j] * arm["b"][j] for j in range(CONTEXT_DIM)) for i in range(CONTEXT_DIM)]
    mean_dot = sum(mean[i] * x[i] for i in range(CONTEXT_DIM))
    quad = sum(x[i] * sum(ainv[i][j] * x[j] for j in range(CONTEXT_DIM)) for i in range(CONTEXT_DIM))
    quad = max(0.0, quad)
    return mean_dot + EXPLORE_SIGMA * math.sqrt(quad) * sample_normal(rng)


def recommend_difficulty(features: Dict[str, Any], state: Dict[str, Any], cfg: Dict[str, Any], now_ms: float, rng: Optional[Callable[[], float]] = None) -> Tuple[int, str]:
    if features.get("hasPass"):
        return int(cfg["base"]), "pass"
    if int(features.get("violations") or 0) >= int(cfg["violationsToEscalate"]):
        return int(cfg["max"]), "violations"
    if not cfg.get("enabled") and not cfg.get("shadow"):
        return int(cfg["base"]), "disabled"
    rng = rng or random.random
    x = context_vector(features)
    arms = (state or {}).get("arms") or {}
    contextual = cfg.get("model") != "thompson"
    best = int(cfg["base"])
    best_value = float("-inf")
    for d in ladder(cfg):
        if contextual:
            arm = arms.get(str(d))
            if not isinstance(arm, dict) or not _valid_matrix(arm.get("A")) or not isinstance(arm.get("b"), list):
                arm = _new_contextual_arm(_prior_mean_for(d, cfg))
            value = contextual_score(arm, x, rng) - arm_cost(d, cfg)
        else:
            pair = arms.get(str(d)) or ([6.0, 1.0] if d == cfg["base"] else [1.0, 1.0])
            value = sample_beta(pair[0], pair[1], rng) - arm_cost(d, cfg)
        if value > best_value:
            best_value = value
            best = d
    raised_at = float((state or {}).get("raisedAt") or 0)
    if best > int(cfg["base"]) and raised_at > 0 and now_ms - raised_at < float(cfg["cooldownMs"]):
        return int(cfg["base"]), "cooldown"
    return best, ("baseline" if best == int(cfg["base"]) else "bandit")


def reward_for(kind: str, difficulty: int, cfg: Dict[str, Any], solve_ms: Optional[float] = None, bot_like: bool = False) -> float:
    """Site-owner value of one outcome.

    Human-like context: solved quickly = +, abandoned/invalid = friction (0).
    Bot-like context (suspicious UA / request pressure / recent violations): blocked (abandoned
    or invalid) = +1, got through = 0. This is what makes the policy raise difficulty for bots
    without punishing normal visitors.
    """
    if kind == "passed":
        if bot_like:
            return 0.0
        friction = arm_cost(difficulty, cfg)
        if solve_ms is not None:
            try:
                ms = float(solve_ms)
                if math.isfinite(ms) and ms >= 0:
                    friction += float(cfg["frictionWeight"]) * min(1.0, ms / float(cfg["humanBudgetMs"]))
            except Exception:
                pass
        return max(0.0, min(1.0, 1.0 - friction))
    if kind in ("abandoned", "invalid"):
        return 1.0 if bot_like else 0.0
    return 0.0


def normalize_outcome(outcome: Any) -> str:
    if outcome is True:
        return "passed"
    if outcome is False:
        return "invalid"
    if isinstance(outcome, str):
        return outcome if outcome in ("passed", "abandoned", "invalid") else "invalid"
    if isinstance(outcome, dict):
        kind = outcome.get("kind") or ("passed" if outcome.get("success") else "invalid")
        return kind if kind in ("passed", "abandoned", "invalid") else "invalid"
    return "invalid"


def apply_outcome(state: Any, difficulty: int, outcome: Any, cfg: Dict[str, Any], now_ms: float, context: Optional[List[float]] = None, solve_ms: Optional[float] = None) -> Dict[str, Any]:
    d = clamp_difficulty(difficulty, 2, 6)
    nxt = normalize_arms_state(state, cfg)
    key = str(d)
    if key not in nxt["arms"]:
        return nxt
    kind = normalize_outcome(outcome)
    if kind == "abandoned" and not cfg.get("learnAbandons"):
        return nxt
    if kind == "invalid" and not cfg.get("learnFromFailures"):
        return nxt
    x = list(context) if isinstance(context, list) and len(context) == CONTEXT_DIM else [1.0, 0.0, 0.0, 0.0]
    x = [float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0.0 for v in x]
    bot_like = x[1] >= 0.5 or x[2] >= 0.5 or x[3] >= 0.5
    reward = reward_for(kind, d, cfg, solve_ms if kind == "passed" else None, bot_like=bot_like)
    if cfg.get("model") == "thompson":
        a, b = nxt["arms"][key]
        nxt["arms"][key] = [a + reward, b + (1.0 - reward)]
    else:
        arm = nxt["arms"][key]
        weight = 4.0  # observation precision (noise sigma = 0.5)
        for i in range(CONTEXT_DIM):
            for j in range(CONTEXT_DIM):
                arm["A"][i][j] += weight * x[i] * x[j]
            arm["b"][i] += weight * reward * x[i]
    if kind == "passed" and d > int(cfg["base"]):
        nxt["raisedAt"] = max(float(nxt.get("raisedAt") or 0), float(now_ms))
    return nxt


def expected_hashes(difficulty: int) -> int:
    return 16 ** max(0, min(10, int(difficulty)))
