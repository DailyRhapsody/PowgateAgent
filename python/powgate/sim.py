"""Offline simulator for difficulty policies (fixed / Thompson / contextual).

Synthetic traffic: buckets are human-heavy or bot-heavy. Human hash rate ~620 kH/s with
lognormal patience; bots have JS-capable solvers at ~45 kH/s with a 3.5 s budget, and show
suspicious-UA / request-pressure features with high probability. No production traffic needed.

Utility (higher is better):
    human_pass_rate - 0.5*human_abandon_rate - 0.0002*human_avg_ms - bot_pass_rate
"""
from __future__ import annotations

import math
import random
from typing import Any, Dict, List, Optional

from .policy import (
    apply_outcome, context_vector, empty_arms_state, normalize_adaptive, normalize_arms_state,
    recommend_difficulty,
)

HUMAN_HASH_RATE = 620_000.0
BOT_BUDGET_MS = 3500.0
HUMAN_PATIENCE_MEDIAN_MS = 5000.0
HUMAN_PATIENCE_SIGMA = 0.5


def _sim_time_ms(difficulty: int, hash_rate: float, rng: random.Random) -> float:
    mean_hashes = float(16 ** int(difficulty))
    u = max(rng.random(), 1e-12)
    hashes = -mean_hashes * math.log(u)
    return hashes / hash_rate * 1000.0


def _rate(rng: random.Random, median: float, sigma: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, rng.lognormvariate(math.log(median), sigma)))


def simulate(model: str = "contextual", buckets: int = 8, requests: int = 60, seed: int = 7) -> Dict[str, Any]:
    rng = random.Random(seed)
    cfg = normalize_adaptive({"enabled": True, "shadow": False, "base": 4, "min": 4, "max": 5, "cooldownMs": 0, "model": model})
    profiles = [{"botShare": 0.85 if i % 2 else 0.1} for i in range(buckets)]
    states: List[Dict[str, Any]] = [empty_arms_state(cfg) for _ in range(buckets)]
    human = {"visits": 0, "passed": 0, "abandoned": 0, "ms": 0.0}
    bot = {"visits": 0, "passed": 0, "blocked": 0}
    chosen = {4: 0, 5: 0}

    for bi, prof in enumerate(profiles):
        for _ in range(requests):
            is_bot = rng.random() < prof["botShare"]
            suspicious = rng.random() < (0.8 if is_bot else 0.01)
            pressure = rng.random() < (0.65 if is_bot else 0.05)
            features = {"hasPass": False, "violations": 0, "suspiciousUa": suspicious, "pressure": pressure}
            ctx = context_vector(features)
            if model == "fixed4":
                d = 4
            elif model == "fixed5":
                d = 5
            else:
                d, _reason = recommend_difficulty(features, states[bi], cfg, 0.0, rng.random)
            chosen[d] = chosen.get(d, 0) + 1
            kind: str
            solve_ms: float
            if is_bot:
                rate = _rate(rng, 45_000.0, 0.4, 8_000.0, 150_000.0)
                t = _sim_time_ms(d, rate, rng)
                bot["visits"] += 1
                if t <= BOT_BUDGET_MS:
                    kind, solve_ms = "passed", t
                    bot["passed"] += 1
                else:
                    kind, solve_ms = "abandoned", BOT_BUDGET_MS
                    bot["blocked"] += 1
            else:
                patience = _rate(rng, HUMAN_PATIENCE_MEDIAN_MS, HUMAN_PATIENCE_SIGMA, 800.0, 30000.0)
                t = _sim_time_ms(d, HUMAN_HASH_RATE, rng)
                human["visits"] += 1
                if t <= patience:
                    kind, solve_ms = "passed", t
                    human["passed"] += 1
                    human["ms"] += t
                else:
                    kind, solve_ms = "abandoned", patience
                    human["abandoned"] += 1
                    human["ms"] += patience
            states[bi] = apply_outcome(states[bi], d, kind, cfg, 0.0, context=ctx, solve_ms=solve_ms if kind == "passed" else None)

    hv = max(1, human["visits"])
    bv = max(1, bot["visits"])
    human_pass_rate = human["passed"] / hv
    human_abandon_rate = human["abandoned"] / hv
    human_avg_ms = human["ms"] / hv
    bot_pass_rate = bot["passed"] / bv
    utility = human_pass_rate - 0.5 * human_abandon_rate - 0.0002 * human_avg_ms - bot_pass_rate
    return {
        "model": model, "seed": seed, "buckets": buckets, "requests": requests * buckets,
        "humanPassRate": round(human_pass_rate, 4),
        "humanAbandonRate": round(human_abandon_rate, 4),
        "humanAvgMs": round(human_avg_ms, 1),
        "botPassRate": round(bot_pass_rate, 4),
        "botBlockedRate": round(bot["blocked"] / bv, 4),
        "utility": round(utility, 4),
        "difficulties": {str(k): v for k, v in sorted(chosen.items())},
    }


def compare(models: Optional[List[str]] = None, buckets: int = 8, requests: int = 60, seeds: int = 3) -> Dict[str, Any]:
    models = models or ["fixed4", "fixed5", "thompson", "contextual"]
    out: Dict[str, Any] = {"buckets": buckets, "requestsPerBucket": requests, "seeds": seeds, "policies": {}}
    for m in models:
        runs = [simulate(m, buckets=buckets, requests=requests, seed=11 + i) for i in range(seeds)]
        keys = ("humanPassRate", "humanAbandonRate", "humanAvgMs", "botPassRate", "botBlockedRate", "utility")
        agg: Dict[str, Any] = {k: round(sum(r[k] for r in runs) / len(runs), 4) for k in keys}
        agg["minUtility"] = round(min(r["utility"] for r in runs), 4)
        out["policies"][m] = agg
    return out
