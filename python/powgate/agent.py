"""Control-plane policy agent (Python, same rules/proposal format as the Node reference).

Observe stats/shadow data -> propose bounded policy changes -> require explicit approval
(or be driven by autonomy.py) -> apply with guardrails, hash checks, backups and audit.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

from .audit import canonical_json

GUARDRAILS_VERSION = 1
ALLOWED_PATHS = [
    "adaptive.enabled",
    "adaptive.shadow",
    "adaptive.violationsToEscalate",
    "adaptive.cooldownMs",
    "adaptive.cost",
    "rateLimit.limit",
    "verifyRateLimit.limit",
]
LIMITS: Dict[str, Dict[str, Any]] = {
    "adaptive.violationsToEscalate": {"min": 1, "max": 10, "integer": True},
    "adaptive.cooldownMs": {"min": 60_000, "max": 86_400_000, "integer": True},
    "adaptive.cost": {"min": 0, "max": 1, "integer": False},
    "rateLimit.limit": {"min": 5, "max": 100_000, "integer": True},
    "verifyRateLimit.limit": {"min": 1, "max": 1000, "integer": True},
}
BOOLEAN_DEFAULTS = {"adaptive.enabled": False, "adaptive.shadow": False}


def policy_hash(policy: Any) -> str:
    return hashlib.sha256(canonical_json(policy).encode("utf-8")).hexdigest()


def clone(value: Any) -> Any:
    return json.loads(json.dumps(value))


def gate_root(policy: Dict[str, Any]) -> Dict[str, Any]:
    g = policy.get("gate")
    return g if isinstance(g, dict) else policy


def _get_path(obj: Dict[str, Any], path: str) -> Any:
    cur: Any = obj
    for k in path.split("."):
        if not isinstance(cur, dict) or k not in cur:
            return None
        cur = cur[k]
    return cur


def _set_path(obj: Dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    cur = obj
    for k in parts[:-1]:
        if not isinstance(cur.get(k), dict):
            cur[k] = {}
        cur = cur[k]
    cur[parts[-1]] = value


def _effective(gate: Dict[str, Any], path: str) -> Any:
    v = _get_path(gate, path)
    if v is not None or (isinstance(gate, dict) and _has_path(gate, path)):
        return v
    if path in BOOLEAN_DEFAULTS:
        return BOOLEAN_DEFAULTS[path]
    return None


def _has_path(obj: Dict[str, Any], path: str) -> bool:
    cur: Any = obj
    for k in path.split("."):
        if not isinstance(cur, dict) or k not in cur:
            return False
        cur = cur[k]
    return True


def validate_change(gate: Dict[str, Any], change: Dict[str, Any]) -> Optional[str]:
    if not isinstance(change, dict) or not isinstance(change.get("path"), str):
        return "invalid change shape"
    path = change["path"]
    if path not in ALLOWED_PATHS:
        return f'path "{path}" is not agent-editable'
    current = _effective(gate, path)
    if canonical_json(current) != canonical_json(change.get("from")):
        return f"current value at {path} ({json.dumps(current)}) does not match change.from ({json.dumps(change.get('from'))})"
    limit = LIMITS.get(path)
    if limit:
        v = change.get("to")
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return f"{path} must be a finite number"
        if limit["integer"] and int(v) != v:
            return f"{path} must be an integer"
        if v < limit["min"] or v > limit["max"]:
            return f"{path}={v} is outside allowed range {limit['min']}..{limit['max']}"
    else:
        if not isinstance(change.get("to"), bool):
            return f"{path} must be a boolean"
    if path == "rateLimit.limit" and gate.get("rateLimit") is False:
        return "rateLimit is disabled (false); enabling it requires a manual policy edit"
    if path == "verifyRateLimit.limit" and gate.get("verifyRateLimit") is False:
        return "verifyRateLimit is disabled (false); enabling it requires a manual policy edit"
    return None


def analyze(policy: Dict[str, Any], observations: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    observations = observations or {}
    gate = gate_root(policy)
    stats = observations.get("stats")
    shadow = (stats or {}).get("shadow") or observations.get("shadow") or {}
    adaptive = gate.get("adaptive") if isinstance(gate.get("adaptive"), dict) else {}
    findings: List[Dict[str, Any]] = []
    buckets = int(shadow.get("buckets") or 0)
    higher = int(shadow.get("higher") or 0)

    if not stats:
        findings.append({"code": "no-stats", "severity": "info", "message": "No stats or shadow observations were supplied; only bootstrap proposals are possible."})
    else:
        challenged = int(stats.get("challenged") or 0)
        passed = int(stats.get("passed") or 0)
        failed = int(stats.get("failed") or 0)
        rate_limited = int(stats.get("rateLimited") or 0)
        findings.append({
            "code": "summary", "severity": "info",
            "message": f"challenged={challenged}, passed={passed}, failed={failed}, rateLimited={rate_limited}, mode={stats.get('mode', 'unknown')}",
            "evidence": {"challenged": challenged, "passed": passed, "failed": failed, "rateLimited": rate_limited, "allowed": int(stats.get("allowed") or 0), "denied": int(stats.get("denied") or 0)},
        })
        if rate_limited >= 20 and challenged > 0 and rate_limited / (challenged + rate_limited) > 0.05:
            findings.append({
                "code": "rate-limit-pressure", "severity": "warning",
                "message": f"Rate limiting rejects {100 * rate_limited / (challenged + rate_limited):.1f}% of gated requests; consider a higher limit if humans are being caught.",
                "evidence": {"rateLimited": rate_limited, "challenged": challenged},
            })
        if failed >= 50 and failed > passed:
            findings.append({
                "code": "pow-failures-high", "severity": "warning",
                "message": f"More PoW verifications fail ({failed}) than pass ({passed}); check client solver compatibility or escalation settings.",
                "evidence": {"failed": failed, "passed": passed},
            })

    if adaptive.get("enabled") is not True:
        if buckets == 0 and adaptive.get("shadow") is not True:
            findings.append({"code": "no-shadow-data", "severity": "info", "message": "Adaptive difficulty is off and no shadow data exists; start shadow observation before enabling it."})
        elif buckets == 0:
            findings.append({"code": "shadow-collecting", "severity": "info", "message": "Shadow observation is enabled but no buckets have been recorded yet."})
        else:
            findings.append({
                "code": "shadow-observed", "severity": "info",
                "message": f"Shadow buckets={buckets}, recommended above base={higher} ({100 * higher / buckets:.1f}%).",
                "evidence": {"buckets": buckets, "higher": higher, "reasons": shadow.get("reasons") or {}},
            })
    return {"findings": findings}


def _heuristic_rationale(candidates: List[Dict[str, Any]]) -> str:
    if not candidates:
        return "No policy changes: current observations do not cross any guardrail thresholds."
    return "; ".join(f"{c['path']}: {c['from']} -> {c['to']} ({c['reason']})" for c in candidates)


def build_candidates(policy: Dict[str, Any], observations: Optional[Dict[str, Any]] = None, opts: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    observations = observations or {}
    opts = opts or {}
    gate = gate_root(policy)
    stats = observations.get("stats") or None
    shadow = (stats or {}).get("shadow") or observations.get("shadow") or {}
    adaptive = gate.get("adaptive") if isinstance(gate.get("adaptive"), dict) else {}
    candidates: List[Dict[str, Any]] = []
    buckets = int(shadow.get("buckets") or 0)
    higher = int(shadow.get("higher") or 0)
    reasons = shadow.get("reasons") or {}

    if adaptive.get("enabled") is not True and adaptive.get("shadow") is not True:
        candidates.append({
            "path": "adaptive.shadow", "from": False, "to": True,
            "reason": "Adaptive difficulty is not enabled; turn on shadow observation to collect bucket-level recommendations without changing any visitor difficulty.",
            "confidence": 0.9, "evidence": {"shadowBuckets": buckets},
        })

    min_buckets = int(opts.get("minShadowBuckets", 10))
    min_higher = int(opts.get("minShadowHigher", 3))
    if adaptive.get("enabled") is not True and buckets >= min_buckets and higher >= min_higher:
        evidence = {"buckets": buckets, "higher": higher, "reasons": reasons}
        candidates.append({
            "path": "adaptive.enabled", "from": False, "to": True,
            "reason": f"Shadow data shows {higher}/{buckets} buckets would have been raised in difficulty; enable adaptive decisions.",
            "confidence": round(min(0.95, 0.6 + higher / max(1, buckets)), 2), "evidence": evidence,
        })
        candidates.append({
            "path": "adaptive.shadow", "from": adaptive.get("shadow") is True, "to": False,
            "reason": "Switch from observe-only to active decisions (paired with adaptive.enabled).",
            "confidence": 0.8, "evidence": evidence,
        })

    if stats and gate.get("rateLimit") is not False:
        rate_limited = int(stats.get("rateLimited") or 0)
        challenged = int(stats.get("challenged") or 0)
        total = rate_limited + challenged
        if rate_limited >= 20 and total > 0 and rate_limited / total > 0.05:
            rl = gate.get("rateLimit") if isinstance(gate.get("rateLimit"), dict) else {}
            cur = int(rl.get("limit", 120))
            nxt = min(100000, max(cur + 10, int(-(-cur * 1.5 // 1))))
            if nxt > cur:
                candidates.append({
                    "path": "rateLimit.limit", "from": cur, "to": nxt,
                    "reason": f"Rate limiting rejects {100 * rate_limited / total:.1f}% of gated requests; raise the per-IP limit conservatively (x1.5).",
                    "confidence": 0.6, "evidence": {"rateLimited": rate_limited, "challenged": challenged},
                })

    if adaptive.get("enabled") is True and stats:
        failed = int(stats.get("failed") or 0)
        passed = int(stats.get("passed") or 0)
        if failed >= 50 and failed > passed:
            cur = int(adaptive.get("violationsToEscalate", 2))
            nxt = min(10, cur + 1)
            if nxt > cur:
                candidates.append({
                    "path": "adaptive.violationsToEscalate", "from": cur, "to": nxt,
                    "reason": f"PoW failures ({failed}) exceed passes ({passed}); let one IP fail more times before its subnet bucket is raised.",
                    "confidence": 0.5, "evidence": {"failed": failed, "passed": passed},
                })
    return candidates


def heuristic_brain(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {"rationale": _heuristic_rationale(payload.get("candidates") or [])}


def create_openai_brain(url: Optional[str] = None, api_key: Optional[str] = None, model: Optional[str] = None, timeout: float = 20.0) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    endpoint = url or "https://api.openai.com/v1/chat/completions"

    def brain(payload: Dict[str, Any]) -> Dict[str, Any]:
        candidates = payload.get("candidates") or []
        if not candidates:
            return {"rationale": _heuristic_rationale(candidates)}
        policy = payload.get("policy") or {}
        gate = gate_root(policy)
        body = {
            "model": model or "gpt-4o-mini",
            "temperature": 0,
            "messages": [
                {"role": "system", "content": 'You are a conservative web-security reviewer. You may only choose a subset of the provided candidate policy changes and explain why in one short paragraph. Return strict JSON: {"selectedPaths": string[], "rationale": string}. Never invent paths or values.'},
                {"role": "user", "content": json.dumps({
                    "findings": payload.get("findings"), "candidates": candidates,
                    "policySummary": {"difficulty": gate.get("difficulty"), "adaptive": gate.get("adaptive")},
                    "observations": (payload.get("observations") or {}).get("stats"),
                }, separators=(",", ":"))},
            ],
        }
        req = urllib.request.Request(endpoint, data=json.dumps(body).encode("utf-8"), method="POST", headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {api_key}"} if api_key else {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            content = data["choices"][0]["message"]["content"]
            start = content.find("{")
            end = content.rfind("}")
            parsed = json.loads(content[start:end + 1] if start >= 0 and end >= 0 else content)
            selected = parsed.get("selectedPaths") if isinstance(parsed.get("selectedPaths"), list) else None
            if selected is not None:
                selected = [p for p in selected if isinstance(p, str)]
            rationale = parsed.get("rationale") if isinstance(parsed.get("rationale"), str) else None
            return {"selectedPaths": selected, "rationale": rationale[:2000] if rationale else None}
        except Exception as err:  # noqa: BLE001
            return {"selectedPaths": None, "rationale": None, "error": str(err)}
    return brain


def propose(policy: Dict[str, Any], observations: Optional[Dict[str, Any]] = None, *, now: Optional[int] = None, brain: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None, brain_name: Optional[str] = None, min_shadow_buckets: int = 10, min_shadow_higher: int = 3) -> Dict[str, Any]:
    observations = observations or {}
    now_ms = int(time.time() * 1000) if now is None else now
    analysis = analyze(policy, observations)
    candidates = build_candidates(policy, observations, {"minShadowBuckets": min_shadow_buckets, "minShadowHigher": min_shadow_higher})
    brain_out = None
    if brain is not None:
        try:
            brain_out = brain({"policy": policy, "observations": observations, "findings": analysis["findings"], "candidates": candidates})
        except Exception:  # noqa: BLE001
            brain_out = None
    chosen = candidates
    if isinstance(brain_out, dict) and isinstance(brain_out.get("selectedPaths"), list):
        allowed = {c["path"] for c in candidates}
        wanted = {p for p in brain_out["selectedPaths"] if p in allowed}
        chosen = [c for c in candidates if c["path"] in wanted]
    rationale = None
    if isinstance(brain_out, dict) and isinstance(brain_out.get("rationale"), str) and brain_out["rationale"].strip():
        rationale = brain_out["rationale"].strip()
    if not rationale:
        rationale = _heuristic_rationale(chosen)

    next_policy = clone(policy)
    gate = gate_root(next_policy)
    for c in chosen:
        _set_path(gate, c["path"], c["to"])

    base_hash = policy_hash(policy)
    new_hash = policy_hash(next_policy)
    changes = [{k: c[k] for k in ("path", "from", "to", "reason", "confidence", "evidence") if k in c} for c in chosen]
    pid = hashlib.sha256(canonical_json({"basePolicyHash": base_hash, "newPolicyHash": new_hash, "changes": [[c["path"], c["from"], c["to"]] for c in changes]}).encode("utf-8")).hexdigest()
    proposal: Dict[str, Any] = {
        "version": 1, "guardrailsVersion": GUARDRAILS_VERSION, "id": pid, "createdAt": now_ms,
        "basePolicyHash": base_hash, "newPolicyHash": new_hash, "changes": changes,
        "rationale": rationale, "brain": (brain_name or "custom") if brain is not None else "heuristic",
        "findings": analysis["findings"], "newPolicy": next_policy,
    }
    if isinstance(brain_out, dict) and brain_out.get("error"):
        proposal["brainError"] = brain_out["error"]
    return proposal


def apply_proposal(current_policy: Dict[str, Any], proposal: Dict[str, Any], approve: bool = False, approved_by: str = "unknown", now: Optional[int] = None) -> Dict[str, Any]:
    if not isinstance(proposal, dict):
        return {"ok": False, "error": "proposal missing"}
    if approve is not True:
        return {"ok": False, "error": "approval required: pass --approve after reviewing the proposal"}
    current_hash = policy_hash(current_policy)
    if current_hash != proposal.get("basePolicyHash"):
        return {"ok": False, "error": "policy has changed since the proposal was created; re-run propose"}
    changes = proposal.get("changes")
    if not isinstance(changes, list):
        return {"ok": False, "error": "proposal has no changes list"}
    nxt = clone(current_policy)
    gate = gate_root(nxt)
    for change in changes:
        err = validate_change(gate, change)
        if err:
            return {"ok": False, "error": f"guardrail rejected {change.get('path')}: {err}"}
        _set_path(gate, change["path"], change["to"])
    new_hash = policy_hash(nxt)
    if proposal.get("newPolicyHash") and new_hash != proposal["newPolicyHash"]:
        return {"ok": False, "error": "recomputed policy hash does not match proposal.newPolicyHash"}
    if proposal.get("newPolicy") is not None and canonical_json(nxt) != canonical_json(proposal["newPolicy"]):
        return {"ok": False, "error": "recomputed policy does not match proposal.newPolicy"}
    return {
        "ok": True,
        "applied": [{"path": c["path"], "from": c["from"], "to": c["to"]} for c in changes],
        "policy": nxt,
        "basePolicyHash": current_hash,
        "newPolicyHash": new_hash,
        "approvedBy": approved_by,
        "at": int(time.time() * 1000) if now is None else now,
    }


def audit_proposal(audit: Any, proposal: Dict[str, Any], by: str = "powgate-agent", at: Optional[int] = None) -> Any:
    if audit is None:
        return None
    return audit.append({
        "type": "agent.proposal", "by": by, "at": at if at is not None else int(time.time() * 1000),
        "proposalId": proposal.get("id"), "basePolicyHash": proposal.get("basePolicyHash"),
        "newPolicyHash": proposal.get("newPolicyHash"),
        "changes": [{"path": c["path"], "from": c["from"], "to": c["to"]} for c in proposal.get("changes", [])],
        "rationale": proposal.get("rationale"), "brain": proposal.get("brain"),
    })


def audit_applied(audit: Any, result: Dict[str, Any], proposal: Optional[Dict[str, Any]], by: str = "unknown", at: Optional[int] = None) -> Any:
    if audit is None:
        return None
    return audit.append({
        "type": "agent.applied", "by": by, "at": at if at is not None else result.get("at", int(time.time() * 1000)),
        "proposalId": (proposal or {}).get("id"), "basePolicyHash": result.get("basePolicyHash"),
        "newPolicyHash": result.get("newPolicyHash"), "changes": result.get("applied"),
        "rationale": (proposal or {}).get("rationale"),
    })
