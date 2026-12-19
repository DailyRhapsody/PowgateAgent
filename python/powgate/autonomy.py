"""Autonomous control-plane loop (Python port of the JS autonomy.js semantics).

observe -> propose -> auto-approve (strict rules) -> apply -> watch -> rollback.
All mutations go through the same guardrails and are written to the hash-chained audit log.
"""

from __future__ import annotations

import copy
import time
from typing import Any, Callable, Dict, List, Optional

from .agent import (
    _get_path, _heuristic_rationale, _set_path, analyze, apply_proposal, audit_applied,
    audit_proposal, build_candidates, gate_root, heuristic_brain, policy_hash, propose,
)
from .audit import canonical_json

DEFAULT_AUTONOMY: Dict[str, Any] = {
    "minIntervalMs": 30 * 60_000,
    "minShadowBuckets": 20,
    "minShadowHigher": 5,
    "rateLimitMinRejects": 30,
    "rateLimitMinPressure": 0.10,
    "failureMinCount": 100,
    "failureMinRatio": 0.20,
    "watchMs": 60 * 60_000,
    "rollbackMinFailed": 20,
    "rollbackFailRatio": 0.25,
    "rollbackBlockMs": 6 * 60 * 60_000,
    "allowedPaths": ["adaptive.shadow", "adaptive.enabled", "rateLimit.limit", "adaptive.violationsToEscalate"],
}


def _now_ms() -> int:
    return int(time.time() * 1000)


def normalize_autonomy(inp: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = dict(DEFAULT_AUTONOMY)
    if inp:
        cfg.update({k: v for k, v in inp.items() if v is not None})
    for k in list(DEFAULT_AUTONOMY.keys()):
        if k == "allowedPaths":
            if not isinstance(cfg.get(k), list):
                cfg[k] = list(DEFAULT_AUTONOMY[k])
            continue
        v = cfg.get(k)
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            cfg[k] = DEFAULT_AUTONOMY[k]
    return cfg


def default_agent_state() -> Dict[str, Any]:
    return {
        "version": 1, "lastCycleAt": 0, "lastAppliedAt": 0, "totalCycles": 0, "totalApplied": 0,
        "applied": [], "blocked": {}, "history": [],
    }


def normalize_agent_state(raw: Any) -> Dict[str, Any]:
    base = default_agent_state()
    if not isinstance(raw, dict):
        return base

    def num(v: Any) -> int:
        try:
            return int(v)
        except Exception:
            return 0

    return {
        "version": 1,
        "lastCycleAt": num(raw.get("lastCycleAt")),
        "lastAppliedAt": num(raw.get("lastAppliedAt")),
        "totalCycles": num(raw.get("totalCycles")),
        "totalApplied": num(raw.get("totalApplied")),
        "applied": [r for r in raw.get("applied", []) if isinstance(r, dict) and isinstance(r.get("changes"), list)] if isinstance(raw.get("applied"), list) else [],
        "blocked": dict(raw.get("blocked")) if isinstance(raw.get("blocked"), dict) else {},
        "history": list(raw.get("history", []))[-200:] if isinstance(raw.get("history"), list) else [],
    }


def snapshot_stats(stats: Any) -> Optional[Dict[str, int]]:
    if not isinstance(stats, dict):
        return None
    n = lambda k: int(stats.get(k) or 0) if isinstance(stats.get(k), (int, float)) and not isinstance(stats.get(k), bool) else 0
    return {k: n(k) for k in ("challenged", "passed", "failed", "rateLimited", "allowed", "denied")}


def observations_from_audit(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    stats = {"allowed": 0, "challenged": 0, "passed": 0, "failed": 0, "denied": 0, "rateLimited": 0}
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        if e.get("type") == "gate.decision":
            action = e.get("action")
            if action == "challenge":
                stats["challenged"] += 1
            elif action == "allow":
                stats["allowed"] += 1
            elif action == "deny":
                stats["denied"] += 1
            elif action == "rate-limit":
                stats["rateLimited"] += 1
        elif e.get("type") == "gate.verify":
            if e.get("ok"):
                stats["passed"] += 1
            else:
                stats["failed"] += 1
    return {"stats": stats}


def cooldown_reason(state: Dict[str, Any], now: int, cfg: Dict[str, Any]) -> Optional[str]:
    last = int(state.get("lastAppliedAt") or 0)
    if last and now - last < int(cfg["minIntervalMs"]):
        remaining = int(cfg["minIntervalMs"] - (now - last))
        return f"cooldown ({max(1, (remaining + 999) // 1000)}s remaining)"
    return None


def filter_auto_approvable(proposal: Dict[str, Any], state: Optional[Dict[str, Any]] = None, stats: Optional[Dict[str, Any]] = None, now: Optional[int] = None, auto: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = normalize_autonomy(auto)
    state = normalize_agent_state(state)
    now = _now_ms() if now is None else now
    changes = proposal.get("changes") if isinstance(proposal, dict) and isinstance(proposal.get("changes"), list) else []
    if not changes:
        return {"ok": False, "reason": "no-candidates"}
    cd = cooldown_reason(state, now, cfg)
    if cd:
        return {"ok": False, "reason": cd}
    for c in changes:
        path = c.get("path")
        if path not in cfg["allowedPaths"]:
            return {"ok": False, "reason": f"path {path} is not auto-applicable"}
        until = state.get("blocked", {}).get(path)
        if isinstance(until, (int, float)) and until > now:
            import datetime
            iso = datetime.datetime.utcfromtimestamp(until / 1000).strftime("%Y-%m-%dT%H:%M:%SZ")
            return {"ok": False, "reason": f"path {path} is blocked after a rollback until {iso}"}

    paths = sorted(c["path"] for c in changes)
    is_shadow_boot = len(paths) == 1 and paths[0] == "adaptive.shadow" and changes[0].get("to") is True
    by_path = {c["path"]: c for c in changes}
    is_promotion = len(paths) == 2 and paths[0] == "adaptive.enabled" and paths[1] == "adaptive.shadow" and by_path["adaptive.enabled"].get("to") is True and by_path["adaptive.shadow"].get("to") is False
    if is_shadow_boot:
        return {"ok": True, "reason": "observe-only bootstrap"}
    if is_promotion:
        shadow = (stats or {}).get("shadow") or {}
        buckets = int(shadow.get("buckets") or 0)
        higher = int(shadow.get("higher") or 0)
        if buckets < int(cfg["minShadowBuckets"]) or higher < int(cfg["minShadowHigher"]):
            return {"ok": False, "reason": f"shadow evidence too weak for autonomous promotion (buckets={buckets}<{cfg['minShadowBuckets']} or higher={higher}<{cfg['minShadowHigher']})"}
        return {"ok": True, "reason": f"promotion supported by shadow evidence ({higher}/{buckets})"}
    if len(paths) != 1:
        return {"ok": False, "reason": "autonomous mode only applies a single knob change or the shadow->adaptive promotion pair"}
    c = changes[0]
    if c["path"] == "rateLimit.limit":
        if c["to"] < c["from"]:
            return {"ok": False, "reason": "autonomous mode never tightens the public rate limit"}
        rejected = int((stats or {}).get("rateLimited") or 0)
        challenged = int((stats or {}).get("challenged") or 0)
        total = rejected + challenged
        pressure = rejected / total if total else 0.0
        if rejected < int(cfg["rateLimitMinRejects"]) or pressure < float(cfg["rateLimitMinPressure"]):
            return {"ok": False, "reason": f"rate-limit evidence too weak (rejected={rejected}, pressure={pressure * 100:.1f}%)"}
        return {"ok": True, "reason": f"rate-limit pressure {pressure * 100:.1f}% over {rejected} rejections"}
    if c["path"] == "adaptive.violationsToEscalate":
        if c["to"] <= c["from"]:
            return {"ok": False, "reason": "autonomous mode only raises the escalation threshold"}
        failed = int((stats or {}).get("failed") or 0)
        passed = int((stats or {}).get("passed") or 0)
        ratio = failed / (failed + passed) if (failed + passed) else 0.0
        if failed < int(cfg["failureMinCount"]) or ratio < float(cfg["failureMinRatio"]):
            return {"ok": False, "reason": f"failure evidence too weak (failed={failed}, ratio={ratio * 100:.1f}%)"}
        return {"ok": True, "reason": f"PoW failure ratio {ratio * 100:.1f}% over {failed} failures"}
    if c["path"] == "adaptive.shadow":
        return {"ok": False, "reason": "turning shadow off alone is not auto-applicable (must be paired with enabling adaptive)"}
    return {"ok": False, "reason": f"path {c['path']} has no autonomous rule"}


def prepare_autonomous_proposal(policy: Dict[str, Any], proposal: Dict[str, Any], state: Optional[Dict[str, Any]] = None, stats: Optional[Dict[str, Any]] = None, now: Optional[int] = None, auto: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = normalize_autonomy(auto)
    state = normalize_agent_state(state)
    now = _now_ms() if now is None else now
    changes = proposal.get("changes") if isinstance(proposal, dict) and isinstance(proposal.get("changes"), list) else []
    if not changes:
        return {"ok": False, "reason": "no-candidates"}
    cd = cooldown_reason(state, now, cfg)
    if cd:
        return {"ok": False, "reason": cd}
    by_path = {c["path"]: c for c in changes}
    en = by_path.get("adaptive.enabled")
    sh = by_path.get("adaptive.shadow")
    groups: List[List[Dict[str, Any]]] = []
    if en and sh and en.get("to") is True and sh.get("to") is False:
        groups.append([en, sh])
    if sh and sh.get("to") is True:
        groups.append([sh])
    for c in changes:
        if c["path"] in ("rateLimit.limit", "adaptive.violationsToEscalate"):
            groups.append([c])
    seen = set()
    reasons: List[str] = []
    for group in groups:
        key = "|".join(f"{c['path']}:{c['from']}->{c['to']}" for c in group)
        if key in seen:
            continue
        seen.add(key)
        verdict = filter_auto_approvable({"changes": group}, state, stats, now, cfg)
        if not verdict["ok"]:
            reasons.append(verdict["reason"])
            continue
        nxt = copy.deepcopy(policy)
        gate = gate_root(nxt)
        for c in group:
            _set_path(gate, c["path"], c["to"])
        trimmed = dict(proposal)
        trimmed["changes"] = group
        trimmed["newPolicy"] = nxt
        trimmed["newPolicyHash"] = policy_hash(nxt)
        trimmed["id"] = f"{proposal.get('id')}-{'+'.join(c['path'] for c in group)}"
        return {"ok": True, "reason": verdict["reason"], "proposal": trimmed, "group": group}
    return {"ok": False, "reason": "; ".join(reasons) if reasons else "no autonomous rule matched", "reasons": reasons}


def evaluate_rollback(record: Dict[str, Any], snapshot: Optional[Dict[str, Any]], auto: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    cfg = normalize_autonomy(auto)
    if not isinstance(record, dict) or not isinstance(record.get("baseline"), dict) or not snapshot:
        return None
    b = record["baseline"]
    fail_delta = snapshot["failed"] - int(b.get("failed", 0))
    pass_delta = snapshot["passed"] - int(b.get("passed", 0))
    rej_delta = snapshot["rateLimited"] - int(b.get("rateLimited", 0))
    ch_delta = snapshot["challenged"] - int(b.get("challenged", 0))
    if fail_delta < 0 or pass_delta < 0 or rej_delta < 0 or ch_delta < 0:
        return None
    total = fail_delta + pass_delta
    ratio = fail_delta / total if total else 0.0
    if fail_delta >= int(cfg["rollbackMinFailed"]) and ratio >= float(cfg["rollbackFailRatio"]):
        return {"reason": f"PoW failures spiked after change: +{fail_delta} failed vs +{pass_delta} passed ({ratio * 100:.1f}% failure ratio)", "metrics": {"failDelta": fail_delta, "passDelta": pass_delta, "failRatio": ratio}}
    return None


def build_reverse_proposal(policy: Dict[str, Any], record: Dict[str, Any], now: int) -> Dict[str, Any]:
    nxt = copy.deepcopy(policy)
    gate = gate_root(nxt)
    for c in record["changes"]:
        _set_path(gate, c["path"], c["from"])
    return {
        "version": 1, "guardrailsVersion": 1, "id": f"rollback-{record.get('id', 'unknown')}", "createdAt": now,
        "basePolicyHash": policy_hash(policy), "newPolicyHash": policy_hash(nxt),
        "changes": [{"path": c["path"], "from": c["to"], "to": c["from"], "reason": f"rollback of {c['path']}", "confidence": 1} for c in record["changes"]],
        "rationale": "automatic rollback after metric degradation", "newPolicy": nxt, "findings": [],
    }


class AutonomousAgent:
    """Observe -> propose -> auto-approve -> apply -> watch -> rollback.

    Dependencies are injected (load_policy/save_policy/audit/fetch_observations/notify)
    so it runs in the CLI and in tests without filesystem coupling.
    """

    def __init__(self, *, load_policy: Callable[[], Dict[str, Any]], save_policy: Callable[[Dict[str, Any]], None], audit: Any, fetch_observations: Callable[[], Dict[str, Any]], notify: Optional[Callable[[Dict[str, Any]], None]] = None, now: Optional[Callable[[], int]] = None, state: Any = None, auto: Optional[Dict[str, Any]] = None, brain: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None, brain_name: Optional[str] = None, dry_run: bool = False, policy_label: str = "policy", log: Optional[Callable[[str], None]] = None) -> None:
        if not callable(load_policy) or not callable(save_policy):
            raise ValueError("autonomous agent requires load_policy and save_policy")
        if audit is None or not hasattr(audit, "append"):
            raise ValueError("autonomous agent requires an audit log")
        if not callable(fetch_observations):
            raise ValueError("autonomous agent requires fetch_observations")
        self.load_policy = load_policy
        self.save_policy = save_policy
        self.audit = audit
        self.fetch_observations = fetch_observations
        self.notify = notify
        self.now = now or _now_ms
        self.state = normalize_agent_state(state)
        self.auto = normalize_autonomy(auto or {})
        self.brain = brain
        self.brain_name = brain_name
        self.dry_run = dry_run
        self.policy_label = policy_label
        self.log = log or (lambda line: None)

    def _audit(self, type_: str, payload: Dict[str, Any]) -> None:
        try:
            self.audit.append({"type": type_, **payload})
        except Exception as err:  # noqa: BLE001
            self.log(f"audit append failed: {err}")

    def _notify(self, payload: Dict[str, Any]) -> None:
        if not self.notify:
            return
        try:
            self.notify(payload)
        except Exception as err:  # noqa: BLE001
            self.log(f"notify failed: {err}")
            self._audit("agent.notify_failed", {"error": str(err), "payloadType": payload.get("type")})

    def _finalize(self, summary: Dict[str, Any]) -> Dict[str, Any]:
        self.state["history"] = self.state["history"][-200:]
        return summary

    def step(self) -> Dict[str, Any]:
        ts = self.now()
        self.state["totalCycles"] += 1
        self.state["lastCycleAt"] = ts
        policy = self.load_policy()
        observations = self.fetch_observations() or {}
        stats = observations.get("stats")
        snap = snapshot_stats(stats)

        still: List[Dict[str, Any]] = []
        for rec in self.state["applied"]:
            if int(rec.get("watchUntil") or 0) > ts:
                still.append(rec)
            else:
                self.state["history"].append({**rec, "expiredAt": ts, "outcome": "watch-expired"})
        self.state["applied"] = still

        for rec in list(self.state["applied"]):
            rb = evaluate_rollback(rec, snap, self.auto)
            if not rb:
                continue
            reverse = build_reverse_proposal(policy, rec, ts)
            res = apply_proposal(policy, reverse, approve=True, approved_by="agent:autonomy", now=ts)
            if not res.get("ok"):
                self._audit("agent.error", {"phase": "rollback", "by": "agent:autonomy", "at": ts, "proposalId": rec.get("id"), "error": res.get("error")})
                return self._finalize({"status": "rollback-failed", "error": res.get("error"), "ts": ts})
            if not self.dry_run:
                self.save_policy(res["policy"])
            self.state["applied"] = [r for r in self.state["applied"] if r is not rec]
            for c in rec["changes"]:
                self.state["blocked"][c["path"]] = ts + int(self.auto["rollbackBlockMs"])
            self.state["history"].append({**rec, "rolledBackAt": ts, "outcome": "rolled-back", "rollbackReason": rb["reason"]})
            self.state["lastAppliedAt"] = ts
            self._audit("agent.rollback", {"by": "agent:autonomy", "at": ts, "proposalId": rec.get("id"), "basePolicyHash": res["basePolicyHash"], "newPolicyHash": res["newPolicyHash"], "changes": res["applied"], "reason": rb["reason"], "metrics": rb["metrics"], "dryRun": self.dry_run})
            self._notify({"source": "powgate-agent", "type": "rollback", "policy": self.policy_label, "at": ts, "reason": rb["reason"], "changes": res["applied"], "newPolicyHash": res["newPolicyHash"]})
            return self._finalize({"status": "rollback-dry-run" if self.dry_run else "rolled-back", "rolledBack": True, "reason": rb["reason"], "changes": res["applied"], "ts": ts})

        proposal = propose(
            policy, observations, now=ts, brain=self.brain or heuristic_brain,
            brain_name=(self.brain_name or "custom") if self.brain else "heuristic",
            min_shadow_buckets=int(self.auto["minShadowBuckets"]), min_shadow_higher=int(self.auto["minShadowHigher"]),
        )
        if not proposal["changes"]:
            self._audit("agent.cycle", {"by": "agent:autonomy", "at": ts, "status": "noop", "reason": "no-candidates", "stats": snap})
            return self._finalize({"status": "noop", "reason": "no-candidates", "ts": ts})

        decision = prepare_autonomous_proposal(policy, proposal, self.state, stats, ts, self.auto)
        if not decision.get("ok"):
            self._audit("agent.noop", {"by": "agent:autonomy", "at": ts, "proposalId": proposal["id"], "reason": decision["reason"], "proposed": [{"path": c["path"], "from": c["from"], "to": c["to"]} for c in proposal["changes"]], "stats": snap})
            return self._finalize({"status": "noop", "reason": decision["reason"], "proposalId": proposal["id"], "changes": [{"path": c["path"], "from": c["from"], "to": c["to"]} for c in proposal["changes"]], "ts": ts})
        chosen = decision["proposal"]

        applied = apply_proposal(policy, chosen, approve=True, approved_by="agent:autonomy", now=ts)
        if not applied.get("ok"):
            self._audit("agent.error", {"phase": "apply", "by": "agent:autonomy", "at": ts, "proposalId": chosen["id"], "error": applied.get("error")})
            return self._finalize({"status": "apply-failed", "error": applied.get("error"), "ts": ts})

        prop_payload = {"by": "agent:autonomy", "at": ts, "proposalId": chosen["id"], "basePolicyHash": chosen["basePolicyHash"], "newPolicyHash": chosen["newPolicyHash"], "changes": [{"path": c["path"], "from": c["from"], "to": c["to"]} for c in chosen["changes"]], "rationale": chosen["rationale"], "brain": chosen.get("brain")}
        if self.dry_run:
            self._audit("agent.proposal", prop_payload)
            self._audit("agent.cycle", {"by": "agent:autonomy", "at": ts, "status": "dry-run", "proposalId": chosen["id"], "stats": snap})
            return self._finalize({"status": "dry-run", "proposalId": chosen["id"], "changes": applied["applied"], "ts": ts})

        self.save_policy(applied["policy"])
        self.state["lastAppliedAt"] = ts
        self.state["totalApplied"] += 1
        record = {"id": chosen["id"], "proposalId": chosen["id"], "appliedAt": ts, "watchUntil": ts + int(self.auto["watchMs"]), "changes": applied["applied"], "baseline": snap, "basePolicyHash": applied["basePolicyHash"], "newPolicyHash": applied["newPolicyHash"], "rationale": chosen["rationale"]}
        if snap:
            self.state["applied"].append(record)
        self.state["history"].append({**record, "outcome": "applied"})
        self._audit("agent.proposal", prop_payload)
        self._audit("agent.applied", {"by": "agent:autonomy", "at": ts, "proposalId": chosen["id"], "basePolicyHash": applied["basePolicyHash"], "newPolicyHash": applied["newPolicyHash"], "changes": applied["applied"], "rationale": chosen["rationale"], "autonomous": True})
        self._audit("agent.cycle", {"by": "agent:autonomy", "at": ts, "status": "applied", "proposalId": chosen["id"], "changes": applied["applied"], "stats": snap})
        self._notify({"source": "powgate-agent", "type": "applied", "policy": self.policy_label, "at": ts, "proposalId": chosen["id"], "changes": applied["applied"], "basePolicyHash": applied["basePolicyHash"], "newPolicyHash": applied["newPolicyHash"], "rationale": chosen["rationale"]})
        return self._finalize({"status": "applied", "proposalId": chosen["id"], "changes": applied["applied"], "newPolicyHash": applied["newPolicyHash"], "reason": decision["reason"], "ts": ts})

    def get_state(self) -> Dict[str, Any]:
        return self.state
