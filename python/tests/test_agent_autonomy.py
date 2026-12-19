import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from powgate import (  # noqa: E402
    AutonomousAgent, FileAuditLog, MemoryAuditLog, analyze, apply_proposal,
    audit_applied, audit_proposal, build_candidates, policy_hash, propose, validate_change,
)
from powgate.autonomy import (  # noqa: E402
    DEFAULT_AUTONOMY, default_agent_state, evaluate_rollback, filter_auto_approvable,
    observations_from_audit, prepare_autonomous_proposal,
)

SECRET = "py-agent-test-secret-0123456789"
ENV = {**os.environ, "PYTHONPATH": str(ROOT)}


def base_policy(extra=None):
    gate = {"secret": SECRET, "difficulty": 4, "rateLimit": {"limit": 100, "windowMs": 60000}}
    if extra:
        gate.update(extra)
    return {"upstream": "http://127.0.0.1:3000", "gate": gate}


def high_pressure_stats(extra=None):
    s = {"challenged": 50, "passed": 1, "failed": 0, "rateLimited": 30, "allowed": 5, "denied": 0}
    if extra:
        s.update(extra)
    return s


class AgentRuleTests(unittest.TestCase):
    def test_validate_change_guardrails(self):
        gate = base_policy()["gate"]
        self.assertIn("not agent-editable", validate_change(gate, {"path": "difficulty", "from": 4, "to": 2}))
        self.assertIn("not agent-editable", validate_change(gate, {"path": "allowIps", "from": [], "to": ["0.0.0.0/0"]}))
        self.assertIn("not agent-editable", validate_change(gate, {"path": "secret", "from": SECRET, "to": "x"}))
        self.assertIn("outside allowed range", validate_change({"rateLimit": {"limit": 100}}, {"path": "rateLimit.limit", "from": 100, "to": 1_000_000}))
        self.assertIn("must be a boolean", validate_change(gate, {"path": "adaptive.shadow", "from": False, "to": "yes"}))
        self.assertIsNone(validate_change(gate, {"path": "adaptive.shadow", "from": False, "to": True}))

    def test_propose_bootstrap_and_apply_requires_approval(self):
        policy = base_policy()
        analysis = analyze(policy, {})
        self.assertTrue(any(f["code"] == "no-shadow-data" for f in analysis["findings"]))
        self.assertEqual([c["path"] for c in build_candidates(policy, {})], ["adaptive.shadow"])
        p = propose(policy, {}, now=123)
        self.assertEqual(p["changes"][0]["path"], "adaptive.shadow")
        self.assertEqual(p["newPolicy"]["gate"]["adaptive"]["shadow"], True)
        self.assertEqual(p["basePolicyHash"], policy_hash(policy))
        self.assertEqual(p["brain"], "heuristic")
        denied = apply_proposal(policy, p)
        self.assertFalse(denied["ok"])
        self.assertIn("approval required", denied["error"])
        applied = apply_proposal(policy, p, approve=True, approved_by="tester")
        self.assertTrue(applied["ok"])
        self.assertTrue(applied["policy"]["gate"]["adaptive"]["shadow"])
        self.assertNotIn("adaptive", policy["gate"])

    def test_shadow_promotion_thresholds_and_selection(self):
        policy = base_policy({"adaptive": {"enabled": False, "shadow": True}})
        weak = propose(policy, {"stats": {"shadow": {"buckets": 5, "higher": 4, "reasons": {"bandit": 4}}}})
        self.assertEqual(weak["changes"], [])
        strong = propose(policy, {"stats": {"challenged": 200, "passed": 60, "failed": 5, "rateLimited": 0, "shadow": {"buckets": 25, "higher": 8, "reasons": {"bandit": 6, "violations": 2}}}})
        self.assertEqual(sorted(c["path"] for c in strong["changes"]), ["adaptive.enabled", "adaptive.shadow"])
        applied = apply_proposal(policy, strong, approve=True)
        self.assertTrue(applied["ok"])
        self.assertTrue(applied["policy"]["gate"]["adaptive"]["enabled"])
        self.assertFalse(applied["policy"]["gate"]["adaptive"]["shadow"])
        # weak evidence rejected by autonomous filter
        pair = {"changes": [{"path": "adaptive.enabled", "from": False, "to": True}, {"path": "adaptive.shadow", "from": True, "to": False}]}
        verdict = filter_auto_approvable(pair, default_agent_state(), {"shadow": {"buckets": 12, "higher": 4}}, now=1000)
        self.assertFalse(verdict["ok"])
        self.assertIn("shadow evidence too weak", verdict["reason"])

    def test_prepare_picks_one_action_and_respects_evidence(self):
        policy = base_policy()
        stats = high_pressure_stats()
        p = propose(policy, {"stats": stats}, min_shadow_buckets=DEFAULT_AUTONOMY["minShadowBuckets"], min_shadow_higher=DEFAULT_AUTONOMY["minShadowHigher"])
        picked = prepare_autonomous_proposal(policy, p, default_agent_state(), stats, now=1000)
        self.assertTrue(picked["ok"])
        self.assertEqual([c["path"] for c in picked["proposal"]["changes"]], ["adaptive.shadow"])
        self.assertEqual(picked["proposal"]["newPolicy"]["gate"]["rateLimit"]["limit"], 100)
        policy2 = base_policy({"adaptive": {"enabled": False, "shadow": True}})
        p2 = propose(policy2, {"stats": stats}, min_shadow_buckets=20, min_shadow_higher=5)
        picked2 = prepare_autonomous_proposal(policy2, p2, default_agent_state(), stats, now=1000)
        self.assertTrue(picked2["ok"])
        self.assertEqual([c["path"] for c in picked2["proposal"]["changes"]], ["rateLimit.limit"])
        self.assertEqual(picked2["proposal"]["newPolicy"]["gate"]["rateLimit"]["limit"], 150)
        weak = filter_auto_approvable({"changes": [{"path": "rateLimit.limit", "from": 100, "to": 150}]}, default_agent_state(), {"challenged": 500, "rateLimited": 20}, now=1000)
        self.assertFalse(weak["ok"])
        # never tightens
        self.assertFalse(filter_auto_approvable({"changes": [{"path": "rateLimit.limit", "from": 100, "to": 50}]}, default_agent_state(), stats, now=1000)["ok"])

    def test_apply_rejects_tampering(self):
        policy = base_policy()
        p = propose(policy, {})
        mutations = [
            lambda x: x["changes"][0].update({"path": "difficulty", "from": 4, "to": 2}),
            lambda x: x["changes"][0].update({"path": "rateLimit.limit", "from": 100, "to": 10}),
            lambda x: x["changes"][0].update({"from": True}),
            lambda x: x.update({"newPolicyHash": "0" * 64}),
            lambda x: x["newPolicy"]["gate"].update({"difficulty": 2}),
        ]
        for mutate in mutations:
            bad = json.loads(json.dumps(p))
            mutate(bad)
            res = apply_proposal(policy, bad, approve=True)
            self.assertFalse(res["ok"], bad["changes"][0])
        changed = base_policy()
        changed["gate"]["difficulty"] = 5
        stale = apply_proposal(changed, p, approve=True)
        self.assertFalse(stale["ok"])
        self.assertIn("policy has changed", stale["error"])

    def test_openai_brain_can_only_select_candidates(self):
        policy = base_policy()
        stats = high_pressure_stats()
        captured = {}

        def fake_brain(payload):
            captured["payload"] = payload
            return {"selectedPaths": ["rateLimit.limit", "difficulty", "makeMeAdmin"], "rationale": "Rate limiting rejects many requests."}

        p = propose(policy, {"stats": stats}, brain=fake_brain, brain_name="openai:m")
        self.assertEqual([c["path"] for c in p["changes"]], ["rateLimit.limit"])
        self.assertEqual(p["rationale"], "Rate limiting rejects many requests.")
        self.assertEqual(p["brain"], "openai:m")
        self.assertEqual(p["newPolicy"]["gate"]["difficulty"], 4)
        fallback = propose(policy, {"stats": stats}, brain=lambda payload: {"selectedPaths": None, "rationale": None, "error": "llm http 500"}, brain_name="openai:test")
        self.assertEqual(fallback["brainError"], "llm http 500")
        self.assertTrue(any(c["path"] == "rateLimit.limit" for c in fallback["changes"]))


class Harness:
    def __init__(self, policy, stats=None, now=1_000_000, auto=None):
        self.policy = json.loads(json.dumps(policy))
        self.stats = stats
        self.clock = now
        self.audit = MemoryAuditLog()
        self.saved = []
        self.notifications = []
        self.agent = AutonomousAgent(
            load_policy=lambda: self.policy,
            save_policy=lambda p: (self.saved.append(p), setattr(self, "policy", p)),
            audit=self.audit,
            fetch_observations=lambda: {"stats": self.stats},
            notify=lambda payload: self.notifications.append(payload),
            now=lambda: self.clock,
            auto=auto or {},
        )


class AutonomyTests(unittest.TestCase):
    def test_bootstrap_cooldown_apply_and_audit(self):
        h = Harness(base_policy(), stats=high_pressure_stats())
        s1 = h.agent.step()
        self.assertEqual(s1["status"], "applied")
        self.assertEqual([c["path"] for c in s1["changes"]], ["adaptive.shadow"])
        self.assertTrue(h.policy["gate"]["adaptive"]["shadow"])
        self.assertEqual(h.agent.get_state()["totalApplied"], 1)
        self.assertEqual(h.notifications[0]["type"], "applied")
        self.assertTrue(h.audit.verify()["ok"])
        types = [e["type"] for e in h.audit.entries]
        self.assertIn("agent.applied", types)
        self.assertTrue(any(e["type"] == "agent.applied" and e.get("autonomous") for e in h.audit.entries))
        s2 = h.agent.step()
        self.assertEqual(s2["status"], "noop")
        self.assertIn("cooldown", s2["reason"])
        self.assertEqual(h.policy["gate"]["rateLimit"]["limit"], 100)
        h.clock += DEFAULT_AUTONOMY["minIntervalMs"] + 1000
        s3 = h.agent.step()
        self.assertEqual(s3["status"], "applied")
        self.assertEqual([c["path"] for c in s3["changes"]], ["rateLimit.limit"])
        self.assertEqual(h.policy["gate"]["rateLimit"]["limit"], 150)
        watch = h.agent.get_state()["applied"][-1]
        self.assertEqual(watch["baseline"]["rateLimited"], 30)
        self.assertEqual(watch["watchUntil"], h.clock + DEFAULT_AUTONOMY["watchMs"])
        self.assertTrue(h.audit.verify()["ok"])

    def test_rollback_after_failure_spike_and_block(self):
        h = Harness(base_policy({"adaptive": {"enabled": False, "shadow": True}}), stats={"challenged": 100, "passed": 100, "failed": 0, "rateLimited": 30, "allowed": 0, "denied": 0})
        self.assertEqual(h.agent.step()["status"], "applied")
        self.assertEqual(h.policy["gate"]["rateLimit"]["limit"], 150)
        h.clock += 60_000
        h.stats = {"challenged": 300, "passed": 110, "failed": 40, "rateLimited": 30, "allowed": 0, "denied": 0}
        s2 = h.agent.step()
        self.assertEqual(s2["status"], "rolled-back")
        self.assertEqual(h.policy["gate"]["rateLimit"]["limit"], 100)
        self.assertEqual(len(h.agent.get_state()["applied"]), 0)
        self.assertGreater(h.agent.get_state()["blocked"]["rateLimit.limit"], h.clock)
        self.assertTrue(any(e["type"] == "agent.rollback" and "PoW failures spiked" in e.get("reason", "") for e in h.audit.entries))
        self.assertEqual(h.notifications[-1]["type"], "rollback")
        self.assertTrue(h.audit.verify()["ok"])
        h.clock += DEFAULT_AUTONOMY["minIntervalMs"] + 1000
        h.stats = {"challenged": 600, "passed": 120, "failed": 45, "rateLimited": 400, "allowed": 0, "denied": 0}
        s3 = h.agent.step()
        self.assertEqual(s3["status"], "noop")
        self.assertEqual(h.policy["gate"]["rateLimit"]["limit"], 100)

    def test_watch_expiry_and_rollback_edge_cases(self):
        h = Harness(base_policy({"adaptive": {"enabled": False, "shadow": True}}), stats=high_pressure_stats())
        self.assertEqual(h.agent.step()["status"], "applied")
        rec = h.agent.get_state()["applied"][0]
        h.clock += DEFAULT_AUTONOMY["watchMs"] + 1000
        h.stats = {"challenged": 120, "passed": 5, "failed": 1, "rateLimited": 70, "allowed": 10, "denied": 0}
        s = h.agent.step()
        self.assertNotEqual(s["status"], "rolled-back")
        self.assertFalse(any(r["id"] == rec["id"] for r in h.agent.get_state()["applied"]))
        self.assertTrue(any(r["id"] == rec["id"] and r["outcome"] == "watch-expired" for r in h.agent.get_state()["history"]))
        rec0 = {"baseline": {"failed": 100, "passed": 100, "rateLimited": 10, "challenged": 100}, "changes": []}
        self.assertIsNone(evaluate_rollback(rec0, {"failed": 5, "passed": 200, "rateLimited": 15, "challenged": 200}))
        self.assertIsNone(evaluate_rollback(rec0, {"failed": 105, "passed": 300, "rateLimited": 15, "challenged": 200}))
        rb = evaluate_rollback(rec0, {"failed": 140, "passed": 120, "rateLimited": 15, "challenged": 200})
        self.assertIsNotNone(rb)
        self.assertEqual(rb["metrics"]["failDelta"], 40)

    def test_dry_run_and_observations_from_audit(self):
        audit = MemoryAuditLog()
        audit.append({"type": "gate.decision", "action": "challenge"})
        audit.append({"type": "gate.decision", "action": "allow"})
        audit.append({"type": "gate.decision", "action": "rate-limit"})
        audit.append({"type": "gate.verify", "ok": True})
        audit.append({"type": "gate.verify", "ok": False})
        obs = observations_from_audit(audit.entries)
        self.assertEqual(obs["stats"], {"allowed": 1, "challenged": 1, "passed": 1, "failed": 1, "denied": 0, "rateLimited": 1})

        saved = []

        agent = AutonomousAgent(
            load_policy=lambda: base_policy(), save_policy=lambda p: saved.append(p),
            audit=MemoryAuditLog(), fetch_observations=lambda: {"stats": high_pressure_stats()},
            now=lambda: 5000, dry_run=True,
        )
        s = agent.step()
        self.assertEqual(s["status"], "dry-run")
        self.assertEqual(saved, [])
        self.assertTrue(any(e["type"] == "agent.proposal" for e in agent.audit.entries))


class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "powgate", *args], capture_output=True, text=True, env=ENV)

    def test_cli_agent_workflow_and_run_once(self):
        with tempfile.TemporaryDirectory() as d:
            policy_path = os.path.join(d, "policy.json")
            stats_path = os.path.join(d, "stats.json")
            proposal_path = os.path.join(d, "proposal.json")
            audit_path = os.path.join(d, "audit.jsonl")
            state_path = os.path.join(d, "state.json")
            with open(policy_path, "w") as f:
                json.dump(base_policy(), f)
            with open(stats_path, "w") as f:
                json.dump(high_pressure_stats(), f)

            r = self.run_cli("agent", "inspect", "--policy", policy_path, "--stats", stats_path)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(any(c["path"] == "rateLimit.limit" for c in json.loads(r.stdout)["candidates"]))

            r = self.run_cli("agent", "propose", "--policy", policy_path, "--stats", stats_path, "--out", proposal_path, "--audit", audit_path, "--by", "alice")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.exists(proposal_path))

            r = self.run_cli("agent", "apply", "--policy", policy_path, "--proposal", proposal_path, "--audit", audit_path)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("approval required", r.stderr)
            self.assertEqual(json.load(open(policy_path))["gate"]["rateLimit"]["limit"], 100)

            r = self.run_cli("agent", "apply", "--policy", policy_path, "--proposal", proposal_path, "--audit", audit_path, "--approve", "--by", "bob")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(json.loads(r.stdout)["ok"])
            self.assertTrue(json.load(open(policy_path))["gate"]["adaptive"]["shadow"])
            self.assertTrue(os.path.exists(policy_path + ".bak"))

            r = self.run_cli("agent", "verify", "--audit", audit_path)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual((json.loads(r.stdout)["ok"], json.loads(r.stdout)["count"]), (True, 2))

            text = open(audit_path).read()
            self.assertIn('"from":100', text)
            open(audit_path, "w").write(text.replace('"from":100', '"from":101'))
            r = self.run_cli("agent", "verify", "--audit", audit_path)
            self.assertEqual(r.returncode, 1)

        with tempfile.TemporaryDirectory() as d:
            policy_path = os.path.join(d, "p.json")
            stats_path = os.path.join(d, "s.json")
            audit_path = os.path.join(d, "a.jsonl")
            state_path = os.path.join(d, "st.json")
            with open(policy_path, "w") as f:
                json.dump(base_policy(), f)
            with open(stats_path, "w") as f:
                json.dump(high_pressure_stats(), f)
            r = self.run_cli("agent", "run", "--policy", policy_path, "--once")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("--audit", r.stderr)
            r = self.run_cli("agent", "run", "--policy", policy_path, "--stats", stats_path, "--audit", audit_path, "--state", state_path, "--once", "--dry-run")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["status"], "dry-run")
            self.assertNotIn("adaptive", json.load(open(policy_path))["gate"])
            r = self.run_cli("agent", "run", "--policy", policy_path, "--stats", stats_path, "--audit", audit_path, "--state", state_path, "--once")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["status"], "applied")
            self.assertTrue(json.load(open(policy_path))["gate"]["adaptive"]["shadow"])
            r = self.run_cli("agent", "run", "--policy", policy_path, "--stats", stats_path, "--audit", audit_path, "--state", state_path, "--once", "--min-interval", "0")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["status"], "applied")
            self.assertEqual(json.load(open(policy_path))["gate"]["rateLimit"]["limit"], 150)
            self.assertEqual(json.load(open(state_path))["totalApplied"], 2)


if __name__ == "__main__":
    unittest.main()
