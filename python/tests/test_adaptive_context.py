import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from powgate import (  # noqa: E402
    Gate, MemoryAuditLog, MemoryStore, Request, compare_policies, simulate,
)
from powgate.challenge import solver_source  # noqa: E402
from powgate.gate import ip_subnet, solve_pow  # noqa: E402
from powgate.policy import (  # noqa: E402
    apply_outcome, context_vector, empty_arms_state, is_suspicious_ua, normalize_adaptive,
    recommend_difficulty, reward_for,
)

SECRET = "context-test-secret-0123456789"
CFG = normalize_adaptive({"enabled": True, "shadow": False, "base": 4, "min": 4, "max": 5, "cooldownMs": 0, "model": "contextual"})


class RewardTests(unittest.TestCase):
    def test_reward_shaping(self):
        self.assertAlmostEqual(reward_for("passed", 4, CFG, solve_ms=0), 1.0)
        r5 = reward_for("passed", 5, CFG, solve_ms=1500)
        self.assertAlmostEqual(r5, 1.0 - 0.1 - 0.3, places=6)
        self.assertEqual(reward_for("passed", 4, CFG, solve_ms=100, bot_like=True), 0.0)
        self.assertEqual(reward_for("abandoned", 5, CFG, bot_like=True), 1.0)
        self.assertEqual(reward_for("abandoned", 5, CFG, bot_like=False), 0.0)
        self.assertEqual(reward_for("invalid", 4, CFG, bot_like=True), 1.0)
        self.assertGreater(reward_for("passed", 4, CFG, solve_ms=50), reward_for("passed", 4, CFG, solve_ms=1500))

    def test_abandon_updates_arm_but_invalid_does_not_by_default(self):
        base = empty_arms_state(CFG)
        x = context_vector({"suspiciousUa": True, "pressure": True})
        s1 = apply_outcome(base, 5, "abandoned", CFG, 10, context=x)
        self.assertNotEqual(s1["arms"]["5"]["b"], base["arms"]["5"]["b"])
        self.assertAlmostEqual(s1["arms"]["5"]["b"][0] - base["arms"]["5"]["b"][0], 4.0 * 1.0)
        s2 = apply_outcome(base, 4, "invalid", CFG, 10, context=[1.0, 0, 0, 0])
        self.assertEqual(s2["arms"]["4"]["b"], base["arms"]["4"]["b"])
        cfg_learn = normalize_adaptive({**CFG, "learnFromFailures": True})
        s3 = apply_outcome(base, 4, "invalid", cfg_learn, 10, context=[1.0, 0, 0, 0])
        self.assertEqual(s3["arms"]["4"]["b"], base["arms"]["4"]["b"])  # human-like invalid: reward 0 -> b unchanged? A changed
        self.assertNotEqual(s3["arms"]["4"]["A"], base["arms"]["4"]["A"])
        cfg_no = normalize_adaptive({**CFG, "learnAbandons": False})
        self.assertEqual(apply_outcome(base, 5, "abandoned", cfg_no, 10, context=x)["arms"]["5"]["A"], base["arms"]["5"]["A"])

    def test_contextual_learns_bot_high_human_low(self):
        state = empty_arms_state(CFG)
        rng = lambda: 0.37
        bot = {"hasPass": False, "violations": 0, "suspiciousUa": True, "pressure": True}
        human = {"hasPass": False, "violations": 0, "suspiciousUa": False, "pressure": False}
        for i in range(40):
            state = apply_outcome(state, 4, "passed", CFG, 0, context=context_vector(bot), solve_ms=1500)  # bot passes d4: reward 0
            state = apply_outcome(state, 5, "abandoned", CFG, 0, context=context_vector(bot))
            state = apply_outcome(state, 4, "passed", CFG, 0, context=context_vector(human), solve_ms=80)     # human passes d4
            state = apply_outcome(state, 5, "abandoned", CFG, 0, context=context_vector(human))
        d_bot, r_bot = recommend_difficulty(bot, state, CFG, 1_000_000, rng)
        d_human, r_human = recommend_difficulty(human, state, CFG, 1_000_000, rng)
        self.assertEqual((d_bot, r_bot), (5, "bandit"))
        self.assertEqual((d_human, r_human), (4, "baseline"))

    def test_thompson_model_still_supported_and_state_migrates(self):
        cfg_t = normalize_adaptive({**CFG, "model": "thompson"})
        s = empty_arms_state(cfg_t)
        self.assertEqual(s["model"], "thompson")
        s = apply_outcome(s, 4, "passed", cfg_t, 0, solve_ms=50)
        self.assertGreater(s["arms"]["4"][0], 6.0)
        # contextual normalizer migrates legacy Beta pairs into priors
        mig = json.dumps({"arms": {"4": [10, 2], "5": [1, 4]}, "raisedAt": 0})
        from powgate.policy import normalize_arms_state
        st = normalize_arms_state(mig, CFG)
        self.assertIsInstance(st["arms"]["4"], dict)
        self.assertAlmostEqual(st["arms"]["4"]["b"][0] / 8.0, 10 / 12)

    def test_suspicious_ua_feature(self):
        self.assertTrue(is_suspicious_ua(""))
        self.assertTrue(is_suspicious_ua("python-requests/2.31"))
        self.assertTrue(is_suspicious_ua("curl/8.4.0"))
        self.assertFalse(is_suspicious_ua("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"))
        self.assertEqual(context_vector({"suspiciousUa": True, "pressure": False, "violations": 2}), [1.0, 1.0, 0.0, 1.0])


class GateSignalTests(unittest.TestCase):
    def _challenge(self, gate, ip="203.0.113.20", ua="Mozilla/5.0 (Macintosh)"):
        req = Request(path="/private", peer_ip=ip, headers={"user-agent": ua})
        d = gate.decide(req)
        self.assertEqual(d["action"], "challenge")
        resp = gate.challenge(req, d)
        html = resp.body.decode()
        cfg = json.loads(re.search(r"window\.__POWGATE__=(\{.*?\});</script>", html, re.S).group(1))
        seed = [c.split(";")[0] for c in resp.set_cookies if c.startswith("powgate_seed=")][0]
        return cfg, seed, d

    def test_timeout_report_is_not_a_violation_and_updates_arms(self):
        audit = MemoryAuditLog()
        gate = Gate(secret=SECRET, difficulty=2, rateLimit=False, adaptive={"enabled": True, "shadow": False, "base": 2, "min": 2, "max": 3, "cooldownMs": 0}, auditSink=audit)
        cfg, seed, d = self._challenge(gate)
        self.assertEqual(len(d["ctxVector"]), 4)
        r = gate.handle_endpoint(Request(method="POST", path="/__powgate/verify", headers={"cookie": seed, "content-type": "application/json"}, body=json.dumps({"report": "timeout", "ms": 4321}).encode(), peer_ip="203.0.113.20"))
        self.assertEqual(r.status, 200)
        self.assertEqual(json.loads(r.body), {"recorded": True})
        stats = gate.stats_json()
        self.assertEqual((stats["abandoned"], stats["failed"], stats["passed"]), (1, 0, 0))
        self.assertEqual(gate.store.get(f"viol:{gate.hash_id('203.0.113.20')}"), None)
        events = [e for e in audit.entries if e["type"] == "gate.challenge.abandon"]
        self.assertEqual(len(events), 1)
        self.assertEqual((events[0]["reason"], events[0]["difficulty"], events[0]["ms"]), ("timeout", 2, 4321))
        bucket = gate.hash_id(ip_subnet("203.0.113.20"))
        arms = gate.store.get(f"arms:{bucket}")
        self.assertIsNotNone(arms)
        self.assertEqual(json.loads(arms)["model"], "contextual")

    def test_verify_records_solve_ms(self):
        audit = MemoryAuditLog()
        gate = Gate(secret=SECRET, difficulty=2, rateLimit=False, adaptive={"enabled": True, "shadow": False, "base": 2, "min": 2, "max": 3, "cooldownMs": 0}, auditSink=audit)
        cfg, seed, _ = self._challenge(gate)
        counter = solve_pow(cfg["nonce"], 2)
        r = gate.handle_endpoint(Request(method="POST", path="/__powgate/verify", headers={"cookie": seed, "content-type": "application/json"}, body=json.dumps({"counter": str(counter), "ms": 123}).encode(), peer_ip="203.0.113.20"))
        self.assertEqual(r.status, 200)
        stats = gate.stats_json()
        self.assertEqual(stats["solveMs"], {"count": 1, "avgMs": 123})
        ev = [e for e in audit.entries if e["type"] == "gate.verify" and e.get("ok")][0]
        self.assertEqual(ev["solveMs"], 123)

    def test_shadow_persists_in_shared_store_across_workers(self):
        store = MemoryStore()
        g1 = Gate(secret=SECRET, difficulty=2, rateLimit=False, adaptive={"enabled": False, "shadow": True, "base": 2, "min": 2, "max": 3}, store=store)
        g2 = Gate(secret=SECRET, difficulty=2, rateLimit=False, adaptive={"enabled": False, "shadow": True, "base": 2, "min": 2, "max": 3}, store=store)
        g1.handle_endpoint(Request(path="/__powgate/stats"))
        for i in range(3):
            g1.decide(Request(path="/private", peer_ip=f"203.0.113.{30 + i}", headers={"user-agent": "curl/8"}))
        s2 = g2.stats_json()
        self.assertEqual(s2["shadow"]["buckets"], 1)
        self.assertEqual(s2["mode"], "shadow")
        self.assertEqual(s2["adaptiveModel"], "contextual")
        # a fresh worker with the same store sees the shadow data
        g3 = Gate(secret=SECRET, difficulty=2, rateLimit=False, adaptive={"enabled": False, "shadow": True, "base": 2, "min": 2, "max": 3}, store=store)
        self.assertEqual(g3.stats_json()["shadow"]["buckets"], 1)

    def test_solver_reports_friction(self):
        src = solver_source()
        self.assertIn("report('timeout')", src)
        self.assertIn("report('give_up')", src)
        self.assertIn("ms: Date.now() - t0", src)
        self.assertIn("keepalive: true", src)


class SimulatorTests(unittest.TestCase):
    def test_contextual_beats_thompson_fixed_in_simulation(self):
        report = compare_policies(buckets=8, requests=80, seeds=2)
        p = report["policies"]
        self.assertGreater(p["contextual"]["utility"], p["thompson"]["utility"])
        self.assertGreater(p["contextual"]["utility"], p["fixed5"]["utility"])
        self.assertGreater(p["contextual"]["utility"], p["fixed4"]["utility"])
        self.assertLess(p["contextual"]["humanAbandonRate"], p["fixed5"]["humanAbandonRate"])
        self.assertLess(p["contextual"]["botPassRate"], p["thompson"]["botPassRate"])
        self.assertEqual(set(p["policies"] if False else p.keys()), {"fixed4", "fixed5", "thompson", "contextual"})
        one = simulate("contextual", buckets=4, requests=20, seed=3)
        self.assertEqual(one["requests"], 80)
        self.assertEqual(one, simulate("contextual", buckets=4, requests=20, seed=3))

    def test_sim_cli(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT)}
        r = subprocess.run([sys.executable, "-m", "powgate", "sim", "--buckets", "4", "--requests", "20", "--seeds", "1"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertIn("contextual", data["policies"])


if __name__ == "__main__":
    unittest.main()
