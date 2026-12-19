import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from powgate import (  # noqa: E402
    Gate, MemoryAuditLog, FileAuditLog, MemoryStore, Request, canonical_json,
    ip_in_cidr, normalize_ip, solve_pow, verify_pow, ip_subnet,
)
from powgate.gate import GateConfigError, hash_gate_options  # noqa: E402
from powgate.wsgi import PowGateWSGI  # noqa: E402
from powgate.asgi import PowGateASGI  # noqa: E402

SECRET = "python-port-test-secret-0123456789"
CFG_RE = re.compile(r"window\.__POWGATE__=(\{.*?\});</script>", re.S)


def cookie_from(resp, name):
    for c in resp.set_cookies:
        if c.startswith(name + "="):
            return c.split(";", 1)[0]
    return ""


def solve_from_challenge(html):
    cfg = json.loads(CFG_RE.search(html).group(1))
    counter = solve_pow(cfg["nonce"], cfg["difficulty"])
    assert counter is not None
    return cfg, counter


class TokenAndIpTests(unittest.TestCase):
    def setUp(self):
        self.gate = Gate(secret=SECRET, difficulty=2, auditSink=None)

    def test_tokens_roundtrip_utf8_and_tamper(self):
        now = self.gate.clock()
        token = self.gate.sign_token("pass", {"e": now + 60_000, "r": "abc", "note": "中文"})
        payload = self.gate.verify_token("pass", token)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["note"], "中文")
        body, sig = token.rsplit(".", 1)
        self.assertIsNone(self.gate.verify_token("pass", body + "." + ("0" * len(sig))))
        self.assertIsNone(self.gate.verify_token("seed", token))
        expired = self.gate.sign_token("pass", {"e": now - 1, "r": "x"})
        self.assertIsNone(self.gate.verify_token("pass", expired))

    def test_cidr_ipv4_mapped_and_ipv6(self):
        self.assertEqual(normalize_ip("::ffff:10.1.2.3"), "10.1.2.3")
        self.assertTrue(ip_in_cidr("::ffff:10.1.2.3", "10.0.0.0/8"))
        self.assertTrue(ip_in_cidr("2001:db8:1:2::1", "2001:db8:1:2::/64"))
        self.assertFalse(ip_in_cidr("2001:db8:1:3::1", "2001:db8:1:2::/64"))
        self.assertTrue(ip_in_cidr("2001:db8::1", "2001:db8::1"))
        self.assertEqual(ip_subnet("203.0.113.77"), "v4:203.0.113.0/24")
        self.assertEqual(ip_subnet("2001:db8:1:2::1"), "v6:2001:db8:1::/48")

    def test_options_validation(self):
        with self.assertRaises(GateConfigError):
            Gate(secret=SECRET, allowPaths="/robots.txt")
        with self.assertRaises(GateConfigError):
            Gate(secret=SECRET, unknownKnob=1)
        with self.assertRaises(GateConfigError):
            Gate(secret="replace-with-a-long-random-string")
        a = hash_gate_options({"secret": SECRET, "difficulty": 4})
        b = hash_gate_options({"difficulty": 4, "secret": SECRET})
        self.assertEqual(a, b)


class GateFlowTests(unittest.TestCase):
    def test_challenge_solve_verify_pass_and_replay(self):
        audit = MemoryAuditLog()
        gate = Gate(secret=SECRET, difficulty=2, auditSink=audit, rateLimit=False)
        req = Request(path="/private", headers={"accept": "text/html", "user-agent": "Mozilla/5.0"}, peer_ip="203.0.113.7", scheme="https")
        decision = gate.decide(req)
        self.assertEqual(decision["action"], "challenge")
        self.assertEqual(decision["difficulty"], 2)

        chal = gate.challenge(req, decision)
        self.assertEqual(chal.status, 200)
        html = chal.body.decode()
        cfg, counter = solve_from_challenge(html)
        self.assertEqual(cfg["nonce"], decision.get("nonce", cfg["nonce"]))
        seed_cookie = cookie_from(chal, "powgate_seed")
        self.assertIn("HttpOnly", chal.set_cookies[0])
        self.assertIn("Secure", chal.set_cookies[0])  # https scheme

        def verify_req(body):
            return Request(method="POST", path="/__powgate/verify", headers={"content-type": "application/json", "cookie": seed_cookie}, body=body, peer_ip="203.0.113.7", scheme="https")

        bad = gate.verify(verify_req(json.dumps({"counter": "not-a-counter"}).encode()))
        self.assertEqual(bad.status, 400)
        good = gate.verify(verify_req(json.dumps({"counter": counter}).encode()))
        self.assertEqual(good.status, 200)
        pass_cookie = cookie_from(good, "powgate_pass")
        self.assertTrue(pass_cookie)
        self.assertIn("Max-Age=0", "; ".join(good.set_cookies))  # seed cleared

        replay = gate.verify(verify_req(json.dumps({"counter": counter}).encode()))
        self.assertEqual(replay.status, 400)
        self.assertIn("already used", replay.body.decode())

        allowed = gate.decide(Request(path="/private", headers={"cookie": pass_cookie, "user-agent": "Mozilla/5.0"}, peer_ip="203.0.113.7", scheme="https"))
        self.assertEqual(allowed["action"], "allow")
        self.assertEqual(allowed["reason"], "pass")

        types = [e["type"] for e in audit.entries]
        self.assertIn("gate.decision", types)
        self.assertIn("gate.verify", types)
        self.assertEqual(audit.verify()["ok"], True)
        ev = [e for e in audit.entries if e["type"] == "gate.decision"][0]
        self.assertEqual(ev["path"], "/private")
        self.assertNotIn("203.0.113.7", json.dumps(audit.entries))
        self.assertEqual(len(ev["ipHash"]), 16)
        self.assertEqual(ev["policyHash"], gate.policy_hash)

    def test_accept_header_is_not_a_bypass_and_static_paths_pass(self):
        gate = Gate(secret=SECRET, difficulty=2, adaptive={"shadow": False}, rateLimit=False)
        for accept in ("*/*", "application/json", ""):
            d = gate.decide(Request(path="/private", headers={"accept": accept, "user-agent": "Mozilla/5.0"}, peer_ip="203.0.113.9"))
            self.assertEqual(d["action"], "challenge", accept)
        self.assertEqual(gate.decide(Request(path="/style.css", peer_ip="203.0.113.9"))["action"], "allow")
        self.assertEqual(gate.decide(Request(path="/robots.txt", peer_ip="203.0.113.9"))["action"], "allow")
        self.assertEqual(gate.decide(Request(path="/api/x", method="POST", peer_ip="203.0.113.9"))["action"], "allow")
        self.assertEqual(gate.decide(Request(path="/", headers={"user-agent": "Googlebot/2.1"}, peer_ip="203.0.113.9"))["action"], "allow")

    def test_rate_limit_and_trusted_proxy_ip_resolution(self):
        gate = Gate(secret=SECRET, difficulty=2, rateLimit={"limit": 1, "windowMs": 60000}, trustedProxies=["127.0.0.1"], adaptive={"shadow": False})
        spoof = Request(path="/private", peer_ip="198.51.100.1", headers={"x-forwarded-for": "203.0.113.5", "x-forwarded-proto": "https"})
        self.assertEqual(gate.resolve_ip(spoof), "198.51.100.1")
        behind = Request(path="/private", peer_ip="127.0.0.1", headers={"x-forwarded-for": "203.0.113.5", "x-forwarded-proto": "https"})
        self.assertEqual(gate.resolve_ip(behind), "203.0.113.5")
        self.assertTrue(gate.is_secure_request(behind))

        g2 = Gate(secret=SECRET, difficulty=2, rateLimit={"limit": 1, "windowMs": 60000}, adaptive={"shadow": False})
        r = Request(path="/private", peer_ip="203.0.113.50")
        self.assertEqual(g2.decide(r)["action"], "challenge")
        rl = g2.decide(Request(path="/private", peer_ip="203.0.113.50"))
        self.assertEqual(rl["action"], "rate-limit")

        g3 = Gate(secret=SECRET, difficulty=2, clientIpHeader="cf-connecting-ip", rateLimit={"limit": 1, "windowMs": 60000}, adaptive={"shadow": False})
        self.assertEqual(g3.decide(Request(path="/private", headers={"cf-connecting-ip": "1.1.1.1"}))["action"], "challenge")
        self.assertEqual(g3.decide(Request(path="/private", headers={"cf-connecting-ip": "2.2.2.2"}))["action"], "challenge")
        self.assertEqual(g3.decide(Request(path="/private", headers={"cf-connecting-ip": "1.1.1.1"}))["action"], "rate-limit")
        # x-powgate-* headers are never trusted
        self.assertEqual(g3.resolve_ip(Request(path="/", headers={"x-powgate-client-ip": "9.9.9.9"})), "unknown")

    def test_violations_escalate_per_ip_and_shadow_keeps_base(self):
        gate = Gate(secret=SECRET, difficulty=4, adaptive={"enabled": True, "shadow": False, "base": 4, "min": 4, "max": 5, "violationsToEscalate": 2}, rng=lambda: 0.5)
        ip = "203.0.113.9"
        for _ in range(2):
            gate.store.incr(f"viol:{gate.hash_id(ip)}", 600)
        d = gate.decide(Request(path="/private", peer_ip=ip))
        self.assertEqual((d["difficulty"], d["reason"]), (5, "violations"))
        other = gate.decide(Request(path="/private", peer_ip="203.0.113.10"))
        self.assertNotEqual(other["reason"], "violations")

        shadow = Gate(secret=SECRET, difficulty=4, adaptive={"enabled": False, "shadow": True, "base": 4, "min": 4, "max": 5}, rng=lambda: 0.5)
        for _ in range(2):
            shadow.store.incr(f"viol:{shadow.hash_id(ip)}", 600)
        sd = shadow.decide(Request(path="/private", peer_ip=ip))
        self.assertEqual(sd["difficulty"], 4)
        self.assertEqual(shadow.stats_json()["mode"], "shadow")

    def test_stats_and_admin_token(self):
        gate = Gate(secret=SECRET, difficulty=2, adminToken="admintoken-0123456789", rateLimit=False)
        r = gate.handle_endpoint(Request(path="/__powgate/stats"))
        self.assertEqual(r.status, 401)
        r2 = gate.handle_endpoint(Request(path="/__powgate/stats", headers={"x-powgate-token": "admintoken-0123456789"}))
        self.assertEqual(r2.status, 200)
        data = json.loads(r2.body)
        self.assertIn("policyHash", data)
        metrics = gate.handle_endpoint(Request(path="/__powgate/metrics", headers={"x-powgate-token": "admintoken-0123456789"}))
        self.assertIn("powgate_challenged_total", metrics.body.decode())


class AuditTests(unittest.TestCase):
    def test_file_audit_chain_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "nested", "audit.jsonl")
            log = FileAuditLog(path)
            log.append({"type": "gate.decision", "action": "challenge", "n": 1, "path": "/a"})
            log.append({"type": "gate.decision", "action": "allow", "n": 2, "path": "/b"})
            self.assertTrue(log.verify()["ok"])
            log2 = FileAuditLog(path)
            log2.append({"type": "gate.verify", "ok": True, "n": 3})
            self.assertEqual(log2.verify()["count"], 3)
            text = Path(path).read_text()
            Path(path).write_text(text.replace('"n":1', '"n":99'))
            with self.assertRaises(ValueError):
                FileAuditLog(path).append({"type": "x"})
            self.assertFalse(FileAuditLog(path).verify()["ok"])

    def test_python_audit_verifies_with_js_cli(self):
        node = shutil.which("node")
        js_bin = Path(__file__).resolve().parents[2] / "bin" / "powgate.js"
        if not node or not js_bin.exists():
            self.skipTest("node or JS CLI not available")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            log = FileAuditLog(path)
            log.append({"type": "gate.decision", "ts": 1766100000000, "policyHash": "a" * 64, "ipHash": "b" * 16, "bucket": None, "action": "challenge", "reason": "shadow", "difficulty": 4, "method": "GET", "path": "/blog/42"})
            log.append({"type": "gate.verify", "ts": 1766100000500, "policyHash": "a" * 64, "ipHash": "b" * 16, "ok": True, "difficulty": 4})
            out = subprocess.run([node, str(js_bin), "agent", "verify", "--audit", path], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr + out.stdout)
            data = json.loads(out.stdout)
            self.assertEqual((data["ok"], data["count"]), (True, 2))


def make_environ(method="GET", path="/", headers=None, body=b"", peer="203.0.113.7", scheme="http"):
    import io
    env = {
        "REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "",
        "REMOTE_ADDR": peer, "wsgi.url_scheme": scheme, "wsgi.input": io.BytesIO(body),
        "CONTENT_LENGTH": str(len(body)) if body else "", "SERVER_NAME": "example.test", "SERVER_PORT": "80",
    }
    for k, v in (headers or {}).items():
        env["HTTP_" + k.upper().replace("-", "_")] = v
    return env


def call_wsgi(app, environ):
    captured = {}

    def start_response(status, headers):
        captured["status"] = int(status.split()[0])
        captured["headers"] = headers

    chunks = app(environ, start_response)
    body = b"".join(chunks)
    return captured["status"], captured["headers"], body


def header_values(headers, name):
    return [v for k, v in headers if k.lower() == name.lower()]


class WSGIAndASGITests(unittest.TestCase):
    def _origin(self, environ, start_response):
        method = environ["REQUEST_METHOD"]
        if method == "POST":
            n = int(environ.get("CONTENT_LENGTH") or 0)
            body = environ["wsgi.input"].read(n) if n else b""
            start_response("200 OK", [("content-type", "application/json")])
            return [json.dumps({"echo": body.decode()}).encode()]
        start_response("200 OK", [("content-type", "text/html")])
        return [b"hello-origin"]

    def test_wsgi_end_to_end(self):
        app = PowGateWSGI(self._origin, secret=SECRET, difficulty=2, rateLimit=False)
        status, headers, body = call_wsgi(app, make_environ(path="/private", headers={"accept": "text/html", "user-agent": "Mozilla/5.0"}))
        self.assertEqual(status, 200)
        self.assertIn(b"pg-status", body)
        cfg = json.loads(CFG_RE.search(body.decode()).group(1))
        counter = solve_pow(cfg["nonce"], cfg["difficulty"])
        seed_cookie = header_values(headers, "set-cookie")[0].split(";", 1)[0]

        post_env = make_environ(method="POST", path="/__powgate/verify", headers={"content-type": "application/json", "cookie": seed_cookie}, body=json.dumps({"counter": counter}).encode())
        status2, headers2, body2 = call_wsgi(app, post_env)
        self.assertEqual(status2, 200, body2)
        pass_cookie = [c.split(";", 1)[0] for c in header_values(headers2, "set-cookie") if c.startswith("powgate_pass=")][0]

        status3, _, body3 = call_wsgi(app, make_environ(path="/private", headers={"accept": "text/html", "user-agent": "Mozilla/5.0", "cookie": pass_cookie}))
        self.assertEqual(status3, 200)
        self.assertEqual(body3, b"hello-origin")

        status4, _, body4 = call_wsgi(app, make_environ(path="/robots.txt", headers={"user-agent": "Mozilla/5.0"}))
        self.assertEqual(body4, b"hello-origin")

        status5, _, body5 = call_wsgi(app, make_environ(method="POST", path="/api/echo", headers={"content-type": "application/json"}, body=b'{"a":1}'))
        self.assertEqual(status5, 200)
        self.assertEqual(json.loads(body5), {"echo": '{"a":1}'})

    def test_asgi_end_to_end(self):
        async def origin(scope, receive, send):
            if scope["method"] == "POST":
                msg = await receive()
                body = msg.get("body", b"")
                payload = json.dumps({"echo": body.decode()}).encode()
            else:
                payload = b"hello-asgi"
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html")]})
            await send({"type": "http.response.body", "body": payload})

        async def invoke(app, method, path, headers=None, body=b""):
            sent = []
            raw_headers = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
            scope = {"type": "http", "method": method, "path": path, "headers": raw_headers, "client": ("203.0.113.8", 1234), "scheme": "http", "query_string": b""}
            delivered = {"done": False}

            async def receive():
                if not delivered["done"]:
                    delivered["done"] = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.disconnect"}

            async def send(message):
                sent.append(message)

            await app(scope, receive, send)
            status = sent[0]["status"]
            hdrs = sent[0]["headers"]
            payload = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
            return status, hdrs, payload

        async def run():
            app = PowGateASGI(origin, secret=SECRET, difficulty=2, rateLimit=False)
            status, hdrs, payload = await invoke(app, "GET", "/private", {"accept": "text/html", "user-agent": "Mozilla/5.0"})
            self.assertEqual(status, 200)
            self.assertIn(b"pg-status", payload)
            cfg = json.loads(CFG_RE.search(payload.decode()).group(1))
            counter = solve_pow(cfg["nonce"], cfg["difficulty"])
            seed_cookie = [v.decode() for k, v in hdrs if k == b"set-cookie"][0].split(";", 1)[0]
            status2, hdrs2, payload2 = await invoke(app, "POST", "/__powgate/verify", {"content-type": "application/json", "cookie": seed_cookie}, json.dumps({"counter": counter}).encode())
            self.assertEqual(status2, 200, payload2)
            pass_cookie = [v.decode().split(";", 1)[0] for k, v in hdrs2 if k == b"set-cookie" and v.decode().startswith("powgate_pass=")][0]
            status3, _, payload3 = await invoke(app, "GET", "/private", {"accept": "*/*", "user-agent": "Mozilla/5.0", "cookie": pass_cookie})
            self.assertEqual((status3, payload3), (200, b"hello-asgi"))
            status4, _, payload4 = await invoke(app, "GET", "/robots.txt", {"user-agent": "Mozilla/5.0"})
            self.assertEqual(payload4, b"hello-asgi")
            status5, _, payload5 = await invoke(app, "POST", "/api/echo", {"content-type": "application/json"}, b'{"x":2}')
            self.assertEqual(json.loads(payload5), {"echo": '{"x":2}'})

        asyncio.run(run())


class FastAPIIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(__import__("importlib").util.find_spec("fastapi") and __import__("importlib").util.find_spec("httpx"), "fastapi/httpx not installed")
    def test_fastapi_add_middleware_roundtrip(self):
        from fastapi import FastAPI
        from fastapi.responses import HTMLResponse
        from fastapi.testclient import TestClient

        app = FastAPI()
        app.add_middleware(PowGateASGI, secret=SECRET, difficulty=2, rateLimit=False)

        @app.get("/private")
        def private():
            return HTMLResponse("secret-page")

        @app.get("/robots.txt")
        def robots():
            return HTMLResponse("robots-ok")

        @app.post("/api/echo")
        def echo(payload: dict):
            return {"echo": payload}

        client = TestClient(app)
        r = client.get("/private")
        self.assertEqual(r.status_code, 200)
        self.assertIn("pg-status", r.text)
        cfg = json.loads(CFG_RE.search(r.text).group(1))
        counter = solve_pow(cfg["nonce"], cfg["difficulty"])
        v = client.post("/__powgate/verify", json={"counter": counter})
        self.assertEqual(v.status_code, 200, v.text)
        self.assertEqual(client.get("/private").text, "secret-page")
        self.assertEqual(client.get("/robots.txt").text, "robots-ok")
        e = client.post("/api/echo", json={"a": 1})
        self.assertEqual(e.status_code, 200)
        self.assertEqual(e.json(), {"echo": {"a": 1}})


class DjangoImportTests(unittest.TestCase):
    def test_django_middleware_imports_without_django(self):
        import powgate.django_middleware as dm  # noqa: F401
        self.assertTrue(hasattr(dm, "PowGateMiddleware"))


if __name__ == "__main__":
    unittest.main()
