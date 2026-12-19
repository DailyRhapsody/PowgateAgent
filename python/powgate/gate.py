"""Core gate (Python port). Same protocol/cookie/endpoint/audit semantics as JS src/gate.js.

Gate options use the same camelCase names as the JS policy files:
secret, difficulty, adaptive, store, seedTtlMs, passTtlMs, bindSeedToSubnet,
bindPassToSubnet, passCookie, seedCookie, verifyPath, statsPath, metricsPath,
adminToken, protectHtmlOnly, allowPaths, denyPaths, allowBots, allowExtensions,
allowIps, denyIps, rateLimit, verifyRateLimit, violationWindowSeconds,
armsTtlSeconds, locale, siteName, trustedProxies, clientIpHeader, secureCookies,
auditSink, ipResolver, clock, rng.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

from .audit import b64url_decode, b64url_encode, canonical_json, safe_equal
from .challenge import pick_locale, render_challenge_page
from .policy import (
    apply_outcome, clamp_difficulty, context_vector, empty_arms_state, is_suspicious_ua,
    normalize_adaptive, normalize_arms_state, recommend_difficulty,
)
from .store import MemoryStore

DEFAULT_ALLOW_PATHS = [
    "/.well-known/", "/robots.txt", "/favicon.ico", "/favicon.svg", "/sitemap.xml",
    "/feed", "/rss", "/atom.xml", "/llms.txt", "/manifest.webmanifest", "/apple-touch-icon",
]

DEFAULT_ALLOW_BOTS = [
    "googlebot", "bingbot", "duckduckbot", "baiduspider", "yandexbot", "applebot",
    "feedfetcher", "feedly", "inoreader", "netnewswire", "newsblur", "miniflux",
    "telegrambot", "slackbot", "slack-imgproxy", "twitterbot", "facebookexternalhit",
    "linkedinbot", "whatsapp", "discordbot", "pinterestbot", "redditbot",
]

DEFAULT_ALLOW_EXTENSIONS = [
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".avif", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3", ".ogg", ".pdf",
    ".zip", ".gz", ".br", ".txt", ".xml", ".json", ".wasm",
]

ALLOWED_OPTIONS = {
    "secret", "difficulty", "adaptive", "store", "seedTtlMs", "passTtlMs",
    "bindSeedToSubnet", "bindPassToSubnet", "passCookie", "seedCookie",
    "verifyPath", "statsPath", "metricsPath", "adminToken", "protectHtmlOnly",
    "allowPaths", "denyPaths", "allowBots", "allowExtensions", "allowIps", "denyIps",
    "rateLimit", "verifyRateLimit", "violationWindowSeconds", "armsTtlSeconds",
    "locale", "siteName", "clock", "rng", "ipResolver", "trustedProxies",
    "clientIpHeader", "secureCookies", "auditSink",
}


class GateConfigError(ValueError):
    pass


def normalize_ip(raw: Any) -> str:
    ip = str(raw or "").strip()
    if ip.startswith("[") and ip.endswith("]"):
        ip = ip[1:-1]
    if ip.lower().startswith("::ffff:") and "." in ip:
        try:
            addr = ipaddress.ip_address(ip)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                return str(addr.ipv4_mapped)
        except Exception:
            pass
    return ip


def ip_in_cidr(ip_raw: str, cidr_raw: str) -> bool:
    try:
        ip = ipaddress.ip_address(normalize_ip(ip_raw))
        net = ipaddress.ip_network(normalize_ip(cidr_raw), strict=False)
        return ip.version == net.version and ip in net
    except Exception:
        return False


def ip_subnet(ip_raw: str) -> str:
    ip_s = normalize_ip(ip_raw)
    if not ip_s or ip_s == "unknown":
        return "unknown"
    try:
        ip = ipaddress.ip_address(ip_s)
    except Exception:
        return "unknown"
    if ip.version == 4:
        parts = str(ip).split(".")
        return f"v4:{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    groups = [int(x, 16) for x in ip.exploded.split(":")[:3]]
    return f"v6:{groups[0]:x}:{groups[1]:x}:{groups[2]:x}::/48"


@dataclass
class Request:
    method: str = "GET"
    path: str = "/"
    query: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    peer_ip: Optional[str] = None
    scheme: str = "http"
    client_ip_override: Optional[str] = None  # fetch-style deployments (clientIpHeader)

    def __post_init__(self) -> None:
        self.method = (self.method or "GET").upper()
        self.headers = {str(k).lower(): str(v) for k, v in (self.headers or {}).items()}
        if self.query and not self.path:
            self.path = "/"

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


@dataclass
class Response:
    status: int = 200
    headers: Dict[str, str] = field(default_factory=dict)
    set_cookies: List[str] = field(default_factory=list)
    body: bytes = b""

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


def json_response(obj: Any, status: int = 200, headers: Optional[Dict[str, str]] = None) -> Response:
    h = {"content-type": "application/json; charset=utf-8", "cache-control": "no-store"}
    if headers:
        h.update({k.lower(): v for k, v in headers.items()})
    return Response(status=status, headers=h, body=json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def parse_cookie_header(header: Optional[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not header:
        return out
    for part in str(header).split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        v = v.strip()
        if not k or k in out:
            continue
        try:
            from urllib.parse import unquote
            out[k] = unquote(v)
        except Exception:
            out[k] = v
    return out


def serialize_cookie(name: str, value: str, max_age: Optional[int] = None, http_only: bool = True, same_site: str = "Lax", secure: bool = False) -> str:
    s = f"{name}={quote(str(value), safe='')}; Path=/; SameSite={same_site}"
    if http_only:
        s += "; HttpOnly"
    if secure:
        s += "; Secure"
    if max_age is not None:
        s += f"; Max-Age={max(0, int(max_age))}"
    return s


def verify_pow(nonce: str, counter: str, difficulty: int) -> bool:
    if not isinstance(counter, str) or not counter or len(counter) > 32 or not counter.isdigit():
        return False
    h = hashlib.sha256(f"{nonce}:{counter}".encode("utf-8")).hexdigest()
    return h.startswith("0" * int(difficulty))


def solve_pow(nonce: str, difficulty: int, max_iterations: Optional[int] = None) -> Optional[str]:
    prefix = "0" * int(difficulty)
    limit = max_iterations or max(500000, 8 * (16 ** int(difficulty)))
    for i in range(limit):
        c = str(i)
        if hashlib.sha256(f"{nonce}:{c}".encode("utf-8")).hexdigest().startswith(prefix):
            return c
    return None


def hash_gate_options(options: Dict[str, Any]) -> str:
    skip = {"store", "auditSink", "clock", "rng", "ipResolver"}
    stable: Dict[str, Any] = {}
    for k in sorted(ALLOWED_OPTIONS):
        if k in skip or k not in (options or {}):
            continue
        v = options[k]
        if isinstance(v, re.Pattern):
            v = {"regex": v.pattern, "flags": v.flags}
        elif isinstance(v, list):
            v = [{"regex": x.pattern, "flags": x.flags} if isinstance(x, re.Pattern) else x for x in v]
        if callable(v):
            continue
        stable[k] = v
    return hashlib.sha256(canonical_json(stable).encode("utf-8")).hexdigest()


class Gate:
    def __init__(self, **options: Any):
        errors = self._validate(options)
        if errors:
            raise GateConfigError("powgate: invalid options — " + "; ".join(errors))
        self.options = dict(options)
        self.secret: str = options["secret"]
        base_difficulty = options.get("difficulty", 4)
        adaptive_in = dict(options.get("adaptive") or {})
        adaptive_in.setdefault("base", base_difficulty)
        adaptive_in.setdefault("min", adaptive_in.get("min", base_difficulty))
        adaptive_in.setdefault("max", adaptive_in.get("max", min(6, base_difficulty + 1)))
        self.adaptive = normalize_adaptive(adaptive_in)
        self.difficulty = int(self.adaptive["base"])
        self.store = options.get("store") or MemoryStore()

        self.seed_ttl_ms = int(options.get("seedTtlMs", 5 * 60_000))
        self.pass_ttl_ms = int(options.get("passTtlMs", 7 * 24 * 60 * 60_000))
        self.bind_seed_to_subnet = options.get("bindSeedToSubnet", True) is not False
        self.bind_pass_to_subnet = options.get("bindPassToSubnet") is True

        self.pass_cookie = options.get("passCookie", "powgate_pass")
        self.seed_cookie = options.get("seedCookie", "powgate_seed")
        self.verify_path = options.get("verifyPath", "/__powgate/verify")
        self.stats_path = options.get("statsPath", "/__powgate/stats")
        self.metrics_path = options.get("metricsPath", "/__powgate/metrics")
        self.admin_token = options.get("adminToken")

        self.protect_html_only = options.get("protectHtmlOnly", True) is not False
        self.allow_paths = list(options.get("allowPaths") or DEFAULT_ALLOW_PATHS)
        self.deny_paths = list(options.get("denyPaths") or [])
        self.allow_bots = [self._as_regex(x) for x in (options.get("allowBots") or DEFAULT_ALLOW_BOTS)]
        self.allow_extensions = [str(x).lower() for x in (options.get("allowExtensions") or DEFAULT_ALLOW_EXTENSIONS)]
        self.allow_ips = list(options.get("allowIps") or [])
        self.deny_ips = list(options.get("denyIps") or [])
        self.trusted_proxies = list(options.get("trustedProxies") or [])
        self.client_ip_header = options.get("clientIpHeader")
        self.secure_cookies = options.get("secureCookies", "auto")

        rl = options.get("rateLimit", None)
        self.rate_limit = False if rl is False else {"limit": 120, "windowMs": 60_000, **(rl if isinstance(rl, dict) else {})}
        vrl = options.get("verifyRateLimit", None)
        self.verify_rate_limit = False if vrl is False else {"limit": 20, "windowMs": 60_000, **(vrl if isinstance(vrl, dict) else {})}
        self.violation_window_seconds = int(options.get("violationWindowSeconds", 600))
        self.arms_ttl_seconds = int(options.get("armsTtlSeconds", 7 * 24 * 60 * 60))

        self.locale = options.get("locale", "auto")
        self.site_name = options.get("siteName", "")
        self.clock: Callable[[], int] = options.get("clock") or (lambda: int(time.time() * 1000))
        self.rng: Callable[[], float] = options.get("rng") or __import__("random").random
        self.ip_resolver: Optional[Callable[[Request], str]] = options.get("ipResolver")
        self.audit_sink = options.get("auditSink")
        self.policy_hash = hash_gate_options(options)

        self._used_nonces: Dict[str, bool] = {}
        self.stats: Dict[str, Any] = {
            "allowed": 0, "challenged": 0, "passed": 0, "failed": 0, "denied": 0, "rateLimited": 0,
            "abandoned": 0, "solveMsCount": 0, "solveMsSum": 0,
            "difficulties": {}, "shadow": {},
        }

    @staticmethod
    def _validate(options: Dict[str, Any]) -> List[str]:
        errors: List[str] = []
        if not isinstance(options, dict):
            return ["options must be a dict"]
        for k in options.keys():
            if k not in ALLOWED_OPTIONS:
                errors.append(f"unknown option: {k}")
        secret = options.get("secret")
        if not isinstance(secret, str) or len(secret) < 16:
            errors.append("secret must be a string of at least 16 characters")
        if isinstance(secret, str) and re.search(r"replace-with|change-me|use-env", secret, re.I):
            errors.append("secret looks like a placeholder")
        if "difficulty" in options and not isinstance(options["difficulty"], (int, float)):
            errors.append("difficulty must be a number")
        if "adaptive" in options and not isinstance(options["adaptive"], dict):
            errors.append("adaptive must be a dict")
        for key in ("allowPaths", "denyPaths", "allowBots", "allowExtensions", "allowIps", "denyIps", "trustedProxies"):
            if key in options and not isinstance(options[key], list):
                errors.append(f"{key} must be a list")
        for key in ("rateLimit", "verifyRateLimit"):
            if key in options and options[key] is not False and not isinstance(options[key], dict):
                errors.append(f"{key} must be a dict or False")
        for key in ("allowPaths", "allowIps", "denyIps", "trustedProxies", "denyPaths"):
            if isinstance(options.get(key), list) and any(not isinstance(x, str) for x in options[key]):
                errors.append(f"{key} entries must be strings")
        if "secureCookies" in options and options["secureCookies"] not in ("auto", True, False):
            errors.append('secureCookies must be True, False or "auto"')
        sink = options.get("auditSink")
        if sink is not None and not callable(sink) and not hasattr(sink, "append"):
            errors.append("auditSink must be callable or an object with append(event)")
        return errors

    @staticmethod
    def _as_regex(v: Any) -> re.Pattern:
        if isinstance(v, re.Pattern):
            # Normalise away flags that change stateful behaviour; keep case sensitivity as written.
            flags = int(v.flags) & ~(int(getattr(re, "LOCALE", 0)))
            return re.compile(v.pattern, flags)
        return re.compile(str(v), re.I)

    # ---------------- tokens & cookies ----------------

    def _hmac_hex(self, kind: str, data: str) -> str:
        return hmac.new(self.secret.encode("utf-8"), f"{kind}:{data}".encode("utf-8"), hashlib.sha256).hexdigest()

    def sign_token(self, kind: str, payload: Dict[str, Any]) -> str:
        body = b64url_encode(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
        sig = self._hmac_hex(kind, body)
        return f"{body}.{sig}"

    def verify_token(self, kind: str, token: Optional[str]) -> Optional[Dict[str, Any]]:
        if not isinstance(token, str) or "." not in token:
            return None
        body, sig = token.rsplit(".", 1)
        if not body:
            return None
        expected = self._hmac_hex(kind, body)
        if not safe_equal(sig, expected):
            return None
        try:
            payload = json.loads(b64url_decode(body))
        except Exception:
            return None
        if not isinstance(payload, dict):
            return None
        if not isinstance(payload.get("e"), (int, float)) or payload["e"] <= self.clock():
            return None
        return payload

    def _cookies_from_request(self, req: Request) -> Dict[str, str]:
        if req.cookies:
            return req.cookies
        return parse_cookie_header(req.header("cookie"))

    def resolve_ip(self, req: Request) -> str:
        if self.ip_resolver:
            return normalize_ip(self.ip_resolver(req) or "unknown")
        if req.client_ip_override:
            return normalize_ip(req.client_ip_override)
        peer = normalize_ip(req.peer_ip) if req.peer_ip else None
        if peer:
            trusted = any(ip_in_cidr(peer, c) for c in self.trusted_proxies)
            if trusted:
                if self.client_ip_header:
                    v = req.header(self.client_ip_header)
                    if v:
                        return normalize_ip(v.split(",")[0].strip())
                xff = [x.strip() for x in (req.header("x-forwarded-for") or "").split(",") if x.strip()]
                for cand in reversed(xff):
                    c = normalize_ip(cand)
                    if not any(ip_in_cidr(c, t) for t in self.trusted_proxies):
                        return c
                if xff:
                    return normalize_ip(xff[0])
            return peer
        if self.client_ip_header:
            v = req.header(self.client_ip_header)
            if v:
                return normalize_ip(v.split(",")[0].strip())
        return "unknown"

    def is_secure_request(self, req: Request) -> bool:
        if self.secure_cookies is True:
            return True
        if self.secure_cookies is False:
            return False
        if (req.scheme or "").lower() == "https":
            return True
        peer = normalize_ip(req.peer_ip) if req.peer_ip else None
        if peer and any(ip_in_cidr(peer, c) for c in self.trusted_proxies):
            return (req.header("x-forwarded-proto").split(",")[0].strip().lower() == "https")
        return False

    def hash_id(self, value: str) -> str:
        return self._hmac_hex("id", value)[:16]

    # ---------------- audit ----------------

    def emit(self, event_type: str, payload: Dict[str, Any]) -> None:
        if not self.audit_sink:
            return
        try:
            event = {"ts": self.clock(), "type": event_type, "policyHash": self.policy_hash}
            event.update(payload)
            if callable(self.audit_sink):
                self.audit_sink(event)
            else:
                self.audit_sink.append(event)
        except Exception:
            pass  # audit failures must never break a request

    # ---------------- policy ----------------

    @staticmethod
    def _path_allowed(patterns: List[str], pathname: str) -> bool:
        for p in patterns:
            if p.endswith("*"):
                if pathname.startswith(p[:-1]):
                    return True
            elif p.endswith("/"):
                if pathname.startswith(p):
                    return True
            elif pathname == p:
                return True
        return False

    def _has_valid_pass(self, req: Request, ip: str) -> bool:
        cookies = self._cookies_from_request(req)
        payload = self.verify_token("pass", cookies.get(self.pass_cookie))
        if not payload:
            return False
        if self.bind_pass_to_subnet and payload.get("b"):
            if payload.get("b") != self.hash_id(ip_subnet(ip)):
                return False
        return True

    def decide(self, req: Request) -> Dict[str, Any]:
        decision = self._decide(req)
        ip = decision.get("ip")
        self.emit("gate.decision", {
            "ipHash": self.hash_id(ip) if ip else None,
            "bucket": decision.get("bucket"),
            "action": decision.get("action"),
            "reason": decision.get("reason"),
            "difficulty": decision.get("difficulty"),
            "method": (req.method or "GET").upper(),
            "path": req.path or "/",
        })
        return decision

    def _decide(self, req: Request) -> Dict[str, Any]:
        pathname = req.path or "/"
        method = (req.method or "GET").upper()
        ip = self.resolve_ip(req)

        if method not in ("GET", "HEAD"):
            return {"action": "allow", "reason": "method", "ip": ip}
        if self._path_allowed(self.allow_paths, pathname):
            return {"action": "allow", "reason": "allow-path", "ip": ip}
        if self._path_allowed(self.deny_paths, pathname):
            self.stats["denied"] += 1
            return {"action": "deny", "reason": "deny-path", "ip": ip}
        if any(ip_in_cidr(ip, c) for c in self.deny_ips):
            self.stats["denied"] += 1
            return {"action": "deny", "reason": "deny-ip", "ip": ip}
        if any(ip_in_cidr(ip, c) for c in self.allow_ips):
            return {"action": "allow", "reason": "allow-ip", "ip": ip}

        if self._has_valid_pass(req, ip):
            return {"action": "allow", "reason": "pass", "ip": ip}

        ua = req.header("user-agent")
        if ua and any(rx.search(ua) for rx in self.allow_bots):
            return {"action": "allow", "reason": "bot-allow", "ip": ip}

        if self.protect_html_only:
            ext = pathname[pathname.rfind("."):].lower() if ("." in pathname and not pathname.endswith("/")) else ""
            if ext and ext in self.allow_extensions:
                return {"action": "allow", "reason": "static", "ip": ip}

        bucket = self.hash_id(ip_subnet(ip))
        rate_count = 0
        if self.rate_limit:
            key = f"rl:{self.hash_id(ip)}"
            count = int(self.store.incr(key, int((self.rate_limit["windowMs"] + 999) // 1000)))
            rate_count = count
            if count > int(self.rate_limit["limit"]):
                self.stats["rateLimited"] += 1
                return {"action": "rate-limit", "reason": "rate-limit", "ip": ip, "bucket": bucket}

        violations = self.store.get(f"viol:{self.hash_id(ip)}")
        try:
            violations = int(violations) if violations is not None else 0
        except Exception:
            violations = 0
        arms_raw = self.store.get(f"arms:{bucket}")
        arms = normalize_arms_state(arms_raw, self.adaptive) if arms_raw else empty_arms_state(self.adaptive)
        features = {
            "hasPass": False,
            "violations": violations,
            "suspiciousUa": is_suspicious_ua(ua),
            "pressure": bool(self.rate_limit and rate_count > int(self.rate_limit["limit"]) // 2),
        }
        ctx_vector = context_vector(features)
        rec_d, rec_reason = recommend_difficulty(features, arms, self.adaptive, self.clock(), self.rng)

        if self.adaptive["shadow"]:
            self._record_shadow(bucket, rec_d, rec_reason)
            self.stats["challenged"] += 1
            return {"action": "challenge", "reason": "shadow", "difficulty": int(self.adaptive["base"]), "ip": ip, "bucket": bucket, "ctxVector": ctx_vector}
        if not self.adaptive["enabled"]:
            self.stats["challenged"] += 1
            return {"action": "challenge", "reason": "baseline", "difficulty": int(self.adaptive["base"]), "ip": ip, "bucket": bucket, "ctxVector": ctx_vector}

        self.stats["challenged"] += 1
        return {"action": "challenge", "reason": rec_reason, "difficulty": rec_d, "ip": ip, "bucket": bucket, "ctxVector": ctx_vector}

    # ---------------- responses ----------------

    def challenge(self, req: Request, decision: Dict[str, Any]) -> Response:
        ip = decision.get("ip") or self.resolve_ip(req)
        difficulty = clamp_difficulty(decision.get("difficulty", self.difficulty), 2, 6)
        now = self.clock()
        nonce = secrets.token_hex(12)
        if self.adaptive["enabled"]:
            try:
                self.store.set(
                    f"ctx:{nonce}",
                    json.dumps({"x": decision.get("ctxVector") or [1.0, 0.0, 0.0, 0.0]}, separators=(",", ":")),
                    ex=max(60, int((self.seed_ttl_ms + 999) // 1000)),
                )
            except Exception:
                pass
        locale = pick_locale(req.header("accept-language")) if self.locale == "auto" else self.locale
        secure = self.is_secure_request(req)
        html = render_challenge_page(nonce, difficulty, self.verify_path, locale, self.site_name)
        self.stats["difficulties"][str(difficulty)] = self.stats["difficulties"].get(str(difficulty), 0) + 1
        seed_payload = {
            "n": nonce, "d": difficulty, "e": now + self.seed_ttl_ms,
            "b": self.hash_id(ip_subnet(ip)) if self.bind_seed_to_subnet else "",
        }
        token = self.sign_token("seed", seed_payload)
        return Response(
            status=200,
            headers={
                "content-type": "text/html; charset=utf-8",
                "cache-control": "no-store",
                "x-powgate-difficulty": str(difficulty),
                "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; img-src data:",
            },
            set_cookies=[serialize_cookie(self.seed_cookie, token, max_age=(self.seed_ttl_ms + 999) // 1000, secure=secure)],
            body=html.encode("utf-8"),
        )

    def verify(self, req: Request) -> Response:
        if (req.method or "GET").upper() != "POST":
            return json_response({"error": "method not allowed"}, 405)
        ip = self.resolve_ip(req)
        if self.verify_rate_limit:
            try:
                key = f"vrl:{self.hash_id(ip)}"
                count = int(self.store.incr(key, int((self.verify_rate_limit["windowMs"] + 999) // 1000)))
                if count > int(self.verify_rate_limit["limit"]):
                    self.emit("gate.verify", {"ipHash": self.hash_id(ip), "ok": False, "reason": "rate_limited"})
                    return json_response({"error": "too many attempts"}, 429, {"retry-after": str(int((self.verify_rate_limit["windowMs"] + 999) // 1000))})
            except Exception:
                pass

        cookies = self._cookies_from_request(req)
        seed = self.verify_token("seed", cookies.get(self.seed_cookie))
        if not seed:
            self.emit("gate.verify", {"ipHash": self.hash_id(ip), "ok": False, "reason": "seed_invalid"})
            return json_response({"error": "seed invalid or expired", "retry": True}, 400)
        if self.bind_seed_to_subnet and seed.get("b") and seed.get("b") != self.hash_id(ip_subnet(ip)):
            self.emit("gate.verify", {"ipHash": self.hash_id(ip), "ok": False, "reason": "seed_subnet_mismatch"})
            return json_response({"error": "seed does not match network", "retry": True}, 400)

        counter = ""
        solve_ms = None
        report = None
        try:
            body = json.loads(req.body.decode("utf-8")) if req.body else {}
        except Exception:
            body = {}
        if isinstance(body, dict):
            r = body.get("report")
            if isinstance(r, str) and r in ("timeout", "give_up"):
                report = r
            if isinstance(body.get("counter"), str):
                counter = body["counter"]
            raw_ms = body.get("ms")
            if isinstance(raw_ms, (int, float)) and not isinstance(raw_ms, bool):
                try:
                    ms = float(raw_ms)
                    if math.isfinite(ms) and 0 <= ms <= 600000:
                        solve_ms = int(round(ms))
                except Exception:
                    pass

        seed_d = int(seed.get("d", 0))
        bucket = self.hash_id(ip_subnet(ip))
        if report is not None:
            self.stats["abandoned"] += 1
            abandon_payload = {"ipHash": self.hash_id(ip), "difficulty": seed_d, "reason": report}
            if solve_ms is not None:
                abandon_payload["ms"] = solve_ms
            self.emit("gate.challenge.abandon", abandon_payload)
            if self.adaptive["enabled"]:
                try:
                    self._update_arms(bucket, seed_d, "abandoned", self._load_ctx(str(seed.get("n", ""))))
                except Exception:
                    pass
            return json_response({"recorded": True}, 200)

        if not verify_pow(str(seed.get("n", "")), counter, seed_d):
            self.stats["failed"] += 1
            try:
                self.store.incr(f"viol:{self.hash_id(ip)}", self.violation_window_seconds)
            except Exception:
                pass
            if self.adaptive["enabled"]:
                try:
                    self._update_arms(bucket, seed_d, "invalid", self._load_ctx(str(seed.get("n", ""))))
                except Exception:
                    pass
            self.emit("gate.verify", {"ipHash": self.hash_id(ip), "ok": False, "reason": "invalid_proof", "difficulty": seed_d})
            return json_response({"error": "invalid proof of work", "difficulty": seed_d}, 400)

        fresh = True
        try:
            ex = max(300, (self.seed_ttl_ms + 999) // 1000)
            res = self.store.set(f"used:{seed.get('n')}", "1", nx=True, ex=ex)
            fresh = res is not None
        except Exception:
            nonce_key = str(seed.get("n"))
            if nonce_key in self._used_nonces:
                fresh = False
            else:
                if len(self._used_nonces) > 10000:
                    self._used_nonces.pop(next(iter(self._used_nonces)))
                self._used_nonces[nonce_key] = True
        if not fresh:
            self.emit("gate.verify", {"ipHash": self.hash_id(ip), "ok": False, "reason": "replay"})
            return json_response({"error": "seed already used", "retry": True}, 400)

        self.stats["passed"] += 1
        if solve_ms is not None:
            self.stats["solveMsCount"] += 1
            self.stats["solveMsSum"] += solve_ms
        verify_payload = {"ipHash": self.hash_id(ip), "ok": True, "difficulty": seed_d}
        if solve_ms is not None:
            verify_payload["solveMs"] = solve_ms
        self.emit("gate.verify", verify_payload)
        if self.adaptive["enabled"]:
            try:
                self._update_arms(bucket, seed_d, "passed", self._load_ctx(str(seed.get("n", ""))), solve_ms=solve_ms)
            except Exception:
                pass

        now = self.clock()
        pass_payload = {"e": now + self.pass_ttl_ms, "r": secrets.token_hex(8), "b": self.hash_id(ip_subnet(ip)) if self.bind_pass_to_subnet else ""}
        pass_token = self.sign_token("pass", pass_payload)
        secure = self.is_secure_request(req)
        res = json_response({"ok": True}, 200)
        res.set_cookies = [
            serialize_cookie(self.pass_cookie, pass_token, max_age=(self.pass_ttl_ms + 999) // 1000, secure=secure),
            serialize_cookie(self.seed_cookie, "", max_age=0, secure=secure),
        ]
        return res

    def _update_arms(self, bucket: str, difficulty: int, outcome: Any, ctx: Optional[List[float]] = None, solve_ms: Optional[int] = None) -> None:
        cfg = self.adaptive
        try:
            self.store.apply_outcome(
                f"arms:{bucket}",
                empty_arms_state(cfg),
                lambda state: apply_outcome(normalize_arms_state(state, cfg), difficulty, outcome, cfg, self.clock(), context=ctx, solve_ms=solve_ms),
                self.arms_ttl_seconds,
            )
        except Exception:
            pass

    def _load_ctx(self, nonce: str) -> List[float]:
        try:
            raw = self.store.get(f"ctx:{nonce}")
            if raw:
                obj = json.loads(raw)
                x = obj.get("x") if isinstance(obj, dict) else None
                if isinstance(x, list) and len(x) == 4 and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in x):
                    return [float(v) for v in x]
        except Exception:
            pass
        return [1.0, 0.0, 0.0, 0.0]

    def _record_shadow(self, bucket: str, rec_d: int, reason: str) -> None:
        ttl = 14 * 24 * 60 * 60
        try:
            rec_raw = self.store.get(f"shadow:{bucket}")
            rec = None
            if rec_raw:
                try:
                    rec = json.loads(rec_raw)
                except Exception:
                    rec = None
            if not isinstance(rec, dict):
                rec = {"count": 0, "higher": 0, "reasons": {}}
            rec["count"] = int(rec.get("count") or 0) + 1
            if rec_d > int(self.adaptive["base"]):
                rec["higher"] = int(rec.get("higher") or 0) + 1
            reasons = rec.get("reasons") if isinstance(rec.get("reasons"), dict) else {}
            reasons[reason] = int(reasons.get(reason) or 0) + 1
            rec["reasons"] = reasons
            rec["lastRec"] = rec_d
            rec["lastReason"] = reason
            self.store.set(f"shadow:{bucket}", json.dumps(rec, separators=(",", ":")), ex=ttl)
            idx_raw = self.store.get("shadow:index")
            idx = []
            if idx_raw:
                try:
                    idx = json.loads(idx_raw)
                except Exception:
                    idx = []
            if not isinstance(idx, list):
                idx = []
            if bucket not in idx:
                if len(idx) >= 5000:
                    return
                idx.append(bucket)
                self.store.set("shadow:index", json.dumps(idx, separators=(",", ":")), ex=ttl)
            return
        except Exception:
            pass
        shadow = self.stats["shadow"]
        if len(shadow) >= 5000 and bucket not in shadow:
            return
        prev = shadow.get(bucket) or {"count": 0, "higher": 0, "reasons": {}}
        prev["count"] += 1
        if rec_d > int(self.adaptive["base"]):
            prev["higher"] += 1
        prev["reasons"][reason] = prev["reasons"].get(reason, 0) + 1
        prev["lastRec"] = rec_d
        prev["lastReason"] = reason
        shadow[bucket] = prev

    def _shadow_summary(self) -> Dict[str, Any]:
        records = []
        try:
            idx_raw = self.store.get("shadow:index")
            if idx_raw:
                idx = json.loads(idx_raw)
                if isinstance(idx, list):
                    for b in idx[:5000]:
                        raw = self.store.get(f"shadow:{b}")
                        if raw:
                            try:
                                rec = json.loads(raw)
                            except Exception:
                                rec = None
                            if isinstance(rec, dict):
                                records.append(rec)
        except Exception:
            records = []
        if not records and self.stats.get("shadow"):
            records = list(self.stats["shadow"].values())
        higher = 0
        reasons: Dict[str, int] = {}
        for rec in records:
            if (rec.get("lastRec") or 0) > int(self.adaptive["base"]):
                higher += 1
            for k, n in (rec.get("reasons") or {}).items():
                try:
                    reasons[k] = reasons.get(k, 0) + int(n or 0)
                except Exception:
                    pass
        return {"buckets": len(records), "higher": higher, "reasons": reasons}

    def handle_endpoint(self, req: Request) -> Optional[Response]:
        path = req.path or "/"
        if path == self.verify_path:
            return self.verify(req)
        if path in (self.stats_path, self.metrics_path):
            if self.admin_token:
                given = req.header("x-powgate-token")
                if not safe_equal(given, self.admin_token):
                    return json_response({"error": "unauthorized"}, 401)
            if path == self.stats_path:
                return json_response(self.stats_json(), 200)
            return self.metrics_response()
        return None

    def stats_json(self) -> Dict[str, Any]:
        shadow = self._shadow_summary()
        mode = "shadow" if self.adaptive["shadow"] else ("adaptive" if self.adaptive["enabled"] else "fixed")
        ms_count = int(self.stats.get("solveMsCount") or 0)
        ms_sum = float(self.stats.get("solveMsSum") or 0)
        return {
            "allowed": self.stats["allowed"], "challenged": self.stats["challenged"],
            "passed": self.stats["passed"], "failed": self.stats["failed"],
            "denied": self.stats["denied"], "rateLimited": self.stats["rateLimited"],
            "abandoned": int(self.stats.get("abandoned") or 0),
            "solveMs": {"count": ms_count, "avgMs": int(round(ms_sum / ms_count)) if ms_count else 0},
            "difficulties": dict(self.stats["difficulties"]),
            "mode": mode, "baseDifficulty": int(self.adaptive["base"]),
            "adaptiveModel": self.adaptive.get("model"),
            "policyHash": self.policy_hash, "shadow": shadow,
        }

    def metrics_response(self) -> Response:
        s = self.stats_json()
        lines = [
            "# HELP powgate_allowed_total Requests allowed without challenge",
            "# TYPE powgate_allowed_total counter",
            f"powgate_allowed_total {s['allowed']}",
            "# HELP powgate_challenged_total Requests served the PoW challenge",
            "# TYPE powgate_challenged_total counter",
            f"powgate_challenged_total {s['challenged']}",
            "# HELP powgate_passed_total PoW verifications passed",
            "# TYPE powgate_passed_total counter",
            f"powgate_passed_total {s['passed']}",
            "# HELP powgate_failed_total PoW verifications failed",
            "# TYPE powgate_failed_total counter",
            f"powgate_failed_total {s['failed']}",
            "# HELP powgate_rate_limited_total Requests rejected by rate limit",
            "# TYPE powgate_rate_limited_total counter",
            f"powgate_rate_limited_total {s['rateLimited']}",
            "# HELP powgate_abandoned_total Client-reported PoW timeouts or give-ups",
            "# TYPE powgate_abandoned_total counter",
            f"powgate_abandoned_total {s['abandoned']}",
        ]
        for d, n in s["difficulties"].items():
            lines.append(f'powgate_challenges_by_difficulty{{difficulty="{d}"}} {n}')
        return Response(status=200, headers={"content-type": "text/plain; version=0.0.4; charset=utf-8", "cache-control": "no-store"}, body=("\n".join(lines) + "\n").encode("utf-8"))
