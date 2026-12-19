# powgate (Python)

Proof-of-work bot gate for Python web frameworks — a protocol-compatible port of the JavaScript `adaptive-pow-gate` package:

- Same cookie names and HMAC token format (`powgate_seed` / `powgate_pass`, base64url(JSON) + "." + hex HMAC-SHA256)
- Same policy option names and defaults (camelCase, e.g. `difficulty`, `adaptive`, `trustedProxies`, `clientIpHeader`, `rateLimit`)
- Same challenge page (inline synchronous JS SHA-256 solver, self-contained, English/Chinese)
- Same endpoints (`/__powgate/verify`, `/__powgate/stats`, `/__powgate/metrics`) and stats JSON shape
- Same hash-chained audit log format: a JSONL file written by Python verifies with the JS CLI (`powgate agent verify --audit audit.jsonl`) and vice versa

Zero runtime dependencies (Python 3.9+, standard library only).

## Install

From a clone of this repository:

```bash
pip install ./python
# or run without installing:
PYTHONPATH=python python your_app.py
```

## Flask

```python
import os
from flask import Flask
from powgate.flask import init_app

app = Flask(__name__)
init_app(app, secret=os.environ["POWGATE_SECRET"], difficulty=4)
```

`init_app` wraps `app.wsgi_app` with `PowGateWSGI`, so it works for any WSGI framework (Flask, Bottle, Django WSGI, Falcon WSGI…).

## FastAPI / Starlette

```python
import os
from fastapi import FastAPI
from powgate.asgi import PowGateASGI

app = FastAPI()
app.add_middleware(PowGateASGI, secret=os.environ["POWGATE_SECRET"], difficulty=4)
```

## Django

```python
# settings.py
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "powgate.django_middleware.PowGateMiddleware",   # before CsrfViewMiddleware: it answers /__powgate/verify itself
    # ... the rest of your middleware
]
POWGATE_SECRET = os.environ["POWGATE_SECRET"]
POWGATE_CONFIG = {
    "difficulty": 4,
    "trustedProxies": ["127.0.0.1", "::1"],          # behind nginx/gunicorn proxy
    "rateLimit": {"limit": 120, "windowMs": 60000},
    "auditSink": None,                                # see "Audit log" below for a file sink
}
```

The middleware answers `/__powgate/verify`, `/__powgate/stats` and `/__powgate/metrics` directly (no `urls.py` needed) and wraps page GET/HEAD requests; POST/PUT/DELETE pass through untouched.

## Options

All gate options from the JS reference apply (`docs/policy.md` in the repository root). Quick list:
`secret` (required, ≥16 chars; placeholder-looking values are rejected), `difficulty`, `adaptive`, `store` (default `MemoryStore`; `RedisStore(url=..., token=...)` for Upstash-compatible REST), `seedTtlMs`, `passTtlMs`, `bindSeedToSubnet`, `bindPassToSubnet`, `verifyPath`, `statsPath`, `metricsPath`, `adminToken`, `protectHtmlOnly`, `allowPaths`, `denyPaths`, `allowBots`, `allowExtensions`, `allowIps`, `denyIps`, `trustedProxies`, `clientIpHeader`, `secureCookies`, `rateLimit`, `verifyRateLimit`, `violationWindowSeconds`, `armsTtlSeconds`, `locale`, `siteName`, `auditSink`, `clock`, `rng`, `ipResolver`.

Invalid options raise `GateConfigError` at startup. Unknown keys are rejected, as in JS.

### IP resolution behind a proxy

- Direct WSGI/ASGI/Django (gunicorn/uvicorn → app): the socket peer (`REMOTE_ADDR` / ASGI `client`) is used.
- nginx/Caddy in front: add `trustedProxies=["127.0.0.1", "::1"]`; the rightmost untrusted `X-Forwarded-For` hop is used and `X-Forwarded-Proto: https` enables `Secure` cookies.
- Serverless/other platforms: set `clientIpHeader` to a header your platform overwrites (e.g. `"cf-connecting-ip"`), or pass `ipResolver(request)`.
- Client-supplied `x-powgate-*` headers are never trusted; with none of the above configured, all visitors share the `unknown` bucket.

## Audit log

```python
from powgate import FileAuditLog

audit = FileAuditLog("/var/log/powgate-audit.jsonl")
gate = PowGateWSGI(app.wsgi_app, secret=secret, difficulty=4, auditSink=audit)
# or in Django: POWGATE_CONFIG = {..., "auditSink": audit}
```

Writes `gate.decision` and `gate.verify` events with `seq`, `prev`, `hash` (SHA-256 over canonical JSON), 16-hex `ipHash` (never raw IP), no query strings, and `policyHash`. Verify with either implementation:

```bash
powgate agent verify --audit audit.jsonl              # JS CLI
python -c "from powgate import verify_audit_log; print(verify_audit_log(open('audit.jsonl').read()))"
```

A tampered audit file is refused on the next append.

## Parity notes

- Implemented in Python: fixed + adaptive difficulty (Thompson sampling, shadow mode, violation escalation), subnet/seed/pass binding, one-time seed nonce (with in-process fallback on store outage), IPv4/IPv6 CIDR (incl. `::ffff:` mapped addresses), rate limits, trusted proxy / client-ip header resolution, secure cookies, challenge page, stats and Prometheus metrics, audit log.
- `policyHash` is computed the same way (stable options → canonical JSON → SHA-256) but the JS and Python option dictionaries differ in internal defaults, so compare hashes within one runtime.
- The Python package currently includes the deterministic middleware only. The autonomous `agent run` loop and CLI live in Node (`bin/powgate.js`); they read the same stats JSON and the same audit log format, so you can run the Python middleware and the Node agent side by side.
- The inline challenge page is byte-compatible in behavior; the solver script is the same JavaScript source.

## Tests

```bash
PYTHONPATH=python python3 -m unittest discover -s python/tests -v
```

Covers token roundtrips/UTF-8, CIDR/mapped IPv6, the full challenge→solve→verify→pass flow, header-bypass resistance, rate limits, trusted proxies, adaptive escalation/shadow, audit chain tamper detection, a Python-written audit log verified by the JS CLI, WSGI and ASGI end-to-end flows, and a real FastAPI `TestClient` roundtrip (skipped if fastapi/httpx are not installed).
