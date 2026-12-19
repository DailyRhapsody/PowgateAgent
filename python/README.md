# powgate (Python) — PowgateAgent's main implementation

Proof-of-work bot gate for Python web frameworks — the main implementation of this repository.

- Same cookie names and HMAC token format (`powgate_seed` / `powgate_pass`, base64url(JSON) + "." + hex HMAC-SHA256)
- Same policy option names and defaults (camelCase, e.g. `difficulty`, `adaptive`, `trustedProxies`, `clientIpHeader`, `rateLimit`)
- Self-contained challenge page (inline synchronous JS SHA-256 solver from `powgate/solver.js`, English/Chinese)
- Same endpoints (`/__powgate/verify`, `/__powgate/stats`, `/__powgate/metrics`) and stats JSON shape
- Hash-chained audit log (`FileAuditLog` / `MemoryAuditLog`), control-plane agent CLI and autonomous loop
- Zero runtime dependencies (Python 3.9+, standard library only)

## Install

```bash
pip install ./python        # from a clone of this repository
# or run without installing:
PYTHONPATH=python python your_app.py
```

## Framework adapters

### Flask (any WSGI framework)

```python
import os
from flask import Flask
from powgate.flask import init_app

app = Flask(__name__)
init_app(app, secret=os.environ["POWGATE_SECRET"], difficulty=4)
```

`init_app` wraps `app.wsgi_app` with `PowGateWSGI`, so Bottle/Falcon/Django-WSGI etc. work the same way with `from powgate.wsgi import PowGateWSGI; app.wsgi_app = PowGateWSGI(app.wsgi_app, ...)`.

### FastAPI / Starlette (ASGI)

```python
import os
from fastapi import FastAPI
from powgate.asgi import PowGateASGI

app = FastAPI()
app.add_middleware(PowGateASGI, secret=os.environ["POWGATE_SECRET"], difficulty=4)
```

### Django

```python
# settings.py
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "powgate.django_middleware.PowGateMiddleware",   # before CsrfViewMiddleware: it answers /__powgate/verify itself
    ...
]
POWGATE_SECRET = os.environ["POWGATE_SECRET"]
POWGATE_CONFIG = {
    "difficulty": 4,
    "trustedProxies": ["127.0.0.1", "::1"],
    "rateLimit": {"limit": 120, "windowMs": 60000},
    # "auditSink": FileAuditLog("/var/log/powgate-audit.jsonl"),
}
```

The middleware answers `/__powgate/verify`, `/__powgate/stats` and `/__powgate/metrics` directly (no `urls.py` entry needed) and wraps page GET/HEAD requests; POST/PUT/DELETE pass through untouched.

## Options

`secret` (required, ≥16 chars; placeholder-looking values rejected), `difficulty`, `adaptive` (`enabled`, `shadow`, `base`, `min`, `max`, `violationsToEscalate`, `cost`, `cooldownMs`, `learnFromFailures`, `learnAbandons`, `model`, `humanBudgetMs`, `frictionWeight`), `store` (default `MemoryStore`; `RedisStore(url=..., token=...)` for Upstash-compatible REST), `seedTtlMs`, `passTtlMs`, `bindSeedToSubnet`, `bindPassToSubnet`, `verifyPath`, `statsPath`, `metricsPath`, `adminToken`, `protectHtmlOnly`, `allowPaths`, `denyPaths`, `allowBots`, `allowExtensions`, `allowIps`, `denyIps`, `trustedProxies`, `clientIpHeader`, `secureCookies`, `rateLimit`, `verifyRateLimit`, `violationWindowSeconds`, `armsTtlSeconds`, `locale`, `siteName`, `auditSink`, `clock`, `rng`, `ipResolver`.

Invalid options raise `GateConfigError` at startup; unknown keys are rejected.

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
# Django: POWGATE_CONFIG = {..., "auditSink": audit}
```

Writes `gate.decision`, `gate.verify` (including `solveMs` when the client reports it) and `gate.challenge.abandon` (client-reported `timeout` / `give_up` with `ms`) events with `seq`, `prev`, `hash` (SHA-256 over canonical JSON), 16-hex `ipHash` (never raw IP), no query strings and `policyHash`. Verify:

```bash
python -m powgate agent verify --audit audit.jsonl
```

A tampered audit file is refused on the next append. The Rust `powgate-proxy` writes the same format and the same checker verifies it (and vice versa, since the format is byte-level canonical JSON).

## Control-plane agent & autonomous mode

```bash
# Observe / propose (nothing applied)
python -m powgate agent inspect --policy site.json --stats stats.json
python -m powgate agent propose --policy site.json --stats http://127.0.0.1:8787/__powgate/stats \
  --out proposal.json --audit audit.jsonl

# Human approval
python -m powgate agent apply --policy site.json --proposal proposal.json --approve --audit audit.jsonl --by alice

# Verify the audit chain at any time
python -m powgate agent verify --audit audit.jsonl

# Fully autonomous loop (daemon) or one cycle per cron tick
POWGATE_ADMIN_TOKEN=... python -m powgate agent run --policy site.json \
  --stats http://127.0.0.1:8787/__powgate/stats --audit audit.jsonl \
  --interval 300 --min-interval 1800 --watch 3600 --notify-url https://hooks.example.com/powgate
python -m powgate agent run --policy site.json --stats stats.json --audit audit.jsonl --once
python -m powgate agent run --policy site.json --stats stats.json --audit audit.jsonl --once --dry-run
```

Also available as the `powgate` console script after `pip install ./python`.

Other CLI helpers: `python -m powgate check --policy site.json` (validate a policy; needs `POWGATE_SECRET`), `python -m powgate solve --nonce <hex> --difficulty 4`, `python -m powgate sim --buckets 8 --requests 80 --seeds 3` (offline comparison of `fixed4` / `fixed5` / `thompson` / `contextual`).

### Adaptive model, reward and shadow persistence (v2.2)

- `adaptive.model`: `contextual` (default) = Bayesian linear Thompson sampling per arm over context `[1, suspiciousUa, requestPressure, recentViolations]`; `thompson` = legacy Beta arms (kept for comparison). Legacy Beta state migrates to contextual priors automatically.
- Reward: human-like context → passed reward `1 − cost·(d−base) − frictionWeight·min(1, solveMs/humanBudgetMs)`, abandoned = 0; bot-like context (suspicious UA / request pressure / violations) → blocked (abandoned or invalid) = 1, passed = 0. `learnAbandons` defaults true; `learnFromFailures` stays false by default.
- The browser solver posts `{counter, ms}` on success and `{report: "timeout"|"give_up", ms}` on friction; reports are counted as `abandoned` (stats + `powgate_abandoned_total`) and audited as `gate.challenge.abandon`, without incrementing violations.
- Shadow bucket records and the bucket index live in the shared store (`shadow:<bucket>`, `shadow:index`, 14-day TTL), not process memory; `/__powgate/stats` aggregates them plus `abandoned`, `solveMs {count, avgMs}`, `adaptiveModel`.

- Agent-editable knobs only (7 fields, bounded); `difficulty`, IP/path lists, proxies, secrets and tokens are never agent-editable.
- Autonomous mode auto-applies only: shadow bootstrap, shadow→adaptive promotion (≥20 buckets / ≥5 flagged), rate-limit raise ×1.5 (≥30 rejections & ≥10% pressure), escalation threshold +1 (≥100 failures & ≥20% failure share). One action per cycle, cooldown, 1 h watch window, automatic rollback on +20 failures with ≥25% failure share, 6 h block on the rolled-back knob, webhook notifications, atomic state file `<policy>.agent-state.json`, all audited.
- `--brain openai` (`POWGATE_LLM_URL` / `POWGATE_LLM_KEY` / `POWGATE_LLM_MODEL`) can only select from deterministic candidates and write a rationale; values are re-validated at apply; failures fall back to heuristics with `brainError`.
- Full model, event schema and rollout: `../docs/agent.md`.

## Tests

```bash
PYTHONPATH=python python3 -m unittest discover -s python/tests -v
```

36 unittest cases: token roundtrips/UTF-8, CIDR/mapped IPv6, full challenge→solve→verify→pass flow, header-bypass resistance, rate limits, trusted proxies, adaptive escalation/shadow, reward shaping, abandon/invalid learning, contextual arm learning (bot→high, human→low), Thompson model + state migration, timeout report without violation, `solveMs` audit, shadow persistence across workers, solver friction reporting, simulator comparisons + `sim` CLI, audit chain tamper detection, WSGI and ASGI end-to-end, real FastAPI TestClient roundtrip, agent rules, guardrail tamper rejection, OpenAI brain sandboxing, autonomous bootstrap/cooldown/rollback/block/dry-run, and CLI `agent inspect/propose/apply/verify/run --once` end-to-end.
