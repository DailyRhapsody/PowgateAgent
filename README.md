# PowgateAgent — auditable proof-of-work gate + autonomous policy agent

An open-source proof-of-work (PoW) gate for websites, with a control-plane agent and a tamper-evident audit log. The repository/project name is **PowgateAgent**; the Python package and CLI stay `powgate` (`pip install ./python`, `python -m powgate`).

- **Python** (`python/powgate`) is the main implementation: WSGI/ASGI/Django middleware, Redis/memory stores, Thompson adaptive policy, control-plane agent (`inspect / propose / apply / verify / run`) and autonomous loop with rollback.
- **Rust** (`rust/`, crate `powgate-proxy`) is a single-binary reverse proxy for any HTTP site (PHP, WordPress, static, Python, Node, Java…), protocol- and audit-compatible with the Python implementation.
- **Edge adapter (JavaScript, `edge/`)** for Cloudflare Workers / Workers Routes, Next.js middleware, Vercel Edge, Deno / Bun — the platforms where only JS can run. It is a self-contained implementation of the same protocol (`powgate-edge.mjs`) with Workers/KV/Upstash stores and a chained audit sink; the browser solver (`python/powgate/solver.js`) is the only other JS, generated into `edge/solver-text.mjs`.
- **PHP single-file gate (`php/powgate.php`)** for shared hosting / WordPress — the runtime that almost every remaining site has. Same protocol and audit format; `php/wordpress-mu-plugin.php` is a ready mu-plugin.
- **JavaScript accounted for**: one browser solver (`python/powgate/solver.js`, ~4.8 KB, also embedded in the PHP single file and compiled into the Rust binary) plus the edge adapter (`edge/powgate-edge.mjs`, the only way to run on JS-only platforms). Server-side Node was removed in v2.0.0 (last Node version: `v1.4.0`).

## Coverage by hosting type

| Site runs on | Entry point |
|---|---|
| Any server / VPS / Docker (PHP, WordPress, static, Python, Node, Java…) | Rust `powgate-proxy` reverse proxy |
| Python apps: Django / Flask / FastAPI | Python middleware (`powgate.django_middleware`, `powgate.flask`, `powgate.asgi`) |
| Shared hosting / WordPress (PHP only) | `php/powgate.php` single file or WordPress mu-plugin |
| Cloudflare Workers / Workers Routes (can front any origin) | `edge/powgate-edge.mjs` (store: KV or Upstash) |
| Next.js / Vercel Edge | `edge/powgate-edge.mjs` in `middleware.ts` |

The audit CLI, adaptive Thompson policy and autonomous agent use the Python `powgate` package; they read the same `/__powgate/stats` JSON and the same hash-chained audit format written by the Rust, PHP and edge implementations (cross-verified in tests).

## Quick start

### Flask / any WSGI framework

```python
import os
from flask import Flask
from powgate.flask import init_app

app = Flask(__name__)
init_app(app, secret=os.environ["POWGATE_SECRET"], difficulty=4)
```

### FastAPI / Starlette (ASGI)

```python
from fastapi import FastAPI
from powgate.asgi import PowGateASGI

app = FastAPI()
app.add_middleware(PowGateASGI, secret=os.environ["POWGATE_SECRET"], difficulty=4)
```

### Django

```python
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "powgate.django_middleware.PowGateMiddleware",   # before CsrfViewMiddleware: answers /__powgate/* itself
    ...
]
POWGATE_SECRET = os.environ["POWGATE_SECRET"]
POWGATE_CONFIG = {"difficulty": 4, "trustedProxies": ["127.0.0.1", "::1"]}
```

### Any site, no Python code: Rust reverse proxy

```bash
cd rust && cargo build --release
POWGATE_SECRET=$(openssl rand -hex 24) target/release/powgate-proxy \
  --upstream http://127.0.0.1:3000 --port 8787 --host 127.0.0.1 --audit audit.jsonl
```

Terminate TLS in front (nginx/Caddy) and set `trustedProxies` in the policy.

### Install Python package

```bash
pip install ./python        # from a clone of this repository (not on PyPI)
requirements: Python >= 3.9, standard library only. Rust build requires stable Rust; runtime is a single binary (~0.9 MB stripped).
```

## How it works

1. A visitor requests a page without a valid `powgate_pass` cookie.
2. The gate returns a self-contained challenge page (English/Chinese, follows `Accept-Language`) and sets a short-lived HMAC-signed `powgate_seed` cookie with a random nonce, the difficulty and the expiry.
3. The browser's inline solver (`python/powgate/solver.js`) hashes `nonce:counter` with SHA-256 until the digest starts with `difficulty` hex zeros (difficulty 4 ≈ 65,536 hashes ≈ 100 ms; difficulty 5 ≈ 1,048,576 hashes ≈ 1.5 s). Budget is 8× the expected work with a timeout message.
4. The page POSTs the counter to `/__powgate/verify`; the gate checks the proof, burns the seed nonce once, verifies the subnet binding, and sets `powgate_pass` (HttpOnly, SameSite=Lax, 7 days by default).
5. Requests with a valid pass go straight through. Only `GET`/`HEAD` requests are gated; other methods are never touched. Static extensions and `allowPaths` bypass; the `Accept` header is never trusted for bypass.

Cookie wire format: `powgate_seed` / `powgate_pass` = `base64url(JSON payload) + "." + hex HMAC-SHA256(secret, "seed:"+body or "pass:"+body)`. Tokens are interchangeable between the Python and Rust implementations when they share a secret.

## Policy

Same camelCase option names in Python (`Gate(...)`, `POWGATE_CONFIG`) and Rust (`--policy file.json`):

`secret`, `difficulty`, `adaptive` (`enabled`, `shadow`, `base`, `min`, `max`, `violationsToEscalate`, `cost`, `cooldownMs`, `learnFromFailures`), `store` (Python: `MemoryStore` / `RedisStore(url=..., token=...)`), `seedTtlMs`, `passTtlMs`, `bindSeedToSubnet`, `bindPassToSubnet`, `passCookie`, `seedCookie`, `verifyPath`, `statsPath`, `metricsPath`, `adminToken`, `protectHtmlOnly`, `allowPaths`, `denyPaths`, `allowBots`, `allowExtensions`, `allowIps`, `denyIps`, `trustedProxies`, `clientIpHeader`, `secureCookies`, `rateLimit`, `verifyRateLimit`, `violationWindowSeconds`, `armsTtlSeconds`, `locale`, `siteName`, `auditSink`, `ipResolver`, `clock`, `rng`. Proxy keys (Rust / policy JSON): `upstream`, `upstreams`, `port`, `host`, `maxBodyBytes`.

Invalid option names or types fail at startup. **IP resolution:** the TCP peer is used directly; put your reverse proxy in `trustedProxies` to honor `X-Forwarded-For`/`X-Forwarded-Proto`; on serverless platforms set `clientIpHeader` to a header the platform overwrites (e.g. `cf-connecting-ip`). Client-supplied `x-powgate-*` headers are never trusted.

### Difficulty policy

- Fixed mode (default): every challenge uses `difficulty`.
- Optional adaptive controller (Thompson sampling over a two-rung ladder, `base` and `base+1`): valid pass → allowed; violations ≥ `violationsToEscalate` → `max` for that IP only; otherwise Beta arms sampled per subnet bucket minus `cost` per rung with a `cooldownMs` guard. `adaptive.enabled` defaults to `false`; when you pass an `adaptive` object it defaults to `shadow: true` (records recommendations and shadow stats without changing difficulty). `learnFromFailures` defaults to `false`.
- Rust proxy implements fixed difficulty, per-IP violation escalation and shadow counters; the Thompson promotion and the agent CLI live in Python.

## Audit log (hash-chained JSONL)

Pass `auditSink=FileAuditLog("audit.jsonl")` in Python or `--audit audit.jsonl` in Rust. Events: `gate.decision`, `gate.verify`, plus agent events (`agent.proposal`, `agent.applied`, `agent.cycle`, `agent.noop`, `agent.rollback`, `agent.error`, `agent.notify_failed`).

Each line has `seq`, `ts`, `type`, `prev`, `hash` (SHA-256 over canonical JSON with sorted keys), `policyHash`, `ipHash` (16-hex HMAC, never the raw IP) and no query strings. Verify or detect tampering:

```bash
python -m powgate agent verify --audit audit.jsonl
```

A tampered file is refused on the next append. Python- and Rust-written logs verify with the same checker (the Rust end-to-end test's 7-entry chain was verified).

## Control-plane agent & autonomous mode (Python)

```bash
# 1. Observe and propose (nothing is applied)
python -m powgate agent propose --policy site.json --stats http://127.0.0.1:8787/__powgate/stats \
  --out proposal.json --audit audit.jsonl

# 2. Human approval
python -m powgate agent apply --policy site.json --proposal proposal.json --approve --audit audit.jsonl --by alice

# 3. Fully autonomous loop: observe -> propose -> auto-apply -> watch -> rollback
POWGATE_ADMIN_TOKEN=... python -m powgate agent run --policy site.json \
  --stats http://127.0.0.1:8787/__powgate/stats --audit audit.jsonl \
  --interval 300 --notify-url https://hooks.example.com/powgate

# One cycle per cron tick / dry run
python -m powgate agent run --policy site.json --stats stats.json --audit audit.jsonl --once --dry-run
```

Guardrails: the agent can only edit `adaptive.enabled`, `adaptive.shadow`, `adaptive.violationsToEscalate`, `adaptive.cooldownMs`, `adaptive.cost`, `rateLimit.limit`, `verifyRateLimit.limit` within hard bounds; `difficulty`, IP/path lists, proxies, secrets and tokens are off-limits. `apply` requires `--approve`, refuses stale proposals (policy hash changed), recomputes the policy from the current file, writes a `.bak` backup and audits the result.

Autonomous mode auto-applies only four narrow actions under stricter evidence than human proposals: observe-only shadow bootstrap; shadow→adaptive promotion (≥20 buckets, ≥5 flagged); rate-limit raise ×1.5 (≥30 rejections, ≥10% pressure, never lowers); escalation threshold +1 (≥100 failures, ≥20% failure share). One action per cycle, 30-minute cooldown, 1-hour watch window, automatic rollback on a ≥20-failure / ≥25%-failure-ratio spike, 6-hour block on the rolled-back knob, webhook notifications, atomically written state file `<policy>.agent-state.json`. Every cycle is audited; the agent refuses to start on a tampered audit log.

Optional model brain (`--brain openai`, `POWGATE_LLM_URL` / `POWGATE_LLM_KEY` / `POWGATE_LLM_MODEL`) can only select from the deterministic candidate list and write a rationale; values stay heuristic and are re-validated at apply time; failures fall back to heuristics with `brainError` recorded.

## Subpackages

- [python/README.md](python/README.md) — Django/Flask/FastAPI middleware, options, IP resolution, stores, agent CLI, parity notes.
- [rust/README.md](rust/README.md) — standalone reverse proxy build/run, scope, parity notes.
- [edge/README.md](edge/README.md) — Cloudflare Workers / Next.js middleware adapter, Upstash/KV stores, chained audit sink.
- [php/README.md](php/README.md) — single-file PHP gate, WordPress mu-plugin, `storePath`/`auditPath` options.
- [docs/agent.md](docs/agent.md) — agent/autonomy model, event schema, rollback rules, threat boundaries.
- [CONTRIBUTING.md](CONTRIBUTING.md) — development and release process. [SECURITY.md](SECURITY.md) — reporting and scope. [CHANGELOG.md](CHANGELOG.md) — versions.

## Limitations

- PoW is a speed bump, not a wall: it raises cost for scripts that do not execute JavaScript; real browsers, headless browsers and GPU solvers are not stopped.
- Only `GET`/`HEAD` are gated and rate-limited; protect POST/API endpoints with your app's auth and edge limits.
- `protectHtmlOnly` means "skip static extensions and `allowPaths`", not "inspect `Accept`".
- `allowBots` matches `User-Agent`, which is spoofable.
- The Rust proxy only forwards to `http://` upstreams (TLS terminated in front) and lacks the Thompson promotion.
- `MemoryStore` counters are per process; use `RedisStore` (Upstash REST) behind multiple workers.

## Testing

```bash
PYTHONPATH=python python3 -m unittest discover -s python/tests -v   # 25 tests
cd rust && cargo test                                               # 9 tests
node --test edge/test/*.test.mjs                                    # 5 tests
php php/tests/test.php                                              # 1 script, many assertions
node tools/build_assets.mjs    # regenerate edge/solver-text.mjs + php/powgate.php from solver.js
```

Assets: `python/powgate/solver.js` is the single source for the browser solver; `node tools/build_assets.mjs` regenerates `edge/solver-text.mjs` and `php/powgate.php` from it (Rust compiles the same file in via `include_str!`).
- Cross-language checks done: Python verifies its own chained audit log; edge (JS) chained audit log verified by Python CLI; PHP audit log verified by Python CLI; Rust audit log verified by Python CLI (earlier release) and Rust/Python/PHP/edge all share the same canonical JSON hash chain.

License: MIT.
