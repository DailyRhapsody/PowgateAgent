# adaptive-pow-gate

[![CI](https://github.com/DailyRhapsody/adaptive-pow-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/DailyRhapsody/adaptive-pow-gate/actions/workflows/ci.yml)

**An open-source proof-of-work gate for any website** — a small, dependency-free JavaScript library + CLI that sits in front of your pages, serves a tiny JavaScript proof-of-work challenge to clients that have not passed yet, and lets humans through in roughly 100 ms (difficulty 4) without cookies, accounts or CAPTCHAs.

It is built for the small, self-hosted web: blogs, documentation sites, forums, WordPress sites, static sites and anyone tired of AI crawlers ignoring `robots.txt`.

> **What it is and is not.** A PoW gate is a speed bump. It raises the cost of bulk HTML fetching for scripts that do not execute JavaScript. It does not stop a scraper that runs a real browser or a GPU solver, and it does not replace authentication, rate limits or monitoring. See [Limitations](#limitations).

## Why another proof-of-work gate?

[Anubis](https://github.com/TecharoHQ/anubis) (about 25k GitHub stars in December 2026) proved that a PoW gate is useful: it is a single Go reverse proxy that reads a YAML policy and serves a challenge page to clients. That design leaves room for other deployments:

- **Non-Go stacks.** Anubis is a standalone Go binary. This project runs in Node.js, Cloudflare Workers, Deno, Bun, Express/Connect, Hono and Next.js, or as a zero-code Node reverse proxy for PHP/WordPress/static sites.
- **Fixed difficulty.** Anubis picks a difficulty from rules you write. Here difficulty is a policy decision over two rungs (4 and 5) with guardrails; the adaptive controller is off by default, has a shadow (observe-only) mode, and can be turned on without changing the human experience unexpectedly.
- **Offline replay.** `powgate sim` and `powgate check` let you inspect what a policy would do before pointing traffic at it.
- **Small surface.** The core has zero npm dependencies and uses only Web-standard APIs (`crypto.subtle`, `Request`, `Response`, `URL`). The whole challenge page is self-contained.

Related reading: Anubis issue [#2087 "Difficulty 5 takes 5 minutes"](https://github.com/TecharoHQ/anubis/issues/2087), [#2048 "Challenge difficulty ranges"](https://github.com/TecharoHQ/anubis/issues/2048), [#1626 Caddy module](https://github.com/TecharoHQ/anubis/issues/1626), [#555 multiple services](https://github.com/TecharoHQ/anubis/issues/555), [#2185 external policy server](https://github.com/TecharoHQ/anubis/issues/2185).

## Quick start (30 seconds)

Requirements: Node.js 20 or newer. The package is distributed from GitHub Releases (no npm account needed).

```bash
# 1. Try the demo: an origin on :8788 behind the gate on :8787
npx -y github:DailyRhapsody/adaptive-pow-gate#v1.4.0 demo

# Open http://127.0.0.1:8787/protected in a browser (slow, it challenges),
# and compare with the origin: http://127.0.0.1:8788/protected (no gate).
# Stats: http://127.0.0.1:8787/__powgate/stats
```

### Put it in front of your existing site (any language, zero code)

```bash
export POWGATE_SECRET=$(openssl rand -hex 24)
npx -y github:DailyRhapsody/adaptive-pow-gate#v1.4.0 proxy \
  --upstream http://127.0.0.1:3000 --port 8787 --host 127.0.0.1
# Point nginx/Caddy at 127.0.0.1:8787 and terminate TLS there.
```

Your site keeps running unchanged on port 3000. Only `GET`/`HEAD` HTML-like requests (anything without a static file extension or an allowed path) are challenged; POST/PUT/DELETE requests, static files, `robots.txt`, feeds, search-engine crawlers and feed readers pass through untouched.

**Behind nginx/Caddy:** configure `trustedProxies` in the policy file (or pass a custom `ipResolver` in library mode) so the gate reads the real client IP from `X-Forwarded-For` instead of seeing `127.0.0.1`. See [docs/adapters.md](docs/adapters.md#nginx-in-front-of-powgate-proxy).

### Policy file

```bash
cp examples/powgate.policy.json my-policy.json
POWGATE_SECRET=$(openssl rand -hex 24) npx -y github:DailyRhapsody/adaptive-pow-gate#v1.4.0 \
  proxy --policy my-policy.json
```

`secret` is read from `POWGATE_SECRET` when set (the environment wins over the file). Never commit a real secret. Validate before deploying:

```bash
POWGATE_SECRET=$(openssl rand -hex 24) npx -y github:DailyRhapsody/adaptive-pow-gate#v1.4.0 check --policy my-policy.json
```

`check` rejects unknown option names, wrong types, missing secret and placeholder secrets. Options that pass at startup do not fail later: a typo in a policy file fails the process, not an individual visitor.

## Frameworks and runtimes

The core exposes `createFetchGate(options)` which returns `{ gate, handler, wrap }` working with the Web Fetch API. Ready-made adapters are exported from the same package — see [docs/adapters.md](docs/adapters.md) for runnable examples of each.

| Runtime / framework | Import | Entry |
|---|---|---|
| Node reverse proxy CLI | `powgate proxy` | any HTTP site |
| Cloudflare Workers / Deno / Bun | `createFetchGate` | `wrap(app)` or `handler(request, app)` |
| Express / Connect | `createNodeMiddleware` | `app.use(...)` |
| Plain Node `http` | `createNodeHandler` | `http.createServer(...)` |
| Next.js App Router | `createFetchGate` + `createNextRouteHandlers` | `middleware.ts` + route handler |
| Hono | `createHonoMiddleware` | `app.use('*', ...)` |
| Python: Django / Flask / FastAPI | `powgate` (pip, stdlib only) | WSGI / ASGI / Django middleware — see [python/README.md](python/README.md) |
| Rust standalone proxy | `powgate-proxy` (single binary) | `--upstream http://127.0.0.1:3000` — see [rust/README.md](rust/README.md) |

### Next.js App Router (two files)

Both files must use the **same** custom paths; the default gate endpoints are `/__powgate/*`.

```ts
// app/api/powgate/[...path]/route.ts
import { createNextRouteHandlers } from 'adaptive-pow-gate';

export const { GET, POST } = createNextRouteHandlers({
  secret: process.env.POWGATE_SECRET!,
  difficulty: 4,
  verifyPath: '/api/powgate/verify',
  statsPath: '/api/powgate/stats',
  metricsPath: '/api/powgate/metrics',
});
```

```ts
// middleware.ts (Edge runtime, Web APIs only)
import { NextResponse } from 'next/server';
import { createFetchGate } from 'adaptive-pow-gate';

const { wrap } = createFetchGate({
  secret: process.env.POWGATE_SECRET!,
  difficulty: 4,
  verifyPath: '/api/powgate/verify',
  statsPath: '/api/powgate/stats',
  metricsPath: '/api/powgate/metrics',
});

export const middleware = wrap(() => NextResponse.next());
export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'] };
```

`middleware.ts` is what protects pages; the route handler answers the gate endpoints when the middleware hands them over. Each Edge isolate has its own in-memory counters — pass a shared `RedisStore` if you need consistent limits across instances.

### Cloudflare Workers

```js
import { createFetchGate } from 'adaptive-pow-gate';

let cached;
const getGate = (env) => (cached ??= createFetchGate({
  secret: env.POWGATE_SECRET,
  difficulty: 4,
  clientIpHeader: 'cf-connecting-ip', // Cloudflare overwrites this header with the real client IP
}));

export default {
  fetch(request, env, ctx) {
    return getGate(env).wrap(() => new Response('Hello from origin'))(request, env, ctx);
  },
};
```

In Workers, `clientIpHeader: 'cf-connecting-ip'` is how the gate learns the visitor IP (see [IP resolution](#ip-resolution)).

### Python (Django / Flask / FastAPI)

The `python/` directory contains a zero-dependency Python port with the same cookie/HMAC wire format, policy option names, endpoints, stats JSON and hash-chained audit log format:

```bash
pip install ./python        # from a clone of this repository; not on PyPI
```

```python
# Flask (any WSGI framework)
import os
from powgate.flask import init_app
init_app(app, secret=os.environ["POWGATE_SECRET"], difficulty=4)

# FastAPI / Starlette
from powgate.asgi import PowGateASGI
app.add_middleware(PowGateASGI, secret=os.environ["POWGATE_SECRET"], difficulty=4)

# Django settings.py
MIDDLEWARE = ["django.middleware.security.SecurityMiddleware", "powgate.django_middleware.PowGateMiddleware", ...]
POWGATE_SECRET = os.environ["POWGATE_SECRET"]
POWGATE_CONFIG = {"difficulty": 4, "trustedProxies": ["127.0.0.1", "::1"]}
```

Audit logs written by the Python middleware verify with the Node CLI (`powgate agent verify --audit audit.jsonl`), and tokens issued by one runtime verify in the other. The autonomous `powgate agent run` loop stays in Node and works against the same `/__powgate/stats` and audit files. Details: [python/README.md](python/README.md).

### Rust standalone proxy

The `rust/` directory contains `powgate-proxy`, a single native binary reverse proxy for any HTTP site (TLS terminated in front):

```bash
cd rust && cargo build --release
POWGATE_SECRET=$(openssl rand -hex 24) target/release/powgate-proxy \
  --upstream http://127.0.0.1:3000 --port 8787 --host 127.0.0.1 --audit audit.jsonl
```

It shares the cookie/HMAC format, policy keys, challenge page, endpoints and hash-chained audit format with the JS/Python implementations (a Rust-written audit log verifies with `powgate agent verify --audit`). Scope: fixed difficulty + violation escalation + shadow counters; Thompson promotion and the `powgate agent` CLI stay in Node. Details: [rust/README.md](rust/README.md).

## How it works

1. A visitor requests a page and has no valid `powgate_pass` cookie.
2. The gate returns a self-contained challenge page (language follows `Accept-Language`, English/Chinese included) and sets a short-lived, HMAC-signed `powgate_seed` cookie containing a random nonce, the chosen difficulty and an expiry.
3. The browser runs a synchronous SHA-256 solver until the hash of `nonce:counter` starts with `difficulty` hex zeros (difficulty 4 expects 65,536 hashes ≈ 100 ms on a laptop; difficulty 5 expects 1,048,576 ≈ 1.5 s). Budget is 8× the expected hashes with a timeout message.
4. The page POSTs the counter to `/__powgate/verify`. The server checks the proof, burns the seed nonce once (a replay returns 400), verifies the client is still in the same `/24` (IPv4) or `/48` (IPv6), and sets `powgate_pass` (HttpOnly, SameSite=Lax, 7 days by default).
5. Later requests with a valid pass go straight through.

Non-`GET`/`HEAD` requests are never inspected or gated; they are forwarded as-is.

### Difficulty policy

- Fixed mode (default): every challenge uses `difficulty` (default 4).
- Optional adaptive controller: a small two-rung ladder (`base` and `base+1`, default 4 and 5). Rules with priority:
  1. valid pass → allowed (never challenged);
  2. that IP's failed PoW count reaches `violationsToEscalate` (default 2) → `max` for that IP only, violations are keyed by HMAC(IP);
  3. otherwise Thompson-sample each rung of its subnet bucket's Beta arms minus `cost` per rung above base. A raise starts a `cooldownMs` window (default 1 h) during which the bandit cannot raise again.
- `adaptive.enabled` defaults to `false`. When you pass an `adaptive` object it starts in `shadow` mode (`shadow: true` by default): recommendations and bucket statistics are recorded at `/__powgate/stats`, difficulty stays at base. Set `shadow: false` only after reading the shadow numbers.
- `learnFromFailures` is off by default: PoW failures are cheap to fake and could push every neighbour on the same subnet bucket to the hardest rung. Escalation uses per-IP violations instead.
- Persistent arm state uses `RedisStore` (Upstash-compatible REST) for multi-instance deployments; `MemoryStore` is single-process only.

### IP resolution

`clientIpHeader` defaults to `null`; `x-powgate-*` request headers sent by clients are always discarded.

| Deployment | How the gate gets the IP |
|---|---|
| `powgate proxy` / Express middleware (direct) | TCP socket peer address |
| `powgate proxy` / middleware behind nginx or Caddy on the same host | add `"trustedProxies": ["127.0.0.1", "::1"]` to the policy; then `X-Forwarded-For` (rightmost untrusted hop) is used |
| Cloudflare Workers | `clientIpHeader: 'cf-connecting-ip'` (Cloudflare overwrites this header at its edge) |
| Vercel / other platforms | set `clientIpHeader` to a header your platform overwrites (e.g. `x-real-ip`), or pass `ipResolver` |
| Any other fetch deployment | pass `ipResolver(request)`; with neither set, all visitors share the `unknown` bucket |

Configure a trusted proxy list only for proxies you control that overwrite or append to `X-Forwarded-For`; an untrusted client can send any header value.

### Stats and metrics

- `GET /__powgate/stats` — JSON counters (allowed, challenged, passed, failed, denied, rate limited, difficulty distribution, adaptive mode, `policyHash` and shadow buckets). Set `adminToken` to require `X-Powgate-Token`.
- `GET /__powgate/metrics` — Prometheus text format, same auth.

## Agent & audit (control plane)

The middleware is deterministic and auditable; an optional **policy agent** sits beside it and never touches the request path. See [docs/agent.md](docs/agent.md) for the full model, guardrails and event schema.

```bash
# 1. Run the proxy with a tamper-evident audit log (SHA-256 hash chain, hashed IPs, no query strings)
npx -y github:DailyRhapsody/adaptive-pow-gate#v1.4.0 proxy --policy my-policy.json --audit audit.jsonl

# 2. Let the agent observe stats and propose bounded changes (nothing applied yet)
npx -y github:DailyRhapsody/adaptive-pow-gate#v1.4.0 agent propose \
  --policy my-policy.json --stats http://127.0.0.1:8787/__powgate/stats \
  --out proposal.json --audit audit.jsonl

# 3. Review proposal.json, then approve:
npx -y github:DailyRhapsody/adaptive-pow-gate#v1.4.0 agent apply \
  --policy my-policy.json --proposal proposal.json --approve --audit audit.jsonl --by alice

# 4. Verify the audit chain at any time
npx -y github:DailyRhapsody/adaptive-pow-gate#v1.4.0 agent verify --audit audit.jsonl

# Fully autonomous loop (daemon, or --once for cron): observe -> propose -> auto-apply
# within strict rules -> watch -> roll back on PoW failure spike. Stats URL enables
# shadow-evidence-based promotion; the audit log is mandatory.
POWGATE_ADMIN_TOKEN=... npx -y github:DailyRhapsody/adaptive-pow-gate#v1.4.0 agent run \
  --policy my-policy.json --stats http://127.0.0.1:8787/__powgate/stats \
  --audit audit.jsonl --interval 300 --notify-url https://hooks.example.com/powgate
```

What the agent can change: `adaptive.enabled`, `adaptive.shadow`, `adaptive.violationsToEscalate`, `adaptive.cooldownMs`, `adaptive.cost`, `rateLimit.limit`, `verifyRateLimit.limit` — within hard bounds and evidence thresholds. It can never edit `difficulty`, IP/path allow/deny lists, `trustedProxies`, `secret` or `adminToken`. `apply` requires `--approve`, refuses stale proposals (policy hash changed), recomputes the policy from disk instead of trusting the proposal file, writes a `.bak` backup and appends an `agent.applied` audit entry. `adaptive.enabled` is only proposed after shadow data shows at least 10 buckets with at least 3 buckets recommended above base.

Autonomous mode (`agent run`, see [docs/agent.md](docs/agent.md#autonomous-mode-powgate-agent-run)) auto-applies only four narrow actions under stricter evidence: shadow bootstrap (observe-only), shadow→adaptive promotion (≥20 buckets, ≥5 flagged), rate-limit raise (≥30 rejections, ≥10% pressure), escalation threshold +1 (≥100 failures, ≥20% failure share). One action per cycle, 30-minute cooldown, 1-hour watch window, automatic rollback on a ≥20-failure / ≥25%-failure-ratio spike, 6-hour block on the rolled-back knob, webhook notifications, and atomically written state. Every cycle is appended to the hash-chained audit log (`agent.cycle`, `agent.noop`, `agent.applied`, `agent.rollback`).

Optional OpenAI-compatible brain (`--brain openai`, `POWGATE_LLM_URL` / `POWGATE_LLM_KEY` / `POWGATE_LLM_MODEL`) can only pick from the deterministic candidate list and write a rationale; values stay heuristic and are re-validated at apply time, and failures fall back to heuristics with `brainError` recorded.

### Audit log

`--audit <file>` (or `auditSink` in library mode: a function `(event) => void` or an object with `append(event)`) records `gate.decision` and `gate.verify` events as JSONL with `seq`, `prev`, `hash` (SHA-256 over canonical JSON). Raw IPs never appear, only a 16-hex HMAC `ipHash`. `powgate agent verify --audit audit.jsonl` checks the chain and reports the first bad entry (exit 1). A tampered file is also refused on the next append.

## Audit quick reference

| event | fields |
|---|---|
| `gate.decision` | `ts`, `policyHash`, `ipHash`, `bucket`, `action`, `reason`, `difficulty`, `method`, `path`, `seq`, `prev`, `hash` |
| `gate.verify` | `ts`, `policyHash`, `ipHash`, `ok`, `reason` (failure), `difficulty`, `seq`, `prev`, `hash` |
| `agent.proposal` | `by`, `proposalId`, `basePolicyHash`, `newPolicyHash`, `changes[]`, `rationale`, `brain` |
| `agent.applied` | `by`, `proposalId`, `basePolicyHash`, `newPolicyHash`, `changes[]`, `rationale`, `autonomous` |
| `agent.rollback` | `by`, `proposalId`, `changes[]` (restored), `reason`, `metrics`, `dryRun` |
| `agent.cycle` / `agent.noop` | `by`, `status`/`reason`, `proposalId`, `stats` snapshot |

## CLI

```
powgate demo   [--port 8787] [--difficulty 4] [--audit file]   Local demo (origin + gated proxy, in-memory)
powgate proxy  --upstream <url> [--port 8787] [--audit file]    Reverse proxy in front of any site
               [--policy file.json] [--host 127.0.0.1]
powgate sim    [--difficulty 4|5]                    Offline policy simulation table
powgate check  --policy file.json                    Validate a policy file
powgate solve  --nonce <hex> --difficulty <n>        Solve a PoW locally (testing)
powgate agent  inspect|propose|apply|verify|run      Control-plane policy agent + audit chain (+ autonomous loop)
```

Environment: `POWGATE_SECRET` (required for proxy/check unless set in the policy file; generated automatically for `demo`). `powgate proxy` listens on `127.0.0.1` by default; expose it only through your TLS-terminating proxy.

`powgate sim` prints a table from **synthetic** populations (human, naive bot, smart bot) and models `learnFromFailures=true` to exercise the ladder. It is a teaching tool, not evidence about your traffic.

## Configuration reference

Full table, cookie formats, policy semantics and threat model: [docs/policy.md](docs/policy.md).

Common options: `secret`, `difficulty`, `adaptive`, `seedTtlMs`, `passTtlMs`, `bindSeedToSubnet`, `bindPassToSubnet`, `verifyPath`, `statsPath`, `metricsPath`, `adminToken`, `protectHtmlOnly`, `allowPaths`, `denyPaths`, `allowBots`, `allowExtensions`, `allowIps`, `denyIps`, `trustedProxies`, `clientIpHeader`, `secureCookies`, `rateLimit`, `verifyRateLimit`, `locale`, `siteName`, `store`, `auditSink`.

### Limitations

- PoW only raises cost for clients that do not solve it efficiently. Real browsers, headless browsers, GPU solvers and paid CAPTCHA farms are not stopped.
- Only `GET`/`HEAD` are challenged and rate-limited. POSTs, logins, comment submissions and JSON APIs are forwarded untouched; protect them with your app's auth and edge limits.
- `protectHtmlOnly` means "skip static extensions and `allowPaths`", not "look at the `Accept` header". `Accept` is never trusted for bypass. JSON APIs served under the same origin get the challenge page unless you add them to `allowPaths` or the client carries a pass cookie.
- `allowBots` relies on `User-Agent`, which is spoofable. Use `allowIps` or your CDN's verified-bot signals when that matters.
- `allowIps`/`denyIps`/`trustedProxies` match IPv4 and IPv6 CIDRs (including IPv4-mapped `::ffff:` addresses).
- A misconfigured policy fails at startup (`validateGateOptions` throws). If the store errors at runtime while deciding, the gate fails open (lets the request through) to avoid locking visitors out; `/__powgate/verify` responds 503 on gate errors.
- `secureCookies: 'auto'` sets `Secure` when the request URL is HTTPS or when a trusted proxy reports `X-Forwarded-Proto: https`.

## Install without npx

```bash
git clone https://github.com/DailyRhapsody/adaptive-pow-gate.git
cd adaptive-pow-gate && npm test        # zero dependencies; Node 20+
# or as a dependency in your project:
npm install github:DailyRhapsody/adaptive-pow-gate#v1.4.0
```

## Development

```bash
npm test        # node --test (no dependencies)
npm run sim     # offline policy simulation
npm run check   # validate the example policy
```

Agent & audit docs: [docs/agent.md](docs/agent.md). Release process and contribution rules: [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: see [SECURITY.md](SECURITY.md). Changelog: [CHANGELOG.md](CHANGELOG.md). License: MIT.
