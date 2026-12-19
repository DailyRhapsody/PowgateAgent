# adaptive-pow-gate

**A drop-in proof-of-work gate for any website.** Zero dependencies, adaptive difficulty, and adapters for every common way to run a site: a one-command reverse proxy in front of any stack, Fetch/Workers wrappers, Express/Connect middleware, and Next.js route handlers.

[![CI](https://github.com/DailyRhapsody/adaptive-pow-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/DailyRhapsody/adaptive-pow-gate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

中文简介：本项目是一个零依赖的网站防爬「工作量证明」闸门，默认保护 HTML 页面、放行静态资源、搜索引擎与 RSS。三种接入方式：命令行反代（任何语言栈）、Fetch/Workers 包装、Node/Express/Next.js 中间件。默认固定难度 4（普通笔记本约 0.1 秒），可选自适应难度（Thompson 采样，默认 shadow 只记录）。详见下文。

## Why another proof-of-work gate?

AI crawlers that ignore `robots.txt` are the problem; [Anubis](https://github.com/TecharoHQ/anubis) (25k★) proved a PoW interstitial works, but its issue tracker and field reports show the recurring friction:

- **Setup is ops-heavy** — it is a Go reverse proxy that needs YAML policy work; operators ask for "anubis for dummies", multi-service support, Caddy/Traefik modules, path rules, config dry-runs and better metrics.
- **Difficulty scales badly for real visitors** — issues like *"Difficulty 5 takes 5 minutes"* and *"Difficulty scales very poorly"*; public solvers now solve a large fraction of requests (kernel.org reported about a third in 2026).
- **No adaptive, evidence-based difficulty** — difficulty is a static policy choice, not something that reacts to failing IPs with guardrails.

`adaptive-pow-gate` focuses on those gaps:

| | adaptive-pow-gate | Anubis | Cloudflare Bot/AI controls |
|---|---|---|---|
| Install | `npx github:...` one command, or middleware in 3 lines | Go reverse proxy + YAML policy | Hosted, domain on their edge |
| Any stack | built-in reverse proxy | reverse proxy | — |
| In-process adapters | Fetch/Workers, Express/Connect, Next.js, Hono | — | — |
| Difficulty | fixed default 4; optional adaptive (shadow first) | fixed/rules per policy | managed |
| Fail-safe defaults | HTML-only, good-bot allowlist, per-IP violations, rate limit | policy-defined | managed |

Honest limits: PoW is a **speed bump, not a wall**. A determined scraper can run a JS solver (our own solver does ~0.7M hashes/s in Node). Pair it with robots/llms.txt, rate limits, and an allowlist of good bots; see [Limitations](#limitations).

## Quick start

### 1. Try the demo (no config, 30 seconds)

```bash
git clone https://github.com/DailyRhapsody/adaptive-pow-gate.git
cd adaptive-pow-gate
node bin/powgate.js demo
# open http://127.0.0.1:8787/protected  → challenge page → solves → origin content
# compare http://127.0.0.1:8789/protected (origin, not gated)
```

### 2. Put it in front of any site (zero code)

```bash
POWGATE_SECRET='change-me-to-a-long-random-string' \
node bin/powgate.js proxy --upstream http://127.0.0.1:3000 --port 8787
```

Now point nginx/Caddy/your load balancer at `127.0.0.1:8787` (recipes in [docs/adapters.md](docs/adapters.md)). Works for PHP/WordPress, Python, Go, static files — anything speaking HTTP. Multi-host upstreams use a policy file:

```json
{
  "upstreams": { "example.com": "http://127.0.0.1:3000", "blog.example.com": "http://127.0.0.1:4000" },
  "gate": { "secret": "use-env-POWGATE_SECRET", "difficulty": 4 }
}
```

```bash
POWGATE_SECRET=... node bin/powgate.js proxy --policy powgate.policy.json --port 8787
node bin/powgate.js check --policy powgate.policy.json   # validate before deploying
```

### 3. Embed it in your app

**Cloudflare Workers / Deno / Bun / anything Fetch:**

```js
import { createFetchGate } from 'adaptive-pow-gate';

const { wrap } = createFetchGate({ secret: env.POWGATE_SECRET, difficulty: 4 });
export default { fetch: wrap((request) => new Response('<h1>Hello</h1>', { headers: { 'content-type': 'text/html' } })) };
```

**Express / Connect / plain Node http:**

```js
import { createNodeMiddleware } from 'adaptive-pow-gate';
app.use(createNodeMiddleware({ secret: process.env.POWGATE_SECRET, difficulty: 4 }));
```

**Next.js App Router** — the gate needs a verify endpoint:

```ts
// app/api/powgate/[...path]/route.ts
import { createNextRouteHandlers } from 'adaptive-pow-gate';
export const { GET, POST } = createNextRouteHandlers({ secret: process.env.POWGATE_SECRET!, difficulty: 4 });
```

See [docs/adapters.md](docs/adapters.md) for the middleware snippet and multi-instance (Redis) setup.

## How it works

1. `GET` an HTML page without a pass cookie → the gate returns a small self-contained challenge page and sets an HttpOnly `powgate_seed` cookie (5 minutes, signed, bound to the client `/24` or `/48` subnet).
2. The page's inline script solves `sha256(seedNonce + ":" + counter)` with `difficulty` leading zero hex digits, then `POST`s the counter to `/__powgate/verify`.
3. The gate verifies the proof (one-time seed nonce), sets `powgate_pass` (HttpOnly, 7 days by default) and the page reloads into the real site.
4. Static assets, non-HTML requests, allow-listed paths (`robots.txt`, `sitemap.xml`, feeds), known-good bots (search engines, RSS readers, link previews) and allow-listed IPs pass through untouched.

### Difficulty

- Default **4** (65,536 expected hashes; ~0.1s on a laptop, ~0.5s on a slow phone).
- Range 2–6; **5 ≈ 16× harder (~1.5s)**, 6 ≈ 25s and not recommended for people.
- The verifier uses the same zero-dependency synchronous SHA-256 as the client; measured in Node 24: **~0.69M hashes/s**, d4 average ≈ 95ms, d5 average ≈ 1.5s. The browser solver is time-sliced (12k hashes per tick) so the progress text keeps painting, and budgets 8× the expected work before showing a retry button.

### Adaptive difficulty (optional, shadow by default)

Adaptive starts **off**; `adaptive.shadow` records what the policy would pick without changing served difficulty. When enabled:

```js
createFetchGate({
  secret,
  difficulty: 4,
  adaptive: {
    enabled: true,        // false (default)
    shadow: true,         // true = observe only; set false to serve learned difficulty
    min: 4, max: 5,       // ladder around base
    violationsToEscalate: 2,  // failed PoWs from the same IP → hardest rung for that IP only
    cost: 0.1,            // reward penalty per rung above base
    learnFromFailures: false, // off: failures are cheap to fake; don't let one host poison a shared subnet bucket
  },
});
```

- Per-subnet-bucket Thompson sampling (Beta posteriors) over the ladder; priors favour the base difficulty.
- Hard guardrails: valid pass never challenged; violations are counted **per IP hash** and only raise difficulty for that IP; one-hour cooldown after a raise; failures update shared arms only when you opt into `learnFromFailures`.
- `powgate sim` prints an offline comparison table for synthetic populations (it is a toy model, not a field measurement).

## Observability

- `GET /__powgate/stats` → JSON counters (`allowed`, `challenged`, `passed`, `failed`, `rateLimited`, per-difficulty histogram, shadow summary).
- `GET /__powgate/metrics` → Prometheus text.
- Set `adminToken` to require `X-Powgate-Token` on both endpoints (recommended in production).
- Multi-instance: pass a `RedisStore` (Upstash-compatible REST, zero dependencies) so violations, rate limits and arm state are shared.

## Policy reference (most useful options)

| option | default | meaning |
|---|---|---|
| `secret` | — (required, ≥16 chars) | HMAC key for seed/pass cookies and bucket hashing |
| `difficulty` | `4` | base PoW difficulty (2–6) |
| `adaptive` | `{ enabled: false }` | see above |
| `protectHtmlOnly` | `true` | only `GET/HEAD` requests whose `Accept` includes `text/html` are challenged |
| `allowPaths` | `/.well-known/`, `/robots.txt`, `/sitemap.xml`, feeds… | never challenged |
| `denyPaths`, `denyIps`, `allowIps` | `[]` | explicit deny/allow (CIDR supported) |
| `allowBots` | search engines, RSS readers, link previews | UA regex list allowed through |
| `rateLimit` | `{ limit: 120, windowMs: 60000 }` | per-IP counter; `false` disables |
| `verifyRateLimit` | `{ limit: 20, windowMs: 60000 }` | per-IP verify attempts |
| `seedTtlMs` / `passTtlMs` | 5 min / 7 days | cookie lifetimes |
| `bindSeedToSubnet` / `bindPassToSubnet` | `true` / `false` | bind seed (and optionally pass) to the client subnet |
| `adminToken` | `null` | require header on stats/metrics |
| `store` | `MemoryStore` | `new RedisStore({ url, token })` for multi-instance |
| `ipResolver` | headers (`x-powgate-client-ip`, `cf-connecting-ip`, `x-real-ip`, `x-forwarded-for`) | override when your proxy sets a custom header |

Full reference and security notes: [docs/policy.md](docs/policy.md).

## CLI

```text
powgate demo   [--port 8787] [--difficulty 4]     local demo (origin + gated proxy)
powgate proxy  --upstream <url> [--port 8787]    reverse proxy for any site
               [--policy file.json] [--host 0.0.0.0]
powgate sim                                      offline policy simulation table
powgate check  --policy file.json                validate policy
powgate solve  --nonce <hex> --difficulty <n>    test the solver
```

## Limitations

- **PoW is a speed bump.** It stops naive fetchers and raises bulk costs; a determined actor can solve it with any JS engine. It is not a substitute for auth, WAF rules or rate limits.
- The built-in reverse proxy supports HTTP/1.1 request forwarding and streams responses; **WebSocket upgrade is not proxied** (terminate WebSockets at nginx/Caddy or your framework, or use the in-process adapters).
- JSON policy validation (`powgate check`) covers structural checks; unknown keys are ignored for forward compatibility.
- Adaptive learning is deliberately conservative: with `learnFromFailures: false` the bandit mostly rewards successful verifications, and abuse handling relies on per-IP violation escalation. Shadow mode logs process-locally (no cross-instance shadow table yet).
- Default allowlist is UA-based (spoofable). Keep your real security in `dr_gate`-style pass cookies, rate limits and monitoring. Web Bot Auth / verified-bot IP lists are on the roadmap.

## Installing without npm registry

This package is distributed from GitHub (not npm registry). Install a release tag:

```bash
npm install github:DailyRhapsody/adaptive-pow-gate#v1.0.0
```

or use it without installing (reverse proxy):

```bash
npx -y github:DailyRhapsody/adaptive-pow-gate#v1.0.0 demo
```

## Development & releases

```bash
npm test                                 # node --test, zero dependencies, includes proxy e2e
node bin/powgate.js sim                  # offline policy simulation
node bin/powgate.js check --policy examples/powgate.policy.json
```

- `CHANGELOG.md` records every release; releases are tagged `vX.Y.Z` and published as GitHub Releases (see [CONTRIBUTING.md](CONTRIBUTING.md) for the bump/tag steps).
- CI runs `npm test` on Node 20, 22 and 24.
- Code map: `src/gate.js` (core), `src/policy.js` (difficulty policy), `src/challenge.js` (HTML + browser solver), `src/sha256.js` (solver/verifier), `src/store.js` (memory/Redis), `src/adapters.js` (fetch/Node/Next/Hono), `src/proxy.js` (reverse proxy), `bin/powgate.js` (CLI).

## License

MIT © 2026 DailyRhapsody
