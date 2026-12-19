# Policy reference & security model

## Options

| option | type | default | notes |
|---|---|---|---|
| `secret` | string ≥ 16 chars | — (required) | HMAC key for cookies and HMAC buckets. Keep random; rotate invalidates existing passes/seeds. |
| `difficulty` | 2–6 | `4` | Base PoW difficulty. 4 ≈ 0.1s laptop, 5 ≈ 1.5s, 6 ≈ 25s (avoid for humans). |
| `adaptive.enabled` | boolean | `false` | Turn on difficulty decisions from the policy. |
| `adaptive.shadow` | boolean | `false` | When enabled (or when `enabled=false`), record what the policy would pick but keep the base difficulty. In `gate.statsJson().shadow` you get buckets, higher-recommendation count and reason counts. |
| `adaptive.min` / `max` | int | `base` / `base+1` | Ladder; clamped to 2–6 and around `base`. |
| `adaptive.base` | int | `difficulty` | Baseline rung. |
| `adaptive.violationsToEscalate` | int ≥ 1 | `2` | Failed PoW verifications from the same IP raise **that IP's** difficulty to `max`. |
| `adaptive.cost` | number | `0.1` | Reward penalty per rung above base in Thompson sampling. |
| `adaptive.cooldownMs` | ms | `3600000` | After a raise, bandit cannot raise again for this bucket. |
| `adaptive.learnFromFailures` | boolean | `false` | If true, failures also lower that arm's posterior on the shared subnet bucket. Default off to prevent one host from pushing neighbours to the hardest rung. |
| `seedTtlMs` | ms | `300000` | Lifetime of `powgate_seed` (5 min). |
| `passTtlMs` | ms | `604800000` | Lifetime of `powgate_pass` (7 days). |
| `bindSeedToSubnet` | boolean | `true` | Seed only valid for the same `/24` (IPv4) or `/48` (IPv6). |
| `bindPassToSubnet` | boolean | `false` | Optionally bind the pass to the subnet (stricter, breaks Wi-Fi↔4G switches). |
| `passCookie` / `seedCookie` | string | `powgate_pass` / `powgate_seed` | Cookie names. |
| `verifyPath` / `statsPath` / `metricsPath` | string | `/__powgate/…` | Gate endpoints. |
| `adminToken` | string\|null | `null` | When set, stats/metrics require `X-Powgate-Token`. |
| `protectHtmlOnly` | boolean | `true` | Only GET/HEAD with `Accept: text/html` (and no static-extension hit) is challenged. |
| `allowPaths` | string[] | `/.well-known/`, `/robots.txt`, `/sitemap.xml`, `/favicon.*`, feeds, `/llms.txt`… | Prefix/equality match; suffix `*` supported. |
| `denyPaths` | string[] | `[]` | 403. |
| `allowIps` / `denyIps` | string[] | `[]` | IPv4 CIDR and IPv6 prefix (`/48` style) supported. |
| `allowBots` | (string\|RegExp)[] | search engines, RSS readers, link previewers | UA regexes allowed through. UA is spoofable; it exists to keep legitimate bots working. |
| `allowExtensions` | string[] | static asset extensions | Only consulted when `protectHtmlOnly` is false or HTML requests carry an asset extension. |
| `rateLimit` | `{limit,windowMs}` \| false | `120 / 60s` | Per-IP hash counter in the store; 429 with `Retry-After: 60`. |
| `verifyRateLimit` | `{limit,windowMs}` \| false | `20 / 60s` | Per-IP verify attempts. |
| `violationWindowSeconds` | int | `600` | TTL of the violations counter. |
| `armsTtlSeconds` | int | `604800` | TTL for adaptive arm state. |
| `locale` | `'auto'` \| `'en'` \| `'zh'` | `'auto'` | Challenge page language (auto follows `Accept-Language`). |
| `siteName` | string | `''` | Appended to the challenge page title. |
| `store` | Store | `new MemoryStore()` | `new RedisStore({url, token})` for multiple instances. |
| `ipResolver` | `(request) => string` | header order | Override when behind your own proxy. |
| `clock` / `rng` | functions | Date.now / Math.random | Injectable for tests. |

## Cookies and tokens

- `powgate_seed` (HttpOnly, Path=/, SameSite=Lax, Max-Age = `seedTtlMs`): `base64url(JSON{n, d, e, b}) + "." + HMAC-SHA256(secret, "seed:"+body)`.
  `n` is the 24-hex nonce, `d` the difficulty, `e` expiry ms, `b` subnet hash (empty when not bound).
- `powgate_pass` (HttpOnly, Path=/, SameSite=Lax, Max-Age = `passTtlMs`): `base64url(JSON{e, r, b}) + "." + HMAC(...)`.
- Verified in constant time; expired or tampered tokens are rejected.
- Seed nonce is **one-time** per verification (`used:<nonce>` NX in the store); replaying a solved proof returns 400.
- Failures increment `viol:<ipHash>` (window 600s) and, when adaptive is enabled, may update arms (see above).

## Difficulty policy

- Fixed mode: every challenge uses `difficulty`.
- Adaptive on: for each request, `recommendDifficulty` checks (1) valid pass (not reached — passes bypass), (2) `violations >= violationsToEscalate` → `max` for that IP only, (3) otherwise Thompson-sample each rung from `Beta(α,β)` minus `cost * (rung - base)`, with priors `Beta(6,1)` for the base and `Beta(1,1)` elsewhere. A raise starts a `cooldownMs` window during which the bandit falls back to base.
- Outcomes: success reward `1 - max(0, cost*(rung-base))`, failure reward `0` (learned only when `learnFromFailures` is true). `arms.raisedAt` records the last raise.
- Storage: arm state lives in `arms:<bucket>` as JSON; `RedisStore` performs the single-arm update with a Lua `EVAL` script to avoid lost updates. Key by subnet bucket = HMAC-SHA256(secret, `id:v4:x.y.z.0/24|v6:…`) truncated to 16 hex.
- Shadow/observation: when `adaptive.enabled` is false or `shadow` is true, difficulty stays at base and per-bucket statistics (`buckets`, `higher`, `reasons`) are kept in process memory for `/__powgate/stats`.

## Fail-open behaviour

- Adapters catch errors from `decide()` and forward the request to your app (fetch adapter and Hono call the next handler; Node middleware/proxy forward upstream).
- Store errors inside `updateArms` / one-time nonce marking are swallowed so a valid proof still yields a pass.
- Signature/cookie/rate-limit decisions still fail closed where appropriate: a broken store does not make forged cookies valid.

## Threat model notes

- A PoW gate raises the cost of bulk fetching; it does not stop a scraper with a JS engine or GPU/optimized solver. Use it together with robots/llms.txt, authentication for private data, rate limits and monitoring.
- Allow-listed bots rely on User-Agent strings; combine with IP allowlists or edge verification if spoofing matters to you.
- Violations are tracked per HMAC(IP) so neighbours in a `/24` do not get escalated by an attacker; shared adaptive arms are only updated by successes by default.
- `secret` compromise lets an attacker forge passes; rotate the secret to invalidate everything (all existing cookies become invalid).
