# Policy reference & security model

## Options

| option | type | default | notes |
|---|---|---|---|
| `secret` | string ≥ 16 chars | — (required) | HMAC key for cookies and HMAC buckets. Use `POWGATE_SECRET` env; placeholder-looking values are rejected. |
| `difficulty` | 2–6 | `4` | Base PoW difficulty. 4 ≈ 100 ms, 5 ≈ 1.5 s on a laptop (measured ≈ 0.79M hashes/s with the bundled solver); avoid 6 for humans. |
| `adaptive.enabled` | boolean | `false` | Turn on difficulty decisions from the bandit. |
| `adaptive.shadow` | boolean | `true` | Default when an `adaptive` object is supplied: record what the policy would pick but keep base difficulty. `stats.shadow` reports buckets, how many are currently recommended above base (`lastRec`) and reason counts. |
| `adaptive.min` / `max` | int | around `base` | Ladder; clamped 2–6 around `base`. Defaults: `min = base`, `max = min(6, base+1)`. |
| `adaptive.base` | int | `difficulty` | Baseline rung. |
| `adaptive.violationsToEscalate` | int ≥ 1 | `2` | Failed PoW verifications from the same IP raise **that IP's** difficulty to `max`. |
| `adaptive.cost` | number | `0.1` | Reward penalty per rung above base in Thompson sampling. |
| `adaptive.cooldownMs` | ms | `3600000` | After a raise, the bandit cannot raise this bucket again for this window. |
| `adaptive.learnFromFailures` | boolean | `false` | If true, failures also update the shared subnet bucket arms. Default off so one host cannot push neighbours to the hardest rung. |
| `seedTtlMs` | ms | `300000` | Lifetime of `powgate_seed` (5 min). |
| `passTtlMs` | ms | `604800000` | Lifetime of `powgate_pass` (7 days). |
| `bindSeedToSubnet` | boolean | `true` | Seed only valid for the same `/24` (IPv4) or `/48` (IPv6); IPv4-mapped `::ffff:` addresses are normalised. |
| `bindPassToSubnet` | boolean | `false` | Optionally bind the pass to the subnet (stricter, breaks Wi-Fi↔4G switches). |
| `passCookie` / `seedCookie` | string | `powgate_pass` / `powgate_seed` | Cookie names. |
| `verifyPath` / `statsPath` / `metricsPath` | string | `/__powgate/…` | Gate endpoints. |
| `adminToken` | string\|null | `null` | When set, stats/metrics require `X-Powgate-Token`. |
| `protectHtmlOnly` | boolean | `true` | Skip static asset extensions and `allowPaths`; **never** bypass based on the `Accept` header. `false` gates static assets too (except `allowPaths`). |
| `allowPaths` | string[] | `/.well-known/`, `/robots.txt`, `/sitemap.xml`, `/favicon.*`, feeds, `/llms.txt`… | Prefix/equality match; trailing `*` supported. |
| `denyPaths` | string[] | `[]` | 403. |
| `allowIps` / `denyIps` | string[] | `[]` | IPv4 and IPv6 CIDR (exact IPv6 address = /128); IPv4 rules also match `::ffff:a.b.c.d`. |
| `allowBots` | (string\|RegExp)[] | search engines, RSS readers, link previewers | UA regexes allowed through. UA is spoofable; it exists to keep legitimate bots working. Regex objects with `g`/`y` flags are normalised. |
| `allowExtensions` | string[] | static asset extensions | Skipped when `protectHtmlOnly` is on. |
| `rateLimit` | `{limit,windowMs}` \| false | `120 / 60s` | Per-IP hash counter in the store on challenged GET/HEAD requests; 429 + `Retry-After: ceil(windowMs/1000)`. |
| `verifyRateLimit` | `{limit,windowMs}` \| false | `20 / 60s` | Per-IP verify attempts; skipped during store outages. |
| `violationWindowSeconds` | int | `600` | TTL of the violations counter. |
| `armsTtlSeconds` | int | `604800` | TTL for adaptive arm state. |
| `locale` | `'auto'` \| `'en'` \| `'zh'` | `'auto'` | Challenge page language (auto follows `Accept-Language`). |
| `siteName` | string | `''` | Appended to the challenge page title (HTML-escaped). |
| `store` | Store | `new MemoryStore()` | `new RedisStore({url, token})` for multiple instances. |
| `trustedProxies` | string[] | `[]` | CIDRs of your own reverse proxies. When the TCP peer is in this list, client IP is taken from `clientIpHeader` or the rightmost untrusted hop of `X-Forwarded-For`, and `X-Forwarded-Proto: https` enables `Secure` cookies. |
| `clientIpHeader` | string\|null | `null` | Header to trust for the client IP in fetch-style deployments (must be a header your platform overwrites, e.g. `cf-connecting-ip`). |
| `secureCookies` | `'auto'`\|true\|false | `'auto'` | `auto`: HTTPS request URL, or trusted proxy + `X-Forwarded-Proto: https`. |
| `auditSink` | `(event) => void` \| `{append(event)}` | `null` | Receives `gate.decision` and `gate.verify` audit events. `FileAuditLog` / `MemoryAuditLog` from `audit.js` implement `append`. Sink errors are swallowed. |
| `ipResolver` | `(request) => string` | — | Override IP resolution entirely. |
| `clock` / `rng` | functions | Date.now / Math.random | Injectable for tests. |

Unknown option names and wrong types make the `Gate` constructor throw at startup (`validateGateOptions`), and `powgate check` fails on them.

`/__powgate/stats` includes `policyHash` (stable hash of gate options, computed by `hashGateOptions`).

## Cookies and tokens

- `powgate_seed` (HttpOnly, Path=/, SameSite=Lax, Max-Age = `seedTtlMs`): `base64url(JSON{n, d, e, b}) + "." + HMAC-SHA256(secret, "seed:"+body)`.
  `n` is the 24-hex nonce, `d` the difficulty, `e` expiry ms, `b` subnet hash (empty when not bound).
- `powgate_pass` (HttpOnly, Path=/, SameSite=Lax, Max-Age = `passTtlMs`): `base64url(JSON{e, r, b}) + "." + HMAC(...)`.
- base64url is URL-safe with padding stripped and handles UTF-8 payloads.
- Verified in constant time; expired or tampered tokens are rejected.
- Seed nonce is **one-time** per verification: healthy store uses `SET NX used:<nonce>`; if the store errors, an in-process Set rejects replays within that instance.
- Failures increment `viol:<hmac(ip)>` (window 600 s) and, when adaptive is enabled, may update arms (see above).

## Difficulty policy

- Fixed mode: every challenge uses `difficulty`.
- Adaptive on: for each request, `recommendDifficulty` checks (1) valid pass bypasses, (2) `violations >= violationsToEscalate` → `max` for that IP only, (3) otherwise Thompson-sample each rung from `Beta(α,β)` minus `cost * (rung - base)`, with priors `Beta(6,1)` for the base and `Beta(1,1)` elsewhere. A raise starts a `cooldownMs` window during which the bandit falls back to base.
- Outcomes: success reward `1 - max(0, cost*(rung-base))`, failure reward `0` (learned only when `learnFromFailures` is true). `arms.raisedAt` records the last raise.
- Storage: arm state lives in `arms:<bucket>` as JSON; `RedisStore` performs the single-arm update with a Lua `EVAL` script and seeds the full prior ladder on first write. `MemoryStore` updates synchronously so concurrent requests cannot lose increments. Key by subnet bucket = HMAC-SHA256(secret, `v4:x.y.z.0/24` / `v6:g1:g2:g3::/48`) truncated to 16 hex; `unknown` is its own bucket.
- Shadow/observation: when `adaptive.shadow` is true (default), difficulty stays at base and per-bucket statistics (`buckets`, `higher`, `reasons`) are kept in process memory (capped at 5000 buckets) for `/__powgate/stats`. When both `enabled` and `shadow` are off, no per-bucket statistics are kept.

## Error behaviour and fail-open

- Adapters catch errors from `decide()` and forward the request to your app/upstream.
- Gate endpoints (`verify`, `stats`, `metrics`) return `503 JSON {"error":"gate temporarily unavailable","retry":true}` if the gate throws.
- Store errors inside `verifyRateLimit`, violation counting, one-time nonce fallback (via the in-process set) and `updateArms` never block a valid proof from getting a pass.
- Invalid configuration throws in the `Gate` constructor (startup failure, not per-request fail-open).
- Signature/cookie checks still fail closed: a broken store does not make forged cookies valid.

## Threat model notes

- A PoW gate raises the cost of bulk fetching; it does not stop a scraper with a JS engine, headless browser or GPU/optimised solver. Use it together with robots/llms.txt, authentication for private data, rate limits and monitoring.
- Only `GET`/`HEAD` requests are gated and rate-limited. POST endpoints, logins, comment forms and APIs must be protected by your application and edge config.
- Client-declared `Accept` is never a bypass; static extensions and `allowPaths` are. JSON APIs on the same origin get challenged unless allow-listed or carrying a pass cookie.
- Allow-listed bots rely on `User-Agent` strings; combine with `allowIps`/edge verified-bot signals if spoofing matters.
- `x-powgate-*` client headers are discarded by adapters; IP comes from the socket peer, a configured platform header, or a trusted proxy chain.
- Violations are tracked per HMAC(IP) so neighbours in a `/24` are not escalated by an attacker; shared adaptive arms are only updated by successes by default.
- `secret` compromise lets an attacker forge passes; rotate invalidates everything.
