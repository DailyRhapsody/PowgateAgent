# Changelog

All notable changes are documented here. This project follows [Semantic Versioning](https://semver.org/):
patch = fixes, minor = backward-compatible features, major = breaking API or policy changes.
Every release is tagged `vX.Y.Z` and published as a GitHub Release.

## 2.2.0 — 2026-12-19

- Project/repository renamed to **PowgateAgent** (was `adaptive-pow-gate`) to reflect the agent + auditable middleware identity; Python package/CLI remain `powgate`, Rust crate `powgate-proxy`, PHP class `PowgateGate`. README title/branding and stale comments updated.

### P0 — learning signal loop
- **Reward redesign (context-conditioned):** human-like context earns `1 − cost·(d−base) − frictionWeight·min(1, solveMs/humanBudgetMs)`
  on a quick pass and 0 on abandonment; bot-like context (suspicious UA / request pressure / recent violations) earns 1 when
  blocked (abandoned or invalid proof) and 0 when the bot gets through. New adaptive keys: `model`, `humanBudgetMs` (1500),
  `frictionWeight` (0.3), `learnAbandons` (true); `cost`/`learnFromFailures` kept.
- **Client friction reporting:** `solver.js` (single JS source; regenerated into edge + PHP, compiled into Rust) posts
  `{counter, ms}` on success and `{report: "timeout"|"give_up", ms}` on timeout / retry. New audit event
  `gate.challenge.abandon`; stats `abandoned` + `solveMs {count, avgMs}` + `powgate_abandoned_total`; a report is never counted
  as a violation. Implemented in Python, Rust, PHP and the edge adapter (stats + audit).
- **Shadow persistence:** shadow bucket records and index now live in the shared store (`shadow:<bucket>`, `shadow:index`,
  14-day TTL) instead of process memory, so multi-worker `/__powgate/stats` and the agent see one consistent view; memory
  fallback only when the store fails.
- **Contextual linear Thompson model (default, `adaptive.model=contextual`):** per-arm Bayesian linear reward model over
  `[1, suspiciousUa, pressure, hasViolations]` with Thompson sampling of θ and covariance; legacy `thompson` Beta model kept
  for comparison/rollback; legacy Beta state migrates automatically. Redis store falls back to whole-state SET for contextual state.
- Rust: fixed pre-existing `powgate_rate_limited_total` metric key lookup (`rateLimited`) and added abandon/solveMs handling.

### P1 — evaluation and spread
- **Offline simulator** `python/powgate/sim.py` + CLI `python -m powgate sim`: synthetic human-heavy/bot-heavy buckets,
  compares `fixed4`, `fixed5`, `thompson`, `contextual`; metrics humanPassRate, humanAbandonRate, humanAvgMs, botPassRate,
  botBlockedRate, utility. Reference run (8 buckets × 80 requests, seeds 11–13): contextual 0.664 > thompson 0.507 >
  fixed5 0.402 > fixed4 0.093.
- Tests: Python 36 (new test_adaptive_context.py: reward shaping, abandon/invalid learning, contextual arm learning,
  Thompson migration, timeout report, solveMs audit, shadow persistence across workers, solver report text, simulator +
  CLI), Rust 10 (abandon report), edge 6 (friction report + solveMs audit), PHP script updated.
- Docs: README difficulty-policy/offline-evaluation/audit/test sections, python/README adaptive model + CLI, docs/agent.md
  learning signals, edge/php README parity notes.

## 2.1.0 — 2026-12-19

- **Edge adapter (`edge/`) for Cloudflare Workers / Next.js middleware / Vercel Edge / Deno / Bun:**
  `powgate-edge.mjs` (zero dependencies) implements the same cookie/HMAC protocol, policy options, challenge
  page, endpoints and stats shape; `clientIpHeader` (cf-connecting-ip / x-forwarded-for), memory, Upstash REST
  and Cloudflare KV stores, `createChainedAuditSink` producing the same seq/prev/hash audit entries. Covers the
  JS-only platforms lost with the Node removal. 5 node:test cases, including its chained audit log verified by
  the Python CLI.
- **PHP single-file gate (`php/powgate.php`) for shared hosting / WordPress:** generated from
  `php/powgate.template.php` + shared solver; HMAC cookies, challenge/verify, CIDR, trusted proxies, file-based
  store (rate limit, violations, nonce, shadow, stats), hash-chained audit log, stats/metrics endpoints,
  `handleEndpointsAndExit()` / `check()` integration and a WordPress mu-plugin wrapper. PHP 8.6 E2E behind `php -S`
  passed (challenge → solve → verify → replay 400 → pass → forward → robots → POST intact → stats) and its
  7-entry audit log verified by the Python CLI. `php php/tests/test.php` → PHP_UNIT_OK.
- Shared solver: `python/powgate/solver.js` is the single JS source; `tools/build_assets.mjs` regenerates
  `edge/solver-text.mjs` and `php/powgate.php`; Rust includes the same file.
- Coverage matrix added to README (server / Python / PHP shared hosting / Cloudflare / Next.js).
- CI: added edge (Node) and PHP jobs; Python 2.1.0, Rust 2.1.0.

## 2.0.0 — 2026-12-19

- **JavaScript minimized:** removed the entire Node/JavaScript server implementation (`src/`, `bin/`, JS tests,
  Node/Next.js/Workers adapters, npm package metadata, examples). The only JavaScript left in the repository is
  `python/powgate/solver.js` (4.8 KB), the browser-side PoW solver embedded into the challenge page; Rust compiles
  the same file in via `include_str!`. The last Node version remains available at tag `v1.4.0`.
- **Python is now the complete main implementation (v2.0.0):**
  - Control-plane policy agent ported to Python (`powgate.agent`): guardrails, analysis, bounded candidates,
    proposal/apply with hash checks, optional OpenAI-compatible brain sandboxed to candidates, audit entries.
  - Autonomous loop ported (`powgate.autonomy`): observe -> propose -> auto-apply within strict rules -> watch ->
    rollback, cooldown, blocked knobs, counter-reset safety, dry-run, state file, webhook notifications.
  - CLI `python -m powgate` (also `powgate` console script): `agent inspect|propose|apply|verify|run`, `check`, `solve`.
  - Challenge page loads the shared `solver.js` file; Python package ships it via `package_data`.
- **Rust** crate bumped to 2.0.0; uses the shared solver file; no functional change.
- Docs rewritten for the Python-first layout: `README.md`, `python/README.md`, `docs/agent.md`, `rust/README.md`,
  `CONTRIBUTING.md`; CI replaced with Python (3.9/3.11/3.13) + Rust jobs.
- Tests: Python 25 (14 previous + 11 agent/autonomy/CLI), Rust 9. Total 34; the 52 Node tests were removed together
  with the Node implementation (still in the `v1.4.0` tag).

## 1.4.0 — 2026-12-19

- Rust standalone reverse proxy (`rust/`, crate `powgate-proxy`, single stripped binary ~0.9 MB):
  - `--upstream http://...`, `--policy file.json`, `--audit audit.jsonl`, `--port`, `--host`; env `POWGATE_SECRET` wins.
  - Same cookie/HMAC wire format, policy option names, challenge page/inline solver, `/__powgate/*` endpoints,
    stats JSON (`policyHash`, `mode`, shadow counters) and Prometheus metrics.
  - Preserves visitor `Host` for the upstream, forwards bodies untouched, rewrites absolute upstream `Location`,
    IPv4/IPv6 CIDR incl. `::ffff:` mapped, trusted proxies / `clientIpHeader`, secure cookies, rate limits,
    one-time seed nonce, per-IP violation escalation, hash-chained audit log (verifies with JS `powgate agent verify`).
  - Upstreams are plain `http://` (terminate TLS at nginx/Caddy in front), documented.
  - Scope note: Thompson-sampling adaptive promotion and the `powgate agent` CLI remain in Node/Python.
  - 9 Rust unit tests; end-to-end run against a real Python origin (challenge → solve → verify → pass → forward →
    replay rejected → robots allowed → POST intact → stats) and a 7-entry audit log verified by the Node CLI.
- Docs: `rust/README.md`, root README Rust section/table, `.gitignore` `target/`.

## 1.3.2 — 2026-12-19

- Remove remaining committed `python/powgate.egg-info/` artifacts; Python package directory now
  contains only source, tests, examples and docs.

## 1.3.1 — 2026-12-19

- Remove accidentally committed Python build artifacts (`python/build/`, `python/UNKNOWN.egg-info/`)
  from the repository and ignore `build/` and `*.egg-info/` going forward.
- Pin install references to v1.3.1.

## 1.3.0 — 2026-12-19

- Python middleware port (`python/powgate`, stdlib only, Python 3.9+):
  - `powgate.wsgi.PowGateWSGI` (any WSGI app; `powgate.flask.init_app` helper for Flask)
  - `powgate.asgi.PowGateASGI` (FastAPI / Starlette `app.add_middleware(...)`, verified with a real TestClient roundtrip)
  - `powgate.django_middleware.PowGateMiddleware` (answers gate endpoints itself; configured via `POWGATE_SECRET` / `POWGATE_CONFIG`)
- Same protocol as JS: `powgate_seed` / `powgate_pass` cookie format and HMAC signing (tokens interchangeable between runtimes),
  same option names/defaults, challenge page and inline JS solver, `/__powgate/*` endpoints, stats JSON shape.
- Implemented in Python: fixed + adaptive difficulty (Thompson sampling, shadow, violation escalation), subnet/seed/pass
  binding, one-time seed nonce with in-process fallback, IPv4/IPv6 CIDR incl. `::ffff:` mapped addresses, rate limits,
  trusted proxies / client-ip header resolution, secure cookies, stats + Prometheus metrics, MemoryStore and RedisStore
  (Upstash REST with INCR/ARM Lua), hash-chained `MemoryAuditLog` / `FileAuditLog`.
- Cross-language audit compatibility: a Python-written audit log verifies with `powgate agent verify --audit` (covered by test),
  and a JS-issued token verifies in Python.
- Python docs/examples (`python/README.md`, Flask and FastAPI examples) and 14 unittest cases
  (token/IP/flow/audit/WSGI/ASGI/FastAPI; Django import check).
- GitHub language bar now includes Python, since the repository contains a Python package in addition to the JS core.

## 1.2.0 — 2026-12-19

- Fully autonomous mode: `powgate agent run` (daemon `--interval` or `--once` for cron/systemd)
  with observe -> propose -> auto-approve -> apply -> watch -> rollback loop.
- Strict autonomous rules: only observe-only shadow bootstrap, shadow->adaptive promotion
  (>=20 shadow buckets and >=5 flagged; stricter than human proposals), rateLimit raise
  (>=30 rejections and >=10% pressure, never lowers), violationsToEscalate +1
  (>=100 failures and >=20% failure share). One logical action per cycle in priority order;
  trimmed proposals are recomputed from disk; cooldown `--min-interval` (default 1800s).
- Watch + automatic rollback: baseline counters recorded per apply; >=20 additional PoW
  failures and >=25% failure share since baseline restores the previous knob value,
  appends `agent.rollback`, blocks that knob for 6h, notifies; counter resets never trigger.
- Atomic policy/state writes, `.bak` backups, state file `<policy>.agent-state.json`.
- Webhook notifications (`--notify-url` / `POWGATE_NOTIFY_URL`) for applied/rollback with
  failure auditing (`agent.notify_failed`); OpenAI brain optional with heuristic fallback.
- Audit: `agent.cycle`, `agent.noop`, `agent.applied` (`autonomous: true`), `agent.rollback`,
  `agent.error`; agent refuses to start on a tampered audit log; stats URL token via
  `POWGATE_ADMIN_TOKEN`; audit-derived counters fallback when `--stats` is omitted.
- 9 new tests (52 total): rule selection/priority, cooldowns, blocked knobs, rollout and
  rollback paths, counter-reset safety, dry-run, CLI `agent run --once` end-to-end.
- Docs: docs/agent.md autonomous section, README; TS declarations for autonomy API.

## 1.1.0 — 2026-12-19

- Control-plane policy agent (`powgate agent inspect|propose|apply|verify`): reads stats/shadow data,
  proposes bounded policy changes, requires explicit `--approve`, verifies base/new policy hashes and
  writes a `.bak` backup before rewriting the policy file.
- Guardrails: whitelisted knobs only (`adaptive.enabled`, `adaptive.shadow`, `adaptive.violationsToEscalate`,
  `adaptive.cooldownMs`, `adaptive.cost`, `rateLimit.limit`, `verifyRateLimit.limit`), hard bounds,
  evidence thresholds; difficulty, IP/path lists, proxies, secrets and tokens are never agent-editable.
- Optional OpenAI-compatible brain (`--brain openai`) that may only pick from deterministic candidates
  and write a rationale; values are re-validated at apply time; failures fall back to heuristics.
- Auditable middleware: `auditSink` option + `--audit <file>` on `powgate proxy` / `powgate demo`;
  JSONL hash-chained audit log (`FileAuditLog`, `MemoryAuditLog`, `verifyAuditLog`) with `gate.decision`
  and `gate.verify` events, hashed IPs, no query strings, `policyHash` on every event and in stats.
- `powgate proxy`/`check` print `policyHash`; `powgate check` includes it in JSON.
- 11 new tests (43 total): audit chain tamper detection, Gate audit events, agent guardrails,
  OpenAI brain sandboxing, CLI end-to-end workflow. Docs: docs/agent.md, README sections.

## 1.0.1 — 2026-12-19

- Fix CLI entry detection when invoked through a symlink (`node_modules/.bin/powgate`, `npx`):
  resolve `process.argv[1]` with `realpath`, so `powgate --version` / `powgate demo` work when
  installed as a dependency. The executable bit is kept on `bin/powgate.js`.

## 1.0.0 — 2026-12-18

First public release.

- Zero-dependency proof-of-work gate core (Web-standard APIs; Node 20+, Workers, Deno, Bun).
- Fast synchronous SHA-256 solver: ~0.7M hashes/s in Node; difficulty 4 averages ~0.1s,
  difficulty 5 averages ~1.5s; bounded iterations (8x expected work) with a timeout message.
- Signed HttpOnly cookies (`powgate_seed`, `powgate_pass`); seed bound to client subnet; one-time seed nonce.
- Policy: HTML-only protection by default, allow paths, good-bot allowlist, IP allow/deny CIDRs,
  per-IP rate limit, per-IP violation escalation, optional adaptive difficulty
  (Thompson sampling over a small difficulty ladder, shadow mode, cooldown, fail-safe defaults).
- Adapters: reverse proxy CLI (any stack), Fetch/Workers/Hono wrapper, Express/Connect Node middleware,
  Next.js route handlers.
- Stores: MemoryStore (single process), RedisStore (Upstash-compatible REST, atomic EVAL for arms).
- Observability: `/__powgate/stats` JSON and `/__powgate/metrics` Prometheus text, optional admin token.
- CLI: `demo`, `proxy`, `sim`, `check`, `solve`.
- Docs: README, `docs/adapters.md`, `docs/policy.md`, runnable examples.
- Tests: 24 tests (`npm test`), including reverse-proxy end-to-end and inline browser-solver VM test.
