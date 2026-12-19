# Changelog

All notable changes are documented here. This project follows [Semantic Versioning](https://semver.org/):
patch = fixes, minor = backward-compatible features, major = breaking API or policy changes.
Every release is tagged `vX.Y.Z` and published as a GitHub Release.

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
