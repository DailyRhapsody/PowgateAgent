# powgate-proxy (Rust)

Standalone proof-of-work gate reverse proxy — a single native binary for any HTTP site (PHP, WordPress, static, Python, Node, Java…) when you do not want to run Node or Python.

- Same cookie format as the Python implementation: `powgate_seed` / `powgate_pass` = `base64url(JSON) + "." + hex HMAC-SHA256(secret, "kind:"+body)`; tokens are interchangeable when the secret matches.
- Same endpoints and JSON: `/__powgate/verify`, `/__powgate/stats` (includes `policyHash`), `/__powgate/metrics` (Prometheus text).
- Same policy JSON keys (camelCase): `difficulty`, `adaptive`, `allowPaths`, `denyPaths`, `allowBots`, `allowExtensions`, `allowIps`, `denyIps`, `trustedProxies`, `clientIpHeader`, `secureCookies`, `rateLimit`, `verifyRateLimit`, `seedTtlMs`, `passTtlMs`, `violationWindowSeconds`, `adminToken`, `locale`, `siteName`, `bindSeedToSubnet`… plus proxy keys `upstream`, `upstreams`, `port`, `host`, `maxBodyBytes`.
- Same challenge page/inline JS solver (shared source file `python/powgate/solver.js`, compiled into the binary), so a browser solves it identically.
- Same hash-chained audit log JSONL (`seq`, `prev`, `hash` over canonical JSON, hashed IPs, no query strings). **Verified in practice:** a 7-entry audit log written by `powgate-proxy` verified by the Python CLI `python -m powgate agent verify --audit`.

## Build

Requires Rust (stable, tested with 1.100) — only for building; the binary has no runtime dependencies beyond the OS.

```bash
cd rust
cargo build --release
# binary: target/release/powgate-proxy  (about 0.9 MB stripped)
cargo test          # 9 unit tests (tokens, CIDR, challenge flow, audit chain, rate limit, …)
```

## Run

```bash
export POWGATE_SECRET=$(openssl rand -hex 24)
target/release/powgate-proxy \
  --upstream http://127.0.0.1:3000 \
  --port 8787 --host 127.0.0.1 \
  --audit audit.jsonl
```

or with a policy file (same shape as the Python package options):

```bash
target/release/powgate-proxy --policy site.json --audit audit.jsonl
```

```json
{
  "upstream": "http://127.0.0.1:3000",
  "port": 8787,
  "host": "127.0.0.1",
  "gate": {
    "secret": "loaded from POWGATE_SECRET when set",
    "difficulty": 4,
    "trustedProxies": ["127.0.0.1", "::1"],
    "siteName": "example.com"
  }
}
```

Notes:

- The secret comes from `POWGATE_SECRET` (wins) or `gate.secret`; placeholder-looking secrets and unknown option names are rejected at startup.
- **Upstreams must be `http://`** (typically loopback). Terminate TLS at nginx/Caddy in front and set `trustedProxies` so the real client IP is read from `X-Forwarded-For` and `X-Forwarded-Proto: https` enables `Secure` cookies.
- The proxy preserves the visitor's `Host` header for the upstream, forwards POST/PUT/PATCH/DELETE bodies untouched, and rewrites absolute upstream `Location` headers back to the public host.
- Static asset extensions and `allowPaths` bypass the challenge; `Accept` headers are never trusted for bypass.
- `adminToken` protects `/__powgate/stats` and `/__powgate/metrics` via `X-Powgate-Token`.

## Scope and parity

Implemented in Rust:

- Fixed difficulty, per-IP violation escalation (`adaptive.violationsToEscalate` → `adaptive.max`), shadow observation counters (`mode` reports `shadow`/`adaptive`/`fixed` and `shadow.buckets/higher/reasons`).
- Challenge/verify/one-time seed nonce, subnet binding, pass cookies, IPv4/IPv6 CIDR (including `::ffff:` mapped addresses), rate limits (per-IP memory counters), trusted proxies/client-ip header, secure cookie auto-detection, stats and Prometheus metrics, audit log.

Not ported to Rust (stay in JS/Python):

- Thompson-sampling adaptive difficulty promotion. The Rust proxy accepts `adaptive` and escalates on violations, but it does not sample the bandit ladder; if you need autonomous adaptive promotion, run the Python gate or keep the proxy at fixed difficulty and tune it with the Python `powgate agent run` loop (it reads the same `/__powgate/stats` and audit files).
- The control-plane policy agent (`python -m powgate agent inspect|propose|apply|verify|run`) is a Python CLI and works against the same stats/audit files.

## Verification done for this release

- `cargo test`: 9/9 pass.
- End-to-end against a real Python origin: challenge page → solve in Python (same SHA-256) → POST verify (wrong counter 400) → pass cookie → upstream returns page with original `Host` → replay rejected 400 → `robots.txt` allowed without challenge → POST body forwarded intact → stats JSON with `policyHash` and `mode: shadow`.
- The audit log written during that run verified by the Python CLI: `python -m powgate agent verify --audit audit.jsonl` → `{"ok":true,"count":7}`.
