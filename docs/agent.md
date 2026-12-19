# Control-plane agent & audit log

`powgate` is two layers:

1. **Auditable middleware** on the request path — deterministic, millisecond-scale, no model calls. Every decision and verification can be written to a tamper-evident hash-chained audit log.
2. **A control-plane policy agent** — a low-frequency process (Python CLI) that reads stats/shadow data, proposes bounded policy changes, and applies them after explicit approval (`agent apply --approve`) or fully autonomously within strict rules (`agent run`). It never sits in the request path and can never edit secrets, IP lists, paths or difficulty.

## Audit log

Python: `FileAuditLog("audit.jsonl")` passed as `auditSink`. Rust: `--audit audit.jsonl`.

```json
{"seq":1,"type":"gate.decision","ts":1766100000000,"policyHash":"<64 hex>","ipHash":"<16 hex>","bucket":null,"action":"challenge","reason":"baseline","difficulty":4,"method":"GET","path":"/blog/42","prev":"000…0","hash":"<64 hex>"}
{"seq":2,"type":"gate.verify","ts":1766100000500,"policyHash":"<64 hex>","ipHash":"<16 hex>","ok":true,"difficulty":4,"prev":"<hash of #1>","hash":"<64 hex>"}
```

- `seq` increments from 1; `prev` is the previous entry's `hash` (genesis = 64 zeros); `hash` covers the whole entry via canonical JSON (sorted keys, compact separators, UTF-8 kept as-is).
- `ipHash` is the first 16 hex of `HMAC-SHA256(secret, "id:"+ip)`; raw IPs never appear; query strings are stripped from `path`.
- `policyHash` is a stable hash of the effective gate options, also in `/__powgate/stats`.
- Sink failures are swallowed (audit must never break a request). `FileAuditLog.append` refuses to continue if the existing file fails verification.
- Verify: `python -m powgate agent verify --audit audit.jsonl` → `{"ok":true,"count":N,"badAt":null}` exit 0; tampering reports the first bad entry and exit 1.

Event types: `gate.decision`, `gate.verify`, `gate.challenge.abandon`, `agent.proposal`, `agent.applied`, `agent.cycle`, `agent.noop`, `agent.rollback`, `agent.error`, `agent.notify_failed`.

## Learning signals (v2.2)

- `gate.challenge.abandon` (`reason`: `timeout` | `give_up`, `difficulty`, optional `ms`): client-reported friction from the browser solver; recorded as `abandoned` and never counted as a violation.
- `gate.verify` success carries `solveMs` when the browser reports it; stats expose `abandoned` and `solveMs {count, avgMs}`.
- Reward is context-conditioned: human-like context earns `1 − cost·(d−base) − frictionWeight·min(1, solveMs/humanBudgetMs)` on a quick pass and 0 on abandonment; bot-like context (suspicious UA / request pressure / recent violations) earns 1 when blocked (abandoned or invalid) and 0 when the bot gets through. The bandit (`adaptive.model`: `contextual` default, `thompson` legacy) learns difficulty per subnet bucket from these outcomes.
- Shadow bucket stats live in the shared store (`shadow:<bucket>`, `shadow:index`, 14-day TTL) so multiple workers and the agent read the same numbers; `python -m powgate sim` runs offline policy comparisons before any live adaptive enabling.

## Agent workflow

```bash
python -m powgate agent inspect --policy site.json --stats stats.json
python -m powgate agent propose --policy site.json --stats stats.json --out proposal.json --audit audit.jsonl
python -m powgate agent apply   --policy site.json --proposal proposal.json --approve --audit audit.jsonl --by alice
python -m powgate agent verify  --audit audit.jsonl
```

`--stats` accepts a JSON file or an HTTP(S) URL such as `https://example.com/__powgate/stats` (send `X-Powgate-Token` from `POWGATE_ADMIN_TOKEN`). Without stats only the bootstrap rule can fire.

1. **Observe** — counters, shadow buckets/mode/higher/reasons, `policyHash`.
2. **Analyze** — deterministic findings (summary, rate-limit pressure, PoW failure pressure, shadow evidence).
3. **Propose** — candidate changes from fixed rules, optionally re-ranked by a model brain; written to `proposal.json` with `basePolicyHash`, `newPolicyHash`, `changes[]`, `rationale`. Nothing is applied; `agent.proposal` is audited.
4. **Approve & apply** — verifies `policy_hash(current) == basePolicyHash`, re-validates each change, recomputes the policy from disk (never trusts `proposal.newPolicy` as values), checks `newPolicyHash`, writes `<policy>.bak`, replaces the file, appends `agent.applied`.
5. **Reload** your middleware/process with the new policy file, and keep `agent verify` in your monitoring.

### Guardrails

- Agent-editable: `adaptive.enabled`, `adaptive.shadow`, `adaptive.violationsToEscalate`, `adaptive.cooldownMs`, `adaptive.cost`, `rateLimit.limit`, `verifyRateLimit.limit`.
- Never agent-editable: `difficulty`, `allowIps`, `denyIps`, `allowPaths`, `denyPaths`, `trustedProxies`, `clientIpHeader`, `secret`, `adminToken`, cookie names, store settings.
- Bounds: `violationsToEscalate` 1–10; `cooldownMs` 60 s–24 h; `cost` 0–1; `rateLimit.limit` 5–100 000; `verifyRateLimit.limit` 1–1000; booleans must be booleans.
- Evidence thresholds (human proposal): shadow ≥10 buckets with ≥3 flagged before promotion; rate-limit raise ≥20 rejections and >5% of gated requests.
- Explicit approval for human mode; stale proposals, tampered `from` values/paths/hashes/policy all rejected.

### Optional model brain

`--brain openai` with `POWGATE_LLM_URL`, `POWGATE_LLM_KEY`, `POWGATE_LLM_MODEL`. The model only receives findings, candidates, a policy summary (difficulty/adaptive) and stats. It returns `{"selectedPaths": [...], "rationale": "..."}`. Paths outside the deterministic candidates are ignored, values never come from the model, and the result is re-validated at apply time. Failures fall back to heuristics with `brainError` recorded.

## Autonomous mode (`powgate agent run`)

```bash
# daemon (default every 300 s), or --once for cron/systemd timers
POWGATE_ADMIN_TOKEN=... python -m powgate agent run --policy site.json \
  --stats http://127.0.0.1:8787/__powgate/stats --audit audit.jsonl \
  --interval 300 --min-interval 1800 --watch 3600 \
  --notify-url https://hooks.example.com/powgate

python -m powgate agent run ... --once --dry-run
```

Options: `--interval` seconds (≥5, default 300), `--once`, `--dry-run`, `--state` (default `<policy>.agent-state.json`), `--min-interval` (cooldown between auto-applies, default 1800 s), `--watch` (rollback window, default 3600 s), `--notify-url` (or `POWGATE_NOTIFY_URL`), `--brain openai`. `--audit` is mandatory; the loop refuses to start on a tampered audit log. Without `--stats`, counters are derived from the audit log (no shadow buckets, so promotion needs a stats source).

### What can be auto-applied

| Action | Rule |
|---|---|
| `adaptive.shadow: false → true` | always (observe-only bootstrap; no visitor difficulty changes) |
| `adaptive.enabled: true` + `adaptive.shadow: false` | shadow ≥20 buckets and ≥5 flagged (stricter than human 10/3) |
| `rateLimit.limit` ×1.5 | ≥30 rejections and ≥10% rejection pressure; never lowers; disabled (`false`) limits never auto-enabled |
| `adaptive.violationsToEscalate` +1 | ≥100 failures and ≥20% failure share; never lowers |

One logical action per cycle, priority promotion → shadow bootstrap → rate-limit raise → escalation tuning; the trimmed proposal is recomputed from disk. Other knobs and multi-knob combinations are never auto-applied.

### Watch & automatic rollback

Each apply records a watch entry (baseline counters, `watchUntil = now + watchMs`). On later cycles, before proposing anything:

- If **+20 or more PoW failures** and failure share of verifications since baseline is **≥25%**, the change is rolled back automatically (policy restored to previous value, `agent.rollback` audited with reason/metrics, webhook notified).
- The rolled-back knob is blocked for **6 hours** (`rollbackBlockMs`).
- Counter resets (new deployment/stats cleared) never trigger a rollback.
- Records expire after the window as `watch-expired`.

### State, audit, notifications

- State: `{version, lastCycleAt, lastAppliedAt, totalCycles, totalApplied, applied[], blocked{}, history[]}` written atomically after each cycle; delete it to reset agent memory. Policy writes are atomic and keep `.bak`.
- Every cycle appends `agent.cycle` (`status`: applied/noop/dry-run/rollback-dry-run/rollback-failed/apply-failed, reason, proposal id, stats snapshot); applied changes append `agent.proposal` + `agent.applied` (`by: agent:autonomy`, `autonomous: true`); rollbacks append `agent.rollback`. Audit append failures are logged and never stop the loop.
- `--notify-url` receives a JSON POST for `applied`/`rollback`: `{source:"powgate-agent", type, policy, at, changes, basePolicyHash, newPolicyHash, rationale|reason, text}`. Delivery failures are recorded as `agent.notify_failed` and never fatal.
- Policy files rewritten by the agent take effect on the next middleware/process reload (use your process manager / reload hook).

### Recommended rollout

1. `--dry-run` for a few cycles and read the audit log.
2. Live run with `--stats`; the first cycle normally applies the shadow bootstrap.
3. Observe until shadow buckets reach the 20/5 threshold before promotion is possible.
4. Treat the audit log + `agent verify` as the source of truth.

## What is intentionally *not* an agent

The request path stays deterministic code: no model call, no planning loop, no tool use per request. Reasons: latency budget, attacker-controlled input on every request (prompt-injection surface), reproducibility for incident review, cost, and a two-rung difficulty decision is solved by statistics. The agent lives beside the middleware, not inside it.

## Protocol parity note

Cookie format, endpoints, stats JSON and audit JSONL are shared by the Python, Rust, PHP and edge implementations. The Rust proxy, PHP gate and edge adapter implement fixed difficulty + violation escalation + shadow counters and record `solveMs` / `gate.challenge.abandon`; the contextual bandit state, simulator and agent CLI live in the Python package — run the Python agent against the same stats endpoint and audit file when fronting a site with another runtime.
