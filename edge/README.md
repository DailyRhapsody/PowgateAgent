# powgate edge adapter (Cloudflare Workers / Next.js middleware / Vercel Edge / Deno / Bun)

A compact, dependency-free JavaScript implementation of the same protocol for platforms where only JS (or WASM) can run:

- Cloudflare Workers / Pages Functions / Workers Routes (can front any origin, including shared hosting)
- Next.js middleware (`middleware.ts`, Edge or Node runtime) and Vercel Edge
- Deno Deploy, Bun, or any Fetch API runtime

Cookie wire format, policy option names, endpoints, challenge page and audit JSONL are the same as the Python and Rust implementations.

## Files

- `powgate-edge.mjs` — the adapter (`createFetchGate`, stores, chained audit sink, IP helpers)
- `solver-text.mjs` — GENERATED from `python/powgate/solver.js` by `node tools/build_assets.mjs` (single source of truth for the browser solver)
- `examples/cloudflare-worker.js`, `examples/next-middleware.ts`
- `test/edge.test.mjs` — `node --test edge/test/*.test.mjs`

Copy the `edge/` directory into your Worker/Next project (or vendor it as a local module). No npm dependencies.

## Cloudflare Worker (fronting any site)

```js
import { createFetchGate, createUpstashStore, createChainedAuditSink } from './edge/powgate-edge.mjs';

export default {
  async fetch(request, env, ctx) {
    const gate = createFetchGate({
      secret: env.POWGATE_SECRET,
      difficulty: 4,
      clientIpHeader: 'cf-connecting-ip',            // Cloudflare overwrites this at the edge
      store: createUpstashStore({ url: env.UPSTASH_URL, token: env.UPSTASH_TOKEN }), // shared across isolates
      auditSink: createChainedAuditSink(async (e) => { /* console.log / Workers Logpush / D1 / queue */ }),
      siteName: 'example.com',
    });
    return gate.wrap(() => fetch(request))(request, env, ctx);
  },
};
```

With a Workers Route you can put this in front of any origin you control in Cloudflare DNS — including PHP/shared-host sites that cannot run the PHP gate.

### Stores

- default: in-memory (per isolate — fine for single-isolate/low traffic, not consistent across isolates)
- `createUpstashStore({ url, token })` — Upstash-compatible Redis REST (atomic INCR via Lua), recommended for multi-isolate
- `createKvStore(kvNamespace)` — Cloudflare KV (eventually consistent; coarse rate limits only)

### Audit

`auditSink` may be a function `(event) => void` or `{ append(event) }`. Wrap it with `createChainedAuditSink(target)` to get the same `seq/prev/hash` chain as Python/Rust; entries written to a file/D1/log are verifiable with `python -m powgate agent verify --audit`. The chain is async (WebCrypto) and queued; call `sink.flush()` if you need delivery before replying.

## Next.js middleware

```ts
// middleware.ts (project root)
import { NextResponse } from 'next/server';
import { createFetchGate } from './edge/powgate-edge.mjs';

const { wrap } = createFetchGate({
  secret: process.env.POWGATE_SECRET!,
  difficulty: 4,
  clientIpHeader: 'x-forwarded-for',   // Vercel/self-hosted proxy header — see note below
});

export const middleware = wrap(() => NextResponse.next());
export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'] };
```

- `middleware.ts` protects pages and answers `/__powgate/verify|stats|metrics` itself; no route handler needed because the matcher includes those paths.
- **Client IP in Next.js/Vercel**: there is no socket peer in middleware. Configure `clientIpHeader` with a header your platform sets (`x-forwarded-for` on Vercel/behind a proxy, or `x-real-ip` if your proxy sets it). If left unset, all visitors share the `unknown` bucket; the global rate limit still applies but per-IP limits/violations do not distinguish visitors.
- Each Edge isolate has its own in-memory counters; pass `createUpstashStore` for consistency across instances. On the Node.js runtime (self-hosted `next start`) you can alternatively run the Rust proxy or Python middleware in front and skip this adapter.
- `POWGATE_SECRET` must be set in the deployment environment (≥16 chars).

## Scope / parity

Implemented: fixed difficulty, per-IP violation escalation (`adaptive.violationsToEscalate` → `adaptive.max`), shadow counters, rate limits, IPv4/IPv6 CIDR incl. `::ffff:`, `allowPaths`/`denyPaths`/`allowBots`/`allowExtensions`, `allowIps`/`denyIps`, `clientIpHeader`, `secureCookies`, `adminToken`, `/__powgate/verify|stats|metrics`, audit events (`gate.decision`, `gate.verify` with `solveMs`, `gate.challenge.abandon` for timeout/give-up reports), `abandoned` stat, chained audit sink, Upstash/KV/memory stores.

Not ported here: Thompson adaptive promotion and the autonomous agent CLI — run the Python `powgate agent` against the same `/__powgate/stats` endpoint and audit sink if you want autonomous tuning of an edge-deployed gate.

## Tests

```bash
node tools/build_assets.mjs          # regenerate solver-text.mjs if python/powgate/solver.js changed
node --test edge/test/*.test.mjs     # 6 tests
```

Covers challenge → solve → verify → pass → replay 400, Accept-header bypass resistance, Workers `(request, env, ctx)` arg passing, rate limits, shadow stats, admin token, CIDR/mapped IPv6, validation, Upstash and KV store adapters, and a chained audit log verified by the Python CLI verifier.
