# Adapters & deployment guides

All adapters use the same `Gate` core; options are identical (see [policy.md](policy.md)).

## 1. Reverse proxy CLI (any stack: PHP, WordPress, static, Python, Rails…)

```bash
export POWGATE_SECRET=$(openssl rand -hex 24)
powgate proxy --upstream http://127.0.0.1:3000 --port 8787 --host 127.0.0.1
```

or with a policy file (`--policy my-policy.json`):

```json
{
  "upstream": "http://127.0.0.1:3000",
  "gate": {
    "difficulty": 4,
    "trustedProxies": ["127.0.0.1", "::1"],
    "siteName": "example.com"
  }
}
```

Notes:

- `upstream` / `upstreams` / `port` / `host` / `maxBodyBytes` are top-level keys; put `trustedProxies` **inside `gate`** (it is a gate option). Example policy file: `examples/powgate.policy.json`.
- `upstreams` maps `Host` header (without port) → origin URL for multi-site setups.
- The proxy preserves the visitor's `Host` header for the upstream and rewrites absolute `Location` headers that point at the upstream back to the visitor-facing host.
- Streaming responses are piped through unchanged (no gzip/body rewriting surprises). Request bodies are buffered up to `maxBodyBytes` (default 10 MB); larger bodies get `413`.
- Non-GET/HEAD requests are forwarded without inspection. `/__powgate/*` endpoints are always answered by the gate.
- Add `--audit audit.jsonl` to append a hash-chained audit log of decisions and verifications (see [agent.md](agent.md)).

### nginx in front of `powgate proxy`

When nginx terminates TLS and talks to the proxy on loopback, every connection arrives from `127.0.0.1`. Add `trustedProxies` so the gate reads the real client from `X-Forwarded-For`:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name example.com;

    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;
    }
}
```

With `"trustedProxies": ["127.0.0.1", "::1"]` in the policy's `gate` object:

- the gate walks `X-Forwarded-For` from the right and takes the first hop not in `trustedProxies` (the address nginx observed);
- `Secure` is added to cookies when `X-Forwarded-Proto: https`;
- without `trustedProxies`, `127.0.0.1` is used for every visitor, so all visitors share one rate-limit bucket (120 req/min by default).

## 2. Node middleware (Express / Connect)

```js
import express from 'express';
import { createNodeMiddleware } from 'adaptive-pow-gate';

const app = express();
app.use(createNodeMiddleware({
  secret: process.env.POWGATE_SECRET,
  difficulty: 4,
  trustedProxies: ['127.0.0.1', '::1'],
}));
app.post('/api/echo', express.json(), (req, res) => res.json({ echo: req.body }));
app.listen(3000);
```

`POST`/`PUT`/`PATCH`/`DELETE` requests are handed to `next()` before any body is read, so body parsers work normally. Only `GET`/`HEAD` page requests are inspected.

## 3. Plain Node handler

```js
import http from 'node:http';
import { createNodeHandler } from 'adaptive-pow-gate';

http.createServer(createNodeHandler({ secret: process.env.POWGATE_SECRET }, (req, res) => {
  res.setHeader('content-type', 'text/html');
  res.end('<h1>Hello</h1>');
})).listen(3000);
```

## 4. Next.js App Router

Two files that must share the same custom paths:

`app/api/powgate/[...path]/route.ts`

```ts
import { createNextRouteHandlers } from 'adaptive-pow-gate';

export const { GET, POST } = createNextRouteHandlers({
  secret: process.env.POWGATE_SECRET!,
  difficulty: 4,
  verifyPath: '/api/powgate/verify',
  statsPath: '/api/powgate/stats',
  metricsPath: '/api/powgate/metrics',
});
```

`middleware.ts`

```ts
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

- `middleware.ts` protects pages and answers the gate endpoints itself (the middleware runs before route handlers).
- Each Edge isolate has its own `MemoryStore`; use a shared `RedisStore` for cross-instance limits.
- With the defaults (`/__powgate/*`), the route handler file is optional. If you prefer no extra route file, pass the same default paths and skip it — but then your site needs a rewrite for `/__powgate/*` or the middleware must answer them (it does).

## 5. Hono

```js
import { Hono } from 'hono';
import { createHonoMiddleware } from 'adaptive-pow-gate';

const app = new Hono();
app.use('*', createHonoMiddleware({
  secret: process.env.POWGATE_SECRET,
  difficulty: 4,
  clientIpHeader: 'cf-connecting-ip', // if deployed on Cloudflare Workers
}));
app.get('/', (c) => c.html('<h1>Hello</h1>'));
export default app;
```

The snippet uses `process.env` at module scope; in Workers pass the secret from your handler or build the middleware lazily from `env` (see `examples/hono.js`).

## 6. Cloudflare Workers / Deno / Bun (Fetch API)

```js
import { createFetchGate } from 'adaptive-pow-gate';

let cached;
const getGate = (env) => (cached ??= createFetchGate({
  secret: env.POWGATE_SECRET,
  difficulty: 4,
  clientIpHeader: 'cf-connecting-ip',
}));

export default {
  fetch(request, env, ctx) {
    return getGate(env).wrap(() => new Response('Hello'))(request, env, ctx);
  },
};
```

`wrap(app)` preserves all trailing arguments (`request, env, ctx`). To deploy the example from this repo, create your own Worker project, add `"adaptive-pow-gate": "github:DailyRhapsody/adaptive-pow-gate#v1.2.0"` to its `package.json`, install, then `wrangler deploy` (needs a `wrangler.toml` with `name` and `compatibility_date`).

## 7. Docker

Build from the repository root:

```bash
docker build -f examples/Dockerfile -t powgate .
docker run --rm -p 127.0.0.1:8787:8787 \
  -e POWGATE_SECRET=$(openssl rand -hex 24) \
  powgate
# Upstream defaults to http://host.docker.internal:3000.
# On Linux add: --add-host=host.docker.internal:host-gateway
# Or pass your own command:
docker run --rm -p 127.0.0.1:8787:8787 -e POWGATE_SECRET=...
  powgate node bin/powgate.js proxy --port 8787 --host 0.0.0.0 \
  --upstream http://nginx
```

## 8. Fetch-handler without a framework

```js
import { createFetchGate } from 'adaptive-pow-gate';

const { handler } = createFetchGate({ secret: process.env.POWGATE_SECRET });
export default (request) => handler(request, () => new Response('<h1>Hello</h1>', {
  headers: { 'content-type': 'text/html' },
}));
```

## Error behaviour

| Situation | Behaviour |
|---|---|
| `decide()` throws (e.g. store outage) | Fail open: request forwarded to the app / upstream |
| `/__powgate/verify` throws | `503 {"error":"gate temporarily unavailable","retry":true}` |
| Store outage during one-time nonce marking | In-process nonce set is used instead; replay is still rejected in that instance |
| Request body larger than `maxBodyBytes` (proxy / gate endpoints) | `413 {"error":"payload too large"}` |
| Invalid options at startup | Constructor throws — process does not start |

## Migrating to a new version

- Policy, cookie and CLI compatibility follows SemVer; breaking changes get a major version.
- Each release is a git tag + GitHub Release; pin `#vX.Y.Z` in install commands.
