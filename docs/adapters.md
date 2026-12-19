# Adapters & deployment recipes

Every adapter uses the same `Gate` semantics: `/__powgate/verify`, `/__powgate/stats`,
`/__powgate/metrics` are handled by the gate; protected HTML gets the challenge page;
everything else reaches your app or upstream untouched. The gate **fails open**: if its
own code throws (e.g. store outage) the request is forwarded, not blocked.

## 1. Reverse proxy CLI (any stack)

```bash
POWGATE_SECRET='a-long-random-string' \
node bin/powgate.js proxy --upstream http://127.0.0.1:3000 --port 8787 --host 127.0.0.1
```

Policy file with multiple hosts:

```json
{
  "upstreams": {
    "example.com": "http://127.0.0.1:3000",
    "blog.example.com": "http://127.0.0.1:4000"
  },
  "gate": {
    "difficulty": 4,
    "adaptive": { "enabled": false, "shadow": true },
    "adminToken": "choose-a-token",
    "rateLimit": { "limit": 120, "windowMs": 60000 }
  }
}
```

`secret` can live in `gate.secret` or in the `POWGATE_SECRET` environment variable.

### nginx in front of powgate

```nginx
server {
  listen 443 ssl http2;
  server_name example.com;
  # ... certificates ...
  location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
  }
}
```

The proxy sets `x-powgate-client-ip` from the socket address itself and strips any inbound
copy, so the client cannot spoof it. When nginx is in front and powgate only sees nginx's
loopback address, configure a custom `ipResolver` (library mode) or use the in-process
adapters so the real client IP is available from `X-Forwarded-For` / `CF-Connecting-IP`.

### Caddy

```caddyfile
example.com {
  reverse_proxy 127.0.0.1:8787
}
```

### systemd unit (VPS)

```ini
[Unit]
Description=adaptive-pow-gate proxy
After=network.target

[Service]
Environment=POWGATE_SECRET=change-me-to-a-long-random-string
ExecStart=/usr/bin/node /opt/adaptive-pow-gate/bin/powgate.js proxy --policy /etc/powgate/policy.json --port 8787 --host 127.0.0.1
Restart=always
User=powgate

[Install]
WantedBy=multi-user.target
```

## 2. Fetch / Cloudflare Workers / Deno / Bun

```js
import { createFetchGate } from 'adaptive-pow-gate';

const { wrap } = createFetchGate({
  secret: env.POWGATE_SECRET,        // Workers secret binding
  difficulty: 4,
  adminToken: env.POWGATE_ADMIN_TOKEN,
  // Workers KV doesn't fit the counter/store interface; for single-isolate usage the
  // default MemoryStore works. For multi-isolate consistency use RedisStore (Upstash REST).
});

export default {
  fetch: wrap(async (request) => {
    return new Response('<h1>Hello</h1>', { headers: { 'content-type': 'text/html' } });
  }),
};
```

With Hono:

```js
import { Hono } from 'hono';
import { createHonoMiddleware } from 'adaptive-pow-gate';

const app = new Hono();
app.use('*', createHonoMiddleware({ secret: c.env.POWGATE_SECRET, difficulty: 4 }));
app.get('/', (c) => c.html('<h1>Hello</h1>'));
```

## 3. Express / Connect / Node http

```js
import express from 'express';
import { createNodeMiddleware } from 'adaptive-pow-gate';

const app = express();
app.use(createNodeMiddleware({
  secret: process.env.POWGATE_SECRET,
  difficulty: 4,
  adminToken: process.env.POWGATE_ADMIN_TOKEN,
}));
app.get('/', (req, res) => res.send('<h1>Hello</h1>'));
app.listen(3000);
```

- Non-GET/HEAD requests are passed straight to `next()` so bodies are never consumed by the gate.
- `/__powgate/verify` and `/__powgate/stats|metrics` are intercepted before `next()`.

## 4. Next.js App Router

Route handler for the verify/stats/metrics endpoints:

```ts
// app/api/powgate/[...path]/route.ts
import { createNextRouteHandlers } from 'adaptive-pow-gate';

// Note: keep these paths in sync with the middleware options below — the gate must
// know where its own endpoints live.
export const { GET, POST } = createNextRouteHandlers({
  secret: process.env.POWGATE_SECRET!,
  difficulty: 4,
  verifyPath: '/api/powgate/verify',
  statsPath: '/api/powgate/stats',
  metricsPath: '/api/powgate/metrics',
});
```

Protecting pages in `middleware.ts` (Edge runtime, Web APIs only):

```ts
import { NextResponse } from 'next/server';
import { createFetchGate } from 'adaptive-pow-gate';

const { handler } = createFetchGate({
  secret: process.env.POWGATE_SECRET!,
  difficulty: 4,
  verifyPath: '/api/powgate/verify',
  statsPath: '/api/powgate/stats',
  metricsPath: '/api/powgate/metrics',
});

export async function middleware(request: Request) {
  return handler(request, () => NextResponse.next());
}

export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'] };
```

Caveat: each Edge isolate creates its own gate, so `MemoryStore` counters are per-isolate.
Pass a shared `RedisStore` if you need consistent rate limits/violations across instances.

Note: `middleware.ts` runs on the Edge runtime where `process.env` is statically replaced;
make sure `POWGATE_SECRET` is set for the Edge environment. For multi-instance
deployments back the gate with `RedisStore` (Upstash REST works from Edge).

## 5. Multi-instance storage (Redis / Upstash)

```js
import { RedisStore, createFetchGate } from 'adaptive-pow-gate';

const store = new RedisStore({
  url: process.env.UPSTASH_REDIS_REST_URL,
  token: process.env.UPSTASH_REDIS_REST_TOKEN,
  prefix: 'powgate:',
});
const { wrap } = createFetchGate({ secret: process.env.POWGATE_SECRET, difficulty: 4, store });
```

Keys written (all prefixed): `rl:<ipHash>` (rate limit window), `vrl:<ipHash>` (verify rate
limit), `viol:<ipHash>` (violations), `used:<nonce>` (one-time seed), `arms:<bucket>` (adaptive arms).
`RedisStore.applyOutcome` uses an `EVAL` script for atomic arm updates when a single arm changes.

## 6. Trusting client IP headers

Default IP resolution order: `x-powgate-client-ip` → `cf-connecting-ip` → `x-real-ip` →
first value of `x-forwarded-for` → `unknown`.

- The built-in proxy always overwrites `x-powgate-client-ip` from the socket and strips inbound copies.
- Behind your own reverse proxy, pass `X-Forwarded-For` / `CF-Connecting-IP` correctly, or supply
  `ipResolver(request)` so the gate sees the true client address (needed for meaningful violations/rate limits).

## 7. What is not supported yet

- WebSocket upgrades through the reverse proxy (use framework adapters or keep WS at your edge).
- Native Caddy/Nginx/Traefik modules (use the reverse proxy in between; Traefik can also use it as a backend).
- HTTP/2 on the proxy listener (front it with Caddy/nginx for HTTP/2).
