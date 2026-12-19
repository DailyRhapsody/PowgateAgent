/**
 * Adapters. Every adapter shares the same Gate instance semantics:
 *  - /__powgate/verify, /__powgate/stats, /__powgate/metrics are handled by the gate
 *  - protected requests without a valid pass get the challenge page
 *  - everything else is forwarded to your app / upstream
 */

import { Gate } from './gate.js';

/** Wrap an app handler `(request, ...rest) => Response|Promise<Response>`.
 *  Works with Cloudflare Workers, Deno, Bun, Hono (`c.req.raw`), Vercel Edge,
 *  and Next.js route handlers (export GET/POST from a route that calls this). */
export function createFetchGate(options) {
  const gate = options instanceof Gate ? options : new Gate(options);

  async function handle(request, ...rest) {
    const url = new URL(request.url, 'http://powgate.local');
    if (url.pathname === gate.verifyPath || url.pathname === gate.statsPath || url.pathname === gate.metricsPath) {
      const res = await gate.handleEndpoint(request);
      if (res) return res;
    }
    let decision;
    try {
      decision = await gate.decide(request);
    } catch {
      // fail-open: if the gate itself errors (e.g. store outage), let the app answer
      gate.stats.allowed += 1;
      return rest.length ? rest[0](request, ...rest.slice(1)) : new Response('powgate: no handler provided', { status: 500 });
    }
    if (decision.action === 'allow') {
      gate.stats.allowed += 1;
      return rest.length ? rest[0](request, ...rest.slice(1)) : new Response('powgate: no handler provided', { status: 500 });
    }
    if (decision.action === 'deny') return new Response('Forbidden', { status: 403 });
    if (decision.action === 'rate-limit') {
      return new Response('Too Many Requests', { status: 429, headers: { 'retry-after': '60' } });
    }
    return gate.challenge(request, decision);
  }

  return {
    gate,
    /** Standalone handler (for a worker fetch entry or a Next.js catch-all route). */
    handler: handle,
    /** Wrap an existing handler: const gated = gate.wrap(app). */
    wrap(app) {
      return (request, ...rest) => handle(request, (...args) => app(...args), ...rest.slice(1));
    },
  };
}

/** Express/Connect-style middleware: `app.use(createNodeMiddleware(options))`. */
export function createNodeMiddleware(options) {
  const gate = options instanceof Gate ? options : new Gate(options);

  return async function powgateMiddleware(req, res, next) {
    try {
      const request = await nodeRequestToFetch(req);
      // /__powgate/* endpoints also work behind Node middleware (relies on
      // cookie-based state, no in-body state needed for GET pages).
      const url = new URL(request.url);
      if (url.pathname === gate.verifyPath || url.pathname === gate.statsPath || url.pathname === gate.metricsPath) {
        const out = await gate.handleEndpoint(request);
        if (out) return sendFetchResponse(res, out);
      }
      if (next && (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH' || req.method === 'DELETE')) {
        // Body can only be consumed once; non-GET requests are allowed through
        // untouched by Gate.decide(), so hand them straight to the app.
        return next();
      }
      const decision = await gate.decide(request);
      if (decision.action === 'allow') {
        gate.stats.allowed += 1;
        return next ? next() : sendFetchResponse(res, new Response('powgate: no next() handler', { status: 500 }));
      }
      if (decision.action === 'deny') return sendFetchResponse(res, new Response('Forbidden', { status: 403 }));
      if (decision.action === 'rate-limit') return sendFetchResponse(res, new Response('Too Many Requests', { status: 429, headers: { 'retry-after': '60' } }));
      return sendFetchResponse(res, await gate.challenge(request, decision));
    } catch (err) {
      // Fail-open on gate errors: never lock visitors out because of our bug.
      if (next) return next();
      res.statusCode = 500;
      res.end('powgate error');
    }
  };
}

/** Wrap a plain Node `(req, res)` handler (http.createServer style). */
export function createNodeHandler(options, appHandler) {
  const mw = createNodeMiddleware(options);
  return (req, res) => mw(req, res, () => {
    if (appHandler) return appHandler(req, res);
    res.statusCode = 404;
    res.end('not found');
  });
}

/** Next.js App Router helpers.
 *  app/api/powgate/[...path]/route.ts:
 *      export const { GET, POST } = createNextRouteHandlers(options)
 *  For page protection in middleware.ts, see docs/adapters.md (uses createFetchGate).
 */
export function createNextRouteHandlers(options) {
  const { gate } = createFetchGate(options);
  const handle = async (request) => {
    const res = await gate.handleEndpoint(request);
    return res || new Response(JSON.stringify({ error: 'not found' }), { status: 404, headers: { 'content-type': 'application/json' } });
  };
  return { GET: handle, POST: handle };
}

/** Hono middleware helper (no hono import required). */
export function createHonoMiddleware(options) {
  const { gate } = createFetchGate(options);
  return async function powgateHono(c, next) {
    const url = new URL(c.req.url);
    if (url.pathname === gate.verifyPath || url.pathname === gate.statsPath || url.pathname === gate.metricsPath) {
      return gate.handleEndpoint(c.req.raw);
    }
    let decision;
    try {
      decision = await gate.decide(c.req.raw);
    } catch {
      return next(); // fail-open: never lock visitors out because of a gate bug or store outage
    }
    if (decision.action === 'allow') { gate.stats.allowed += 1; return next(); }
    if (decision.action === 'deny') return c.text('Forbidden', 403);
    if (decision.action === 'rate-limit') return c.text('Too Many Requests', 429, { 'retry-after': '60' });
    return gate.challenge(c.req.raw, decision);
  };
}

// ---------- Node <-> Fetch helpers (used by middleware and the reverse proxy) ----------

export async function nodeRequestToFetch(req, base = 'http://powgate.local', clientIpHeader = true) {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers || {})) {
    if (v == null) continue;
    if (k.toLowerCase() === 'x-powgate-client-ip') continue; // never trust inbound copy
    headers.set(k, Array.isArray(v) ? v.join(', ') : String(v));
  }
  if (clientIpHeader) {
    const remote = req.socket && req.socket.remoteAddress ? String(req.socket.remoteAddress) : '';
    if (remote) headers.set('x-powgate-client-ip', remote);
  }
  const url = base + (req.url || '/');
  const method = (req.method || 'GET').toUpperCase();
  const init = { method, headers };
  if (method !== 'GET' && method !== 'HEAD') {
    init.body = await readNodeBody(req);
  }
  return new Request(url, init);
}

function readNodeBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

export async function sendFetchResponse(res, response) {
  res.statusCode = response.status;
  // Multiple Set-Cookie headers must be preserved; Headers.entries() merges them only if
  // using get(), so use getSetCookie() when available.
  const setCookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
  response.headers.forEach((value, key) => {
    if (key.toLowerCase() === 'set-cookie') return;
    res.setHeader(key, value);
  });
  if (setCookies.length) res.setHeader('set-cookie', setCookies);
  else {
    const single = response.headers.get('set-cookie');
    if (single) res.setHeader('set-cookie', single);
  }
  const buf = Buffer.from(await response.arrayBuffer());
  res.end(buf);
}
