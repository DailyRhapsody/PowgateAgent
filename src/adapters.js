/**
 * Adapters. Every adapter shares the same Gate instance semantics:
 *  - /__powgate/verify, /__powgate/stats, /__powgate/metrics are handled by the gate
 *  - protected requests without a valid pass get the challenge page
 *  - everything else is forwarded to your app / upstream
 *  - gate errors fail open (forward to the app) except on gate endpoints (503 JSON)
 */

import { Gate, kPeerIp, json } from './gate.js';

function endpointError() {
  return json({ error: 'gate temporarily unavailable', retry: true }, 503);
}

/** Wrap an app handler `(request, ...rest) => Response|Promise<Response>`.
 *  Works with Cloudflare Workers, Deno, Bun, Hono (`c.req.raw`), Vercel Edge,
 *  and Next.js route handlers. */
export function createFetchGate(options) {
  const gate = options instanceof Gate ? options : new Gate(options);

  async function run(request, callApp) {
    const url = new URL(request.url, 'http://powgate.local');
    if (url.pathname === gate.verifyPath || url.pathname === gate.statsPath || url.pathname === gate.metricsPath) {
      try {
        const res = await gate.handleEndpoint(request);
        if (res) return res;
      } catch {
        return endpointError();
      }
    }
    let decision;
    try {
      decision = await gate.decide(request);
    } catch {
      gate.stats.allowed += 1; // fail-open: a store/gate error must not lock visitors out
      return callApp();
    }
    if (decision.action === 'allow') {
      gate.stats.allowed += 1;
      return callApp();
    }
    if (decision.action === 'deny') return new Response('Forbidden', { status: 403 });
    if (decision.action === 'rate-limit') {
      return new Response('Too Many Requests', { status: 429, headers: { 'retry-after': String(Math.ceil(gate.rateLimit.windowMs / 1000)) } });
    }
    return gate.challenge(request, decision);
  }

  return {
    gate,
    /** Standalone handler: handler(request, app) where app(request, ...extra) is the next handler. */
    handler: (request, app, ...extra) => run(request, () => (app ? app(request, ...extra) : new Response('powgate: no handler provided', { status: 500 }))),
    /** Wrap an existing handler preserving all arguments (Workers: request, env, ctx). */
    wrap(app) {
      return (request, ...rest) => run(request, () => app(request, ...rest));
    },
  };
}

/** Express/Connect-style middleware: `app.use(createNodeMiddleware(options))`. */
export function createNodeMiddleware(options) {
  const gate = options instanceof Gate ? options : new Gate(options);

  return async function powgateMiddleware(req, res, next) {
    const rawPath = String(req.url || '/').split('?')[0];
    const isGateEndpoint = rawPath === gate.verifyPath || rawPath === gate.statsPath || rawPath === gate.metricsPath;
    const method = (req.method || 'GET').toUpperCase();

    try {
      if (isGateEndpoint) {
        let request;
        try {
          request = await nodeRequestToFetch(req, { maxBodyBytes: 1024 * 1024 });
        } catch (err) {
          if (err && err.code === 'BODY_TOO_LARGE') return sendFetchResponse(res, json({ error: 'payload too large' }, 413));
          throw err;
        }
        let out;
        try {
          out = await gate.handleEndpoint(request);
        } catch {
          out = endpointError();
        }
        return sendFetchResponse(res, out);
      }

      // Never touch bodies for pass-through methods: hand straight to the app.
      if (method !== 'GET' && method !== 'HEAD') {
        if (next) return next();
        res.statusCode = 405;
        return res.end('Method Not Allowed');
      }

      const request = await nodeRequestToFetch(req);
      let decision;
      try {
        decision = await gate.decide(request);
      } catch {
        return next ? next() : sendFetchResponse(res, new Response('powgate: no next() handler', { status: 500 }));
      }
      if (decision.action === 'allow') {
        gate.stats.allowed += 1;
        return next ? next() : sendFetchResponse(res, new Response('powgate: no next() handler', { status: 500 }));
      }
      if (decision.action === 'deny') return sendFetchResponse(res, new Response('Forbidden', { status: 403 }));
      if (decision.action === 'rate-limit') {
        return sendFetchResponse(res, new Response('Too Many Requests', { status: 429, headers: { 'retry-after': String(Math.ceil(gate.rateLimit.windowMs / 1000)) } }));
      }
      return sendFetchResponse(res, await gate.challenge(request, decision));
    } catch {
      if (next) return next(); // fail-open on unexpected gate errors
      if (!res.headersSent) res.statusCode = 500;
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
 *      export const { GET, POST } = createNextRouteHandlers({ ...options, verifyPath: '/api/powgate/verify', ... })
 */
export function createNextRouteHandlers(options) {
  const { gate } = createFetchGate(options);
  const handle = async (request) => {
    try {
      const res = await gate.handleEndpoint(request);
      return res || new Response(JSON.stringify({ error: 'not found' }), { status: 404, headers: { 'content-type': 'application/json' } });
    } catch {
      return endpointError();
    }
  };
  return { GET: handle, POST: handle };
}

/** Hono middleware helper (no hono import required). */
export function createHonoMiddleware(options) {
  const { gate, wrap } = createFetchGate(options);
  return async function powgateHono(c, next) {
    const url = new URL(c.req.url);
    if (url.pathname === gate.verifyPath || url.pathname === gate.statsPath || url.pathname === gate.metricsPath) {
      try {
        return await gate.handleEndpoint(c.req.raw);
      } catch {
        return c.json({ error: 'gate temporarily unavailable', retry: true }, 503);
      }
    }
    const passthrough = () => next();
    return wrap(passthrough)(c.req.raw);
  };
}

// ---------- Node <-> Fetch helpers (used by middleware and the reverse proxy) ----------

export async function nodeRequestToFetch(req, { base = 'http://powgate.local', maxBodyBytes = 10 * 1024 * 1024 } = {}) {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers || {})) {
    if (v == null) continue;
    if (k.toLowerCase().startsWith('x-powgate-')) continue; // internal headers are never trusted from clients
    headers.set(k, Array.isArray(v) ? v.join(', ') : String(v));
  }
  const url = base + (req.url || '/');
  const method = (req.method || 'GET').toUpperCase();
  const init = { method, headers };
  if (method !== 'GET' && method !== 'HEAD') {
    init.body = await readNodeBody(req, maxBodyBytes);
  }
  const request = new Request(url, init);
  const remote = req.socket && req.socket.remoteAddress ? String(req.socket.remoteAddress) : '';
  if (remote) Object.defineProperty(request, kPeerIp, { value: remote, enumerable: false });
  return request;
}

function readNodeBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let done = false;
    const fail = (err) => { if (!done) { done = true; reject(err); } };
    req.on('data', (c) => {
      if (done) return;
      size += c.length;
      if (size > maxBytes) {
        const err = new Error('body too large');
        err.code = 'BODY_TOO_LARGE';
        fail(err);
        req.destroy?.();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => { if (!done) { done = true; resolve(Buffer.concat(chunks)); } });
    req.on('error', (e) => fail(e));
    req.on('aborted', () => fail(new Error('request aborted')));
  });
}

export async function sendFetchResponse(res, response) {
  res.statusCode = response.status;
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
