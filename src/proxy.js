/**
 * Zero-code reverse proxy: put powgate in front of any site (PHP, WordPress, static,
 * Python, Node, anything HTTP). Built on Node's http module + the shared fetch gate.
 *
 *   powgate proxy --upstream http://127.0.0.1:3000 --port 8787
 *   powgate proxy --policy powgate.json
 */

import http from 'node:http';
import { Readable } from 'node:stream';
import { Gate } from './gate.js';
import { createFetchGate, nodeRequestToFetch, sendFetchResponse } from './adapters.js';

const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te',
  'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length',
]);

function pickUpstream(config, hostHeader) {
  const host = String(hostHeader || '').split(':')[0].toLowerCase();
  if (config.upstreams) {
    for (const [k, v] of Object.entries(config.upstreams)) {
      if (k.toLowerCase() === host) return String(v).replace(/\/$/, '');
    }
  }
  return config.upstream ? String(config.upstream).replace(/\/$/, '') : null;
}

export function createProxyServer(config = {}) {
  const gate = config.gate instanceof Gate ? config.gate : new Gate(config.gate || config);
  const { handler } = createFetchGate(gate);
  const app = config.app || null;

  const server = http.createServer(async (req, res) => {
    try {
      const clientAddr = req.socket.remoteAddress || 'unknown';
      const url = new URL(req.url || '/', 'http://powgate.local');

      // Internal gate endpoints (/__powgate/verify, stats, metrics) never reach the upstream.
      if (url.pathname === gate.verifyPath || url.pathname === gate.statsPath || url.pathname === gate.metricsPath) {
        const request = await nodeRequestToFetch(req);
        const out = await gate.handleEndpoint(request);
        if (out) return sendFetchResponse(res, out);
      }

      const upstream = pickUpstream(config, req.headers.host);
      const request = await nodeRequestToFetch(req);
      let decision;
      try {
        decision = await gate.decide(request);
      } catch {
        decision = { action: 'allow', reason: 'gate-error' }; // fail-open: forward to upstream
      }
      if (decision.action === 'deny') return sendFetchResponse(res, new Response('Forbidden', { status: 403 }));
      if (decision.action === 'rate-limit') {
        return sendFetchResponse(res, new Response('Too Many Requests', { status: 429, headers: { 'retry-after': '60' } }));
      }
      if (decision.action === 'challenge') {
        return sendFetchResponse(res, await gate.challenge(request, decision));
      }
      gate.stats.allowed += 1;

      if (app) {
        // Local demo handler / custom origin: reuse fetch adapter path.
        const out = await app(request);
        return sendFetchResponse(res, out);
      }
      if (!upstream) {
        return sendFetchResponse(res, new Response('powgate: no upstream configured', { status: 502 }));
      }

      // Forward to upstream with streaming response body.
      const fwdHeaders = new Headers();
      for (const [k, v] of Object.entries(req.headers || {})) {
        if (v == null) continue;
        const lk = k.toLowerCase();
        if (k.startsWith('x-powgate-')) continue;
        if (HOP_BY_HOP.has(lk)) continue;
        fwdHeaders.set(k, Array.isArray(v) ? v.join(', ') : String(v));
      }
      fwdHeaders.set('x-forwarded-for', [req.headers['x-forwarded-for'], clientAddr].filter(Boolean).join(', '));
      if (req.headers.host) fwdHeaders.set('x-forwarded-host', String(req.headers.host));
      fwdHeaders.set('x-forwarded-proto', req.socket.encrypted ? 'https' : 'http');

      const method = (req.method || 'GET').toUpperCase();
      const upstreamUrl = upstream + (req.url || '/');
      const init = { method, headers: fwdHeaders, redirect: 'manual' };
      // Reuse the already-read Request body (nodeRequestToFetch consumed the stream).
      if (method !== 'GET' && method !== 'HEAD') init.body = Buffer.from(await request.arrayBuffer());
      let upstreamRes;
      try {
        upstreamRes = await fetch(upstreamUrl, init);
      } catch {
        return sendFetchResponse(res, new Response('Bad Gateway', { status: 502 }));
      }
      res.statusCode = upstreamRes.status;
      const setCookies = typeof upstreamRes.headers.getSetCookie === 'function' ? upstreamRes.headers.getSetCookie() : [];
      upstreamRes.headers.forEach((value, key) => {
        if (key.toLowerCase() === 'set-cookie') return;
        if (HOP_BY_HOP.has(key.toLowerCase())) return;
        if (key.toLowerCase() === 'content-encoding' || key.toLowerCase() === 'content-length') {
          // fetch already decoded the body unless we pipe raw; Drop these since we decoded.
          return;
        }
        res.setHeader(key, value);
      });
      if (setCookies.length) res.setHeader('set-cookie', setCookies);
      else {
        const single = upstreamRes.headers.get('set-cookie');
        if (single) res.setHeader('set-cookie', single);
      }
      if (!upstreamRes.body) return res.end();
      const stream = Readable.fromWeb(upstreamRes.body);
      stream.on('error', () => res.end());
      stream.pipe(res);
    } catch {
      if (!res.headersSent) {
        res.statusCode = 500;
        res.setHeader('content-type', 'text/plain; charset=utf-8');
      }
      res.end('powgate proxy error');
    }
  });

  server.gate = gate;
  return server;
}
