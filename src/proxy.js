/**
 * Zero-code reverse proxy: put powgate in front of any site (PHP, WordPress, static,
 * Python, Node, anything HTTP). Built on Node's http module + the shared gate core.
 */

import http from 'node:http';
import https from 'node:https';
import { Gate, json } from './gate.js';
import { nodeRequestToFetch, sendFetchResponse } from './adapters.js';

const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te',
  'trailer', 'transfer-encoding', 'upgrade', 'content-length',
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
  const app = config.app || null;
  const maxBodyBytes = config.maxBodyBytes ?? 10 * 1024 * 1024;

  const server = http.createServer(async (req, res) => {
    try {
      const pathname = new URL(req.url || '/', 'http://powgate.local').pathname;
      const isEndpoint = pathname === gate.verifyPath || pathname === gate.statsPath || pathname === gate.metricsPath;

      if (isEndpoint) {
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
          out = json({ error: 'gate temporarily unavailable', retry: true }, 503);
        }
        if (out) return sendFetchResponse(res, out);
      }

      const method = (req.method || 'GET').toUpperCase();
      let request;
      try {
        request = await nodeRequestToFetch(req, { maxBodyBytes });
      } catch (err) {
        if (err && err.code === 'BODY_TOO_LARGE') return sendFetchResponse(res, json({ error: 'payload too large' }, 413));
        throw err;
      }

      let decision;
      try {
        decision = await gate.decide(request);
      } catch {
        decision = { action: 'allow', reason: 'gate-error' }; // fail-open: forward to upstream
      }
      if (decision.action === 'deny') return sendFetchResponse(res, new Response('Forbidden', { status: 403 }));
      if (decision.action === 'rate-limit') {
        return sendFetchResponse(res, new Response('Too Many Requests', { status: 429, headers: { 'retry-after': String(Math.ceil(gate.rateLimit.windowMs / 1000)) } }));
      }
      if (decision.action === 'challenge') {
        return sendFetchResponse(res, await gate.challenge(request, decision));
      }
      gate.stats.allowed += 1;

      if (app) {
        return sendFetchResponse(res, await app(request));
      }
      const upstream = pickUpstream(config, req.headers.host);
      if (!upstream) {
        return sendFetchResponse(res, new Response('powgate: no upstream configured', { status: 502 }));
      }

      const originalHost = String(req.headers.host || '');
      const proto = String(req.headers['x-forwarded-proto'] || (req.socket.encrypted ? 'https' : 'http'))
        .split(',')[0].trim() || 'http';

      const fwdHeaders = {};
      for (const [k, v] of Object.entries(req.headers || {})) {
        if (v == null) continue;
        const lk = k.toLowerCase();
        if (lk.startsWith('x-powgate-') || HOP_BY_HOP.has(lk)) continue;
        fwdHeaders[k] = Array.isArray(v) ? v.join(', ') : String(v);
      }
      // Keep the visitor's Host so apps that build absolute URLs/cookies keep working.
      if (originalHost) {
        fwdHeaders.host = originalHost;
        fwdHeaders['x-forwarded-host'] = originalHost;
      }
      fwdHeaders['x-forwarded-for'] = [req.headers['x-forwarded-for'], req.socket.remoteAddress].filter(Boolean).join(', ');
      fwdHeaders['x-forwarded-proto'] = proto;

      const bodyBuf = method !== 'GET' && method !== 'HEAD' ? Buffer.from(await request.arrayBuffer()) : null;
      if (bodyBuf) fwdHeaders['content-length'] = String(bodyBuf.length);

      const target = new URL(upstream + (req.url || '/'));
      const mod = target.protocol === 'https:' ? https : http;
      const upstreamOrigin = target.origin;

      const upReq = mod.request({
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port || (target.protocol === 'https:' ? 443 : 80),
        path: target.pathname + target.search,
        method,
        headers: fwdHeaders,
      }, (upRes) => {
        const headers = { ...upRes.headers };
        delete headers.connection;
        delete headers['keep-alive'];
        if (headers.location && originalHost) {
          try {
            const loc = new URL(String(headers.location), upstreamOrigin);
            if (loc.origin === upstreamOrigin) {
              headers.location = `${proto}://${originalHost}${loc.pathname}${loc.search}${loc.hash}`;
            }
          } catch { /* keep original */ }
        }
        res.writeHead(upRes.statusCode || 502, headers);
        upRes.pipe(res);
      });
      upReq.on('error', () => {
        if (!res.headersSent) {
          res.statusCode = 502;
          res.setHeader('content-type', 'text/plain; charset=utf-8');
          res.end('Bad Gateway');
        } else {
          res.end();
        }
      });
      if (bodyBuf) upReq.end(bodyBuf);
      else upReq.end();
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
