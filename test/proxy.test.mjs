import assert from 'node:assert/strict';
import http from 'node:http';
import { test } from 'node:test';
import { Gate } from '../src/gate.js';
import { createProxyServer } from '../src/proxy.js';
import { createNodeMiddleware } from '../src/adapters.js';
import { solvePow } from '../src/sha256.js';

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

function cookieFrom(res, name) {
  for (const c of res.headers.getSetCookie()) if (c.startsWith(name + '=')) return c.split(';')[0];
  return '';
}

function parseCfg(html) {
  const m = html.match(/window\.__POWGATE__=(\{.*?\});<\/script>/s);
  assert.ok(m);
  return JSON.parse(m[1]);
}

test('reverse proxy end-to-end: any stack gets a working gate with zero code', async (t) => {
  const origin = http.createServer((req, res) => {
    if (req.url === '/api/data') {
      res.setHeader('content-type', 'application/json');
      return res.end(JSON.stringify({ ok: true }));
    }
    if (req.url === '/api/echo' && req.method === 'POST') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ echo: Buffer.concat(chunks).toString(), cookie: req.headers.cookie || '', host: req.headers.host }));
      });
      return;
    }
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.end('<title>origin page</title><p>real content</p>');
  });
  const originPort = await listen(origin);
  t.after(() => { origin.closeAllConnections?.(); origin.close(); });

  const gate = new Gate({ secret: 'proxy-test-secret-0123456789', difficulty: 3, adaptive: { shadow: false } });
  const proxy = createProxyServer({ gate, upstream: `http://127.0.0.1:${originPort}` });
  const proxyPort = await listen(proxy);
  t.after(() => { proxy.closeAllConnections?.(); proxy.close(); });
  const base = `http://127.0.0.1:${proxyPort}`;

  // 1) HTML page without pass → challenge
  const chal = await fetch(base + '/', { headers: { accept: 'text/html', 'user-agent': 'Mozilla/5.0' } });
  assert.equal(chal.status, 200);
  assert.match(chal.headers.get('content-type'), /text\/html/);
  const html = await chal.text();
  assert.match(html, /__POWGATE__/);
  const seedCookie = cookieFrom(chal, 'powgate_seed');
  assert.ok(seedCookie);
  const cfg = parseCfg(html);
  assert.equal(cfg.difficulty, 3);

  // 2) solve and verify
  const counter = solvePow(cfg.nonce, cfg.difficulty);
  const verify = await fetch(base + '/__powgate/verify', {
    method: 'POST',
    headers: { 'content-type': 'application/json', cookie: seedCookie },
    body: JSON.stringify({ counter }),
  });
  assert.equal(verify.status, 200);
  const passCookie = cookieFrom(verify, 'powgate_pass');
  assert.ok(passCookie);

  // 3) protected page with pass cookie → origin content
  const page = await fetch(base + '/', { headers: { accept: 'text/html', 'user-agent': 'Mozilla/5.0', cookie: passCookie } });
  assert.equal(page.status, 200);
  assert.match(await page.text(), /real content/);

  // 4) API / non-HTML requests pass through untouched
  const api = await fetch(base + '/api/data', { headers: { accept: 'application/json', cookie: passCookie } });
  assert.equal(api.status, 200);
  assert.deepEqual(await api.json(), { ok: true });
  const echoRes = await fetch(base + '/api/echo', { method: 'POST', headers: { 'content-type': 'text/plain', cookie: passCookie }, body: 'hello' });
  const echo = await echoRes.json();
  assert.equal(echo.echo, 'hello');
  assert.equal(echo.cookie, passCookie);
  assert.equal(echo.host, `127.0.0.1:${proxyPort}`); // original Host is preserved for the upstream

  // 5) gate stats are served by the proxy itself
  const stats = await (await fetch(base + '/__powgate/stats')).json();
  assert.equal(stats.passed, 1);
  assert.equal(stats.allowed >= 2, true);
});

test('Express/Connect-style Node middleware gates HTML and forwards other requests', async (t) => {
  const gate = new Gate({ secret: 'mw-test-secret-0123456789ab', difficulty: 3, adaptive: { shadow: false } });
  const mw = createNodeMiddleware(gate);
  const server = http.createServer((req, res) => {
    mw(req, res, () => {
      if (req.url === '/__powgate/verify') { res.statusCode = 500; return res.end('should not reach app'); }
      res.setHeader('content-type', 'text/html; charset=utf-8');
      res.end('<h1>app page</h1>');
    });
  });
  const port = await listen(server);
  t.after(() => { server.closeAllConnections?.(); server.close(); });
  const base = `http://127.0.0.1:${port}`;

  const chal = await fetch(base + '/page', { headers: { accept: 'text/html', 'user-agent': 'Mozilla/5.0' } });
  const html = await chal.text();
  assert.match(html, /__POWGATE__/);
  const seedCookie = cookieFrom(chal, 'powgate_seed');
  const cfg = parseCfg(html);
  const counter = solvePow(cfg.nonce, cfg.difficulty);
  const verify = await fetch(base + '/__powgate/verify', {
    method: 'POST', headers: { 'content-type': 'application/json', cookie: seedCookie }, body: JSON.stringify({ counter }),
  });
  assert.equal(verify.status, 200);
  const passCookie = cookieFrom(verify, 'powgate_pass');
  const page = await fetch(base + '/page', { headers: { accept: 'text/html', 'user-agent': 'Mozilla/5.0', cookie: passCookie } });
  assert.equal(await page.text(), '<h1>app page</h1>');
});
