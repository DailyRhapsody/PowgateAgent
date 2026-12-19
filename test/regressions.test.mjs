import assert from 'node:assert/strict';
import http from 'node:http';
import { test } from 'node:test';
import { Gate, createFetchGate, createNodeMiddleware, ipInCidr, normalizeIp, kPeerIp } from '../src/index.js';
import { solvePow } from '../src/sha256.js';

const SECRET = 'regression-secret-0123456789ab';

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}
function cookieFrom(res, name) {
  for (const c of res.headers.getSetCookie()) if (c.startsWith(name + '=')) return c.split(';')[0];
  return '';
}
function parseCfg(html) {
  return JSON.parse(html.match(/window\.__POWGATE__=(\{.*?\});<\/script>/s)[1]);
}

test('IPv4-mapped IPv6 and IPv6 CIDRs match correctly', () => {
  assert.equal(normalizeIp('::ffff:10.1.2.3'), '10.1.2.3');
  assert.equal(ipInCidr('::ffff:10.1.2.3', '10.0.0.0/8'), true);
  assert.equal(ipInCidr('::ffff:198.51.100.7', '198.51.100.0/24'), true);
  assert.equal(ipInCidr('198.51.100.7', '198.51.100.0/24'), true);
  assert.equal(ipInCidr('2001:db8:1:2::1', '2001:db8:1:2::/64'), true);
  assert.equal(ipInCidr('2001:db8:1:3::1', '2001:db8:1:2::/64'), false);
  assert.equal(ipInCidr('2001:db8::1', '2001:db8::1'), true);
  assert.equal(ipInCidr('2001:db8::2', '2001:db8::1'), false);
});

test('client-supplied x-powgate-client-ip header cannot spoof the IP; configured header is honoured', async () => {
  const gate = new Gate({ secret: SECRET, difficulty: 2, rateLimit: { limit: 1, windowMs: 60_000 } });
  const { handler } = createFetchGate(gate);
  const app = () => new Response('ok');
  const mk = (hdr) => new Request('https://x/', { headers: { accept: 'text/html', 'user-agent': 'Mozilla/5.0', ...hdr } });
  assert.equal((await handler(mk({ 'x-powgate-client-ip': '10.0.0.1' }), app)).status, 200);
  // spoofed different header still shares the "unknown" bucket → rate limited
  assert.equal((await handler(mk({ 'x-powgate-client-ip': '10.0.0.2' }), app)).status, 429);

  const configured = new Gate({ secret: SECRET, difficulty: 2, clientIpHeader: 'cf-connecting-ip', rateLimit: { limit: 1, windowMs: 60_000 } });
  const fg = createFetchGate(configured);
  assert.equal((await fg.handler(mk({ 'cf-connecting-ip': '1.1.1.1' }), app)).status, 200);
  assert.equal((await fg.handler(mk({ 'cf-connecting-ip': '2.2.2.2' }), app)).status, 200);
  assert.equal((await fg.handler(mk({ 'cf-connecting-ip': '1.1.1.1' }), app)).status, 429);
});

test('trusted proxy peer: real client IP from XFF and Secure cookies behind TLS termination', async () => {
  const gate = new Gate({ secret: SECRET, difficulty: 2, trustedProxies: ['127.0.0.1'] });
  const req = new Request('http://powgate.local/', {
    headers: {
      accept: 'text/html', 'user-agent': 'Mozilla/5.0',
      'x-forwarded-for': '203.0.113.5', 'x-forwarded-proto': 'https',
    },
  });
  Object.defineProperty(req, kPeerIp, { value: '127.0.0.1', enumerable: false });
  assert.equal(gate.resolveIp(req), '203.0.113.5');
  const decision = await gate.decide(req);
  const chal = await gate.challenge(req, decision);
  assert.match(chal.headers.get('set-cookie'), /HttpOnly/);
  assert.match(chal.headers.get('set-cookie'), /Secure/);

  // untrusted peer: XFF ignored, Secure not inferred from headers
  const direct = new Request('http://powgate.local/', {
    headers: { accept: 'text/html', 'user-agent': 'Mozilla/5.0', 'x-forwarded-for': '203.0.113.9', 'x-forwarded-proto': 'https' },
  });
  Object.defineProperty(direct, kPeerIp, { value: '198.51.100.1', enumerable: false });
  assert.equal(gate.resolveIp(direct), '198.51.100.1');
  const directChal = await gate.challenge(direct, await gate.decide(direct));
  assert.doesNotMatch(directChal.headers.get('set-cookie'), /Secure/);
});

test('wrap() preserves Workers (request, env, ctx) argument order', async () => {
  const gate = new Gate({ secret: SECRET, difficulty: 2 });
  const { wrap } = createFetchGate(gate);
  let seen = null;
  const env = { KV: true }, ctx = { waitUntil() {} };
  const worker = wrap((request, e, c) => { seen = { e, c }; return new Response('ok'); });
  const res = await worker(new Request('https://x/robots.txt'), env, ctx);
  assert.equal(await res.text(), 'ok');
  assert.equal(seen.e, env);
  assert.equal(seen.c, ctx);
});

test('Node middleware passes POST bodies through untouched', async (t) => {
  const gate = new Gate({ secret: SECRET, difficulty: 2, adaptive: { shadow: false } });
  const mw = createNodeMiddleware(gate);
  const server = http.createServer((req, res) => mw(req, res, () => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ echo: Buffer.concat(chunks).toString() }));
    });
  }));
  const port = await listen(server);
  t.after(() => { server.closeAllConnections?.(); server.close(); });
  const res = await fetch(`http://127.0.0.1:${port}/api/echo`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { echo: '{"a":1}' });
});

test('verify survives a store outage, but replay is still blocked by the in-process fallback', async () => {
  const gate = new Gate({ secret: SECRET, difficulty: 2 });
  const original = gate.store;
  gate.store = {
    get: async () => { throw new Error('down'); },
    set: async () => { throw new Error('down'); },
    incr: async () => { throw new Error('down'); },
    del: async () => { throw new Error('down'); },
    applyOutcome: async () => { throw new Error('down'); },
  };
  // challenge() does not touch the store
  const chalRequest = new Request('https://x/');
  Object.defineProperty(chalRequest, kPeerIp, { value: '203.0.113.9', enumerable: false });
  const chal = await gate.challenge(chalRequest, { difficulty: 2, ip: '203.0.113.9' });
  const cfg = parseCfg(await chal.text());
  const seedCookie = cookieFrom(chal, 'powgate_seed');
  const counter = solvePow(cfg.nonce, 2);
  const verify = () => {
    const request = new Request('https://x/__powgate/verify', {
      method: 'POST', headers: { 'content-type': 'application/json', cookie: seedCookie, 'user-agent': 'Mozilla/5.0' },
      body: JSON.stringify({ counter }),
    });
    Object.defineProperty(request, kPeerIp, { value: '203.0.113.9', enumerable: false });
    return request;
  };
  const first = await gate.verify(verify());
  assert.equal(first.status, 200);
  const second = await gate.verify(verify());
  assert.equal(second.status, 400);
  assert.match((await second.json()).error, /already used/);
  gate.store = original;
});

test('bad option types fail fast at construction; placeholder secrets are rejected', () => {
  assert.throws(() => new Gate({ secret: SECRET, allowPaths: '/robots.txt' }), /allowPaths must be an array/);
  assert.throws(() => new Gate({ secret: SECRET, unknownKnob: 1 }), /unknown option/);
  assert.throws(() => new Gate({ secret: 'replace-with-a-long-random-string' }), /placeholder/);
  const gate = new Gate({ secret: SECRET });
  assert.equal(gate.adaptive.shadow, true);
  assert.equal(gate.statsJson().mode, 'shadow');
});

test('non-canonical counters and /g regex allowBots behave', async () => {
  const gate = new Gate({ secret: SECRET, difficulty: 2, allowBots: [/googlebot/g] });
  for (let i = 0; i < 3; i++) {
    const d = await gate.decide(new Request('https://x/', { headers: { 'user-agent': 'googlebot/2.1' } }));
    assert.equal(d.action, 'allow');
  }
  // POST must be allowed through untouched (gate does not inspect bodies)
  const post = new Request('https://x/api', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert.equal((await gate.decide(post)).action, 'allow');
});
