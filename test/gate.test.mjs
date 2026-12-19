import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Gate, kPeerIp } from '../src/gate.js';
import { solvePow, verifyPow } from '../src/sha256.js';
import { createFetchGate } from '../src/adapters.js';

const SECRET = 'test-secret-0123456789abcdef';

function req(path, { ip = '203.0.113.9', accept = 'text/html,application/xhtml+xml', ua = 'Mozilla/5.0 Test', cookie = '', method = 'GET', body, headers = {} } = {}) {
  const h = new Headers({ accept, 'user-agent': ua, ...headers });
  if (cookie) h.set('cookie', cookie);
  const request = new Request(`https://example.test${path}`, { method, headers: h, body });
  Object.defineProperty(request, kPeerIp, { value: ip, enumerable: false });
  return request;
}

function cookieFrom(res, name) {
  for (const c of res.headers.getSetCookie()) {
    if (c.startsWith(name + '=')) return c.split(';')[0];
  }
  return '';
}

function parseCfg(html) {
  const m = html.match(/window\.__POWGATE__=(\{.*?\});<\/script>/s);
  assert.ok(m, 'challenge page should embed __POWGATE__');
  return JSON.parse(m[1]);
}

test('allow rules: static assets, allow paths, good bots, allow-list IPs', async () => {
  const gate = new Gate({ secret: SECRET, allowIps: ['198.51.100.0/24'], adaptive: { shadow: false } });
  const app = () => new Response('ok');
  const { handler } = createFetchGate(gate);
  const wrapped = (r) => handler(r, app);

  assert.equal((await gate.decide(req('/style.css', { accept: '*/*' }))).action, 'allow');
  assert.equal((await gate.decide(req('/robots.txt'))).action, 'allow');
  assert.equal((await gate.decide(req('/', { ua: 'Mozilla/5.0 (compatible; Googlebot/2.1)' }))).action, 'allow');
  assert.equal((await gate.decide(req('/', { ip: '198.51.100.42' }))).action, 'allow');
  assert.equal((await gate.decide(req('/', { ip: '::ffff:198.51.100.7' }))).action, 'allow');
  // Client-declared Accept is never a bypass: missing / */* / application/json are all challenged.
  for (const accept of ['*/*', 'application/json', '']) {
    const d = await gate.decide(req('/private', { accept }));
    assert.equal(d.action, 'challenge', `Accept: ${accept} must not bypass`);
  }
  const res = await wrapped(req('/style.css', { accept: '*/*' }));
  assert.equal(await res.text(), 'ok');
});

test('challenge flow: HTML challenge -> solve -> verify -> pass cookie -> allowed', async () => {
  const gate = new Gate({ secret: SECRET, difficulty: 3 });
  const { handler, wrap } = createFetchGate(gate);
  const gated = wrap(() => new Response('<h1>origin</h1>', { headers: { 'content-type': 'text/html' } }));

  const first = await gated(req('/'));
  assert.equal(first.status, 200);
  assert.match(first.headers.get('content-type'), /text\/html/);
  assert.match(first.headers.get('content-security-policy'), /script-src 'unsafe-inline'/);
  const html = await first.text();
  const cfg = parseCfg(html);
  assert.equal(cfg.difficulty, 3);
  assert.equal(cfg.verify, '/__powgate/verify');
  const seedCookie = cookieFrom(first, 'powgate_seed');
  assert.ok(seedCookie, 'seed cookie set');
  assert.match(first.headers.get('set-cookie'), /HttpOnly/);

  const counter = solvePow(cfg.nonce, cfg.difficulty);
  assert.ok(verifyPow(cfg.nonce, counter, cfg.difficulty));

  // wrong proof first: 400, no pass cookie, violation recorded
  const bad = await handler(req('/__powgate/verify', { method: 'POST', body: JSON.stringify({ counter: '0' }), cookie: seedCookie, headers: { 'content-type': 'application/json' } }));
  assert.equal(bad.status, 400);
  assert.equal(cookieFrom(bad, 'powgate_pass'), '');
  assert.equal(await gate.store.get(`viol:${await gate.hashId('203.0.113.9')}`), '1');

  const okRes = await handler(req('/__powgate/verify', { method: 'POST', body: JSON.stringify({ counter }), cookie: seedCookie, headers: { 'content-type': 'application/json' } }));
  assert.equal(okRes.status, 200);
  assert.deepEqual(await okRes.json(), { ok: true });
  const passCookie = cookieFrom(okRes, 'powgate_pass');
  assert.ok(passCookie);
  // seed cleared in the same response
  assert.match(okRes.headers.getSetCookie().join('\n'), /powgate_seed=;.*Max-Age=0/);

  const allowed = await gated(req('/', { cookie: passCookie }));
  assert.equal(await allowed.text(), '<h1>origin</h1>');
  assert.equal(gate.statsJson().passed, 1);
  assert.equal(gate.statsJson().failed, 1);
  assert.equal(gate.statsJson().allowed, 1);
});

test('seed cookie is bound to the client subnet; other network is rejected', async () => {
  const gate = new Gate({ secret: SECRET, difficulty: 2 });
  const res = await gate.challenge(req('/', { ip: '203.0.113.9' }), { difficulty: 2, ip: '203.0.113.9' });
  const cfg = parseCfg(await res.text());
  const seedCookie = cookieFrom(res, 'powgate_seed');
  const counter = solvePow(cfg.nonce, 2);
  const out = await gate.verify(req('/__powgate/verify', {
    ip: '198.51.100.7', method: 'POST', cookie: seedCookie,
    body: JSON.stringify({ counter }), headers: { 'content-type': 'application/json' },
  }));
  assert.equal(out.status, 400);
  assert.match((await out.json()).error, /network/);
});

test('tampered or expired seed is rejected', async () => {
  let now = 1_000_000;
  const gate = new Gate({ secret: SECRET, difficulty: 2, clock: () => now });
  const res = await gate.challenge(req('/'), { difficulty: 2, ip: '203.0.113.9' });
  const seedCookie = cookieFrom(res, 'powgate_seed');
  const cfg = parseCfg(await res.text());
  const counter = solvePow(cfg.nonce, 2);
  const tampered = seedCookie.replace(/.$/, (c) => (c === 'a' ? 'b' : 'a'));
  let out = await gate.verify(req('/__powgate/verify', { method: 'POST', cookie: tampered, body: JSON.stringify({ counter }) }));
  assert.equal(out.status, 400);
  now += gate.seedTtlMs + 1;
  out = await gate.verify(req('/__powgate/verify', { method: 'POST', cookie: seedCookie, body: JSON.stringify({ counter }) }));
  assert.equal(out.status, 400);
});

test('violations escalate difficulty per IP; shadow mode logs recommendation but keeps base', async () => {
  const adaptiveGate = new Gate({
    secret: SECRET, difficulty: 4,
    // Deterministic RNG: Thompson sampling with Math.random can rarely sample rung 5 first.
    rng: (() => { let s = 42; return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; }; })(),
    adaptive: { enabled: true, shadow: false, base: 4, min: 4, max: 5, violationsToEscalate: 2 },
  });
  const d0 = await adaptiveGate.decide(req('/'));
  assert.equal(d0.action, 'challenge');
  assert.equal(d0.difficulty, 4);

  // two failed verifications from the same IP
  for (let i = 0; i < 2; i++) {
    const chal = await adaptiveGate.challenge(req('/'), d0);
    const cfg = parseCfg(await chal.text());
    const seedCookie = cookieFrom(chal, 'powgate_seed');
    const out = await adaptiveGate.verify(req('/__powgate/verify', { method: 'POST', cookie: seedCookie, body: JSON.stringify({ counter: '999999999' }) }));
    assert.equal(out.status, 400);
    assert.ok(cfg);
  }
  const d1 = await adaptiveGate.decide(req('/'));
  assert.equal(d1.difficulty, 5);
  assert.equal(d1.reason, 'violations');
  // a neighbour in the same /24 is unaffected (violations are per-IP; the bandit may still sample either rung)
  const other = await adaptiveGate.decide(req('/', { ip: '203.0.113.77' }));
  assert.notEqual(other.reason, 'violations');

  const shadowGate = new Gate({
    secret: SECRET, difficulty: 4,
    adaptive: { enabled: false, shadow: true, base: 4, min: 4, max: 5, violationsToEscalate: 2 },
  });
  await shadowGate.store.incr(`viol:${await shadowGate.hashId('203.0.113.9')}`, 600);
  await shadowGate.store.incr(`viol:${await shadowGate.hashId('203.0.113.9')}`, 600);
  const sd = await shadowGate.decide(req('/'));
  assert.equal(sd.difficulty, 4); // base kept
  const stats = shadowGate.statsJson();
  assert.equal(stats.mode, 'shadow');
  assert.equal(stats.shadow.buckets, 1);
  assert.equal(stats.shadow.higher, 1);
  assert.equal(stats.shadow.reasons.violations, 1);
});

test('rate limit returns 429 after the per-IP budget', async () => {
  const gate = new Gate({ secret: SECRET, difficulty: 2, rateLimit: { limit: 2, windowMs: 60_000 } });
  const { handler } = createFetchGate(gate);
  const app = () => new Response('ok');
  assert.equal((await handler(req('/'), app)).status, 200);
  assert.equal((await handler(req('/'), app)).status, 200);
  const third = await handler(req('/'), app);
  assert.equal(third.status, 429);
  assert.equal(third.headers.get('retry-after'), '60');
});

test('stats and metrics endpoints honour adminToken', async () => {
  const open = new Gate({ secret: SECRET, difficulty: 2 });
  const openRes = await open.handleEndpoint(new Request('https://x/__powgate/stats'));
  assert.equal(openRes.status, 200);
  assert.equal((await openRes.json()).baseDifficulty, 2);
  const metrics = await open.handleEndpoint(new Request('https://x/__powgate/metrics'));
  assert.match(await metrics.text(), /powgate_challenged_total/);

  const guarded = new Gate({ secret: SECRET, difficulty: 2, adminToken: 'tok' });
  assert.equal((await guarded.handleEndpoint(new Request('https://x/__powgate/stats'))).status, 401);
  const good = await guarded.handleEndpoint(new Request('https://x/__powgate/stats', { headers: { 'x-powgate-token': 'tok' } }));
  assert.equal(good.status, 200);
  assert.equal(await guarded.handleEndpoint(new Request('https://x/other')), null);
});

test('store errors surface from core decide, but the fetch adapter fails open', async () => {
  const gate = new Gate({ secret: SECRET, difficulty: 2 });
  gate.store = {
    get: async () => { throw new Error('redis down'); },
    set: async () => { throw new Error('redis down'); },
    incr: async () => { throw new Error('redis down'); },
    del: async () => { throw new Error('redis down'); },
    applyOutcome: async () => { throw new Error('redis down'); },
  };
  await assert.rejects(gate.decide(req('/')));
  const { handler } = createFetchGate(gate);
  const res = await handler(req('/'), () => new Response('app still works'));
  assert.equal(res.status, 200);
  assert.equal(await res.text(), 'app still works');
  assert.equal(gate.statsJson().allowed, 1);
});
