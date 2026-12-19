import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFileSync, readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import {
  createFetchGate, createChainedAuditSink, createUpstashStore, ipInCidr, normalizeIp, canonicalJson,
} from '../powgate-edge.mjs';

const SECRET = 'edge-test-secret-0123456789abcdef';
const REPO = fileURLToPath(new URL('../..', import.meta.url));

function makeReq(path = '/', headers = {}, init = {}, ip = '203.0.113.7') {
  return new Request(`https://site.example${path}`, {
    ...init,
    headers: { 'user-agent': 'Mozilla/5.0 (Macintosh)', accept: 'text/html', 'cf-connecting-ip': ip, ...headers },
  });
}
function solve(nonce, difficulty) {
  const prefix = '0'.repeat(difficulty);
  for (let i = 0; i < 5_000_000; i++) {
    if (createHash('sha256').update(`${nonce}:${i}`).digest('hex').startsWith(prefix)) return String(i);
  }
  throw new Error('no counter');
}
function parseCfg(html) {
  return JSON.parse(html.match(/window\.__POWGATE__=(\{.*?\});<\/script>/s)[1]);
}
function getSetCookies(res) {
  if (typeof res.headers.getSetCookie === 'function') return res.headers.getSetCookie();
  const raw = res.headers.get('set-cookie');
  return raw ? [raw] : [];
}

test('edge gate: full challenge -> solve -> verify -> pass flow, replay blocked, headers not a bypass', async () => {
  const rawAudit = [];
  const chained = createChainedAuditSink((e) => rawAudit.push(e));
  const { wrap } = createFetchGate({ secret: SECRET, difficulty: 2, rateLimit: false, clientIpHeader: 'cf-connecting-ip', auditSink: chained });
  let seen = null;
  const app = wrap((request, env) => { seen = env; return new Response('ORIGIN', { headers: { 'content-type': 'text/plain' } }); });
  const env = { KV: 'yes' };

  // Accept is never a bypass
  for (const accept of ['*/*', 'application/json', '']) {
    const r = await app(makeReq('/private', { accept }), env);
    assert.equal(r.status, 200);
    const html = await r.text();
    assert.match(html, /pg-status/, `accept=${accept}`);
  }
  const r1 = await app(makeReq('/private'), env);
  const html = await r1.text();
  const cfg = parseCfg(html);
  assert.equal(cfg.difficulty, 2);
  const seedCookie = getSetCookies(r1).find((c) => c.startsWith('powgate_seed=')).split(';')[0];

  const bad = await app(makeReq('/__powgate/verify', { 'content-type': 'application/json', cookie: seedCookie }, { method: 'POST', body: JSON.stringify({ counter: 'x' }) }), env);
  assert.equal(bad.status, 400);
  const counter = solve(cfg.nonce, 2);
  const good = await app(makeReq('/__powgate/verify', { 'content-type': 'application/json', cookie: seedCookie }, { method: 'POST', body: JSON.stringify({ counter }) }), env);
  assert.equal(good.status, 200);
  await good.text();
  const passCookie = getSetCookies(good).find((c) => c.startsWith('powgate_pass=')).split(';')[0];
  const replay = await app(makeReq('/__powgate/verify', { 'content-type': 'application/json', cookie: seedCookie }, { method: 'POST', body: JSON.stringify({ counter }) }), env);
  assert.equal(replay.status, 400);

  const passed = await app(makeReq('/private', { cookie: passCookie }), env);
  assert.equal(await passed.text(), 'ORIGIN');
  assert.deepEqual(seen, env);
  const robots = await app(makeReq('/robots.txt', { cookie: '' }), env);
  assert.equal(await robots.text(), 'ORIGIN');
  // POST passes through with body intact and no gate interference
  const post = await app(makeReq('/api/echo', { 'content-type': 'text/plain' }, { method: 'POST', body: 'hello-body' }), env);
  assert.equal(await post.text(), 'ORIGIN');

  await chained.flush();
  assert.ok(rawAudit.length >= 3);
  assert.ok(rawAudit.some((e) => e.type === 'gate.decision' && e.action === 'challenge'));
  assert.ok(rawAudit.some((e) => e.type === 'gate.verify' && e.ok === true));
  assert.equal(rawAudit[0].seq, 1);
  assert.equal(rawAudit[1].prev, rawAudit[0].hash);
  assert.equal(JSON.stringify(rawAudit).includes('203.0.113.7'), false);
  // canonical JSON / helper sanity
  assert.equal(canonicalJson({ b: 1, a: { y: null, x: true } }), '{"a":{"x":true,"y":null},"b":1}');
});

test('edge gate: rate limit, CIDR mapped IPv6, shadow stats, admin token', async () => {
  const g = createFetchGate({ secret: SECRET, difficulty: 2, rateLimit: { limit: 1, windowMs: 60000 }, clientIpHeader: 'cf-connecting-ip', adminToken: 'admin-token-0123456789' });
  const r1 = await g.handler(makeReq('/private', {}, {}, '203.0.113.50'));
  assert.equal(r1.status, 200);
  const r2 = await g.handler(makeReq('/private', {}, {}, '203.0.113.50'));
  assert.equal(r2.status, 429);
  assert.equal(r2.headers.get('retry-after'), '60');
  const r3 = await g.handler(makeReq('/private', {}, {}, '203.0.113.51'));
  assert.equal(r3.status, 200);

  const statsDenied = await g.handler(makeReq('/__powgate/stats'));
  assert.equal(statsDenied.status, 401);
  const statsRes = await g.handler(makeReq('/__powgate/stats', { 'x-powgate-token': 'admin-token-0123456789' }));
  const stats = await statsRes.json();
  assert.equal(stats.mode, 'shadow');
  assert.ok(stats.policyHash);
  assert.ok(stats.shadow.buckets >= 1);
  const metrics = await (await g.handler(makeReq('/__powgate/metrics', { 'x-powgate-token': 'admin-token-0123456789' }))).text();
  assert.match(metrics, /powgate_challenged_total/);

  assert.equal(normalizeIp('::ffff:10.1.2.3'), '10.1.2.3');
  assert.equal(ipInCidr('::ffff:10.1.2.3', '10.0.0.0/8'), true);
  assert.equal(ipInCidr('2001:db8:1:2::1', '2001:db8:1:2::/64'), true);
  assert.equal(ipInCidr('2001:db8:1:3::1', '2001:db8:1:2::/64'), false);

  // unknown client IP if no header configured (do not trust x-forwarded-for implicitly)
  const g2 = createFetchGate({ secret: SECRET, difficulty: 2, rateLimit: false });
  assert.equal((await g2.handler(makeReq('/private', { 'x-forwarded-for': '198.51.100.9', 'x-powgate-client-ip': '9.9.9.9' }))).status, 200);
});

test('edge gate: validation rejects placeholders/unknown options', () => {
  assert.throws(() => createFetchGate({ secret: 'short' }), /invalid options/);
  assert.throws(() => createFetchGate({ secret: 'replace-with-a-long-random-string' }), /placeholder/);
  assert.throws(() => createFetchGate({ secret: SECRET, bogus: 1 }), /unknown option/);
  assert.throws(() => createFetchGate({ secret: SECRET, allowPaths: '/robots.txt' }), /allowPaths must be an array/);
});

test('edge audit chain verifies with the Python CLI verification logic', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'powgate-edge-audit-'));
  const file = join(dir, 'audit.jsonl');
  const sink = createChainedAuditSink((e) => writeFileSync(file, JSON.stringify(e) + '\n', { flag: 'a' }));
  const { handler } = createFetchGate({ secret: SECRET, difficulty: 2, rateLimit: false, clientIpHeader: 'cf-connecting-ip', auditSink: sink });
  await handler(makeReq('/robots.txt'), () => new Response('ok')); // allow (no decision event for allow-path? still emits)
  await handler(makeReq('/private'), () => new Response('ok'));    // challenge event
  await sink.flush();
  const check = spawnSync('python3', ['-c', 'import sys; from powgate import verify_audit_log; print(verify_audit_log(open(sys.argv[1]).read()))', file], {
    encoding: 'utf8', env: { ...process.env, PYTHONPATH: join(REPO, 'python') },
  });
  if (check.status !== 0) assert.fail(check.stderr);
  const result = check.stdout.replace(/'/g, '"').replace(/True/g, 'true').replace(/False/g, 'false').replace(/None/g, 'null');
  const parsed = JSON.parse(result);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.count >= 2);
  rmSync(dir, { recursive: true, force: true });
});

test('edge stores: Upstash REST adapter and KV adapter', async () => {
  const calls = [];
  const fakeFetch = async (_url, init) => {
    const cmd = JSON.parse(init.body);
    calls.push(cmd);
    if (cmd[0] === 'GET') return { ok: true, json: async () => ({ result: cmd[1].endsWith('k1') ? '7' : null }) };
    if (cmd[0] === 'SET') return { ok: true, json: async () => ({ result: 'OK' }) };
    if (cmd[0] === 'EVAL') return { ok: true, json: async () => ({ result: 1 }) };
    return { ok: true, json: async () => ({ result: null }) };
  };
  const st = createUpstashStore({ url: 'https://redis.example', token: 'tok', fetchImpl: fakeFetch });
  assert.equal(await st.get('k1'), '7');
  assert.equal(await st.set('k1', 'x', { nx: true, ex: 60 }), 'OK');
  assert.equal(await st.incr('k2', 60), 1);
  assert.deepEqual(calls[1].slice(0, 4), ['SET', 'powgate:k1', 'x', 'NX']);
  assert.equal(calls[1][4], 'EX');
  assert.equal(calls[2][0], 'EVAL');
  assert.equal(calls[2][2], 1);

  const kvData = new Map();
  const kv = { async get(k) { return kvData.get(k) ?? null; }, async put(k, v) { kvData.set(k, v); } };
  const { createKvStore } = await import('../powgate-edge.mjs');
  const ks = createKvStore(kv);
  assert.equal(await ks.incr('c', 60), 1);
  assert.equal(await ks.incr('c', 60), 2);
  assert.equal(await ks.set('n', '1', { nx: true }), 'OK');
  assert.equal(await ks.set('n', '2', { nx: true }), null);
  assert.equal(await ks.get('c'), '2');
});

test('edge gate: friction report (timeout) recorded without violation + solveMs in audit', async () => {
  const events = [];
  const sink = createChainedAuditSink((e) => events.push(e));
  const g = createFetchGate({ secret: SECRET, difficulty: 2, rateLimit: false, clientIpHeader: 'cf-connecting-ip', adminToken: 'admin-token-0123456789', auditSink: sink });
  const app = g.wrap(() => new Response('ORIGIN'));

  // 1) report timeout on a fresh challenge -> 200 recorded, no violation/failed counter
  const c1 = await app(makeReq('/private'));
  const cfg1 = parseCfg(await c1.text());
  const seed1 = getSetCookies(c1).find((c) => c.startsWith('powgate_seed=')).split(';')[0];
  assert.ok(cfg1.nonce);
  const rep = await app(makeReq('/__powgate/verify', { 'content-type': 'application/json', cookie: seed1 }, { method: 'POST', body: JSON.stringify({ report: 'timeout', ms: 4321 }) }));
  assert.equal(rep.status, 200);
  assert.deepEqual(await rep.json(), { recorded: true });

  // 2) normal solve carries solveMs into the audit event
  const c2 = await app(makeReq('/private'));
  const h2 = await c2.text();
  const cfg2 = parseCfg(h2);
  const seed2Cookies = getSetCookies(c2);
  const seed2 = (seed2Cookies.find((c) => c.startsWith('powgate_seed=')) || getSetCookies(c1).find((c) => c.startsWith('powgate_seed='))).split(';')[0];
  const counter = solve(cfg2.nonce, 2);
  const ok = await app(makeReq('/__powgate/verify', { 'content-type': 'application/json', cookie: seed2 }, { method: 'POST', body: JSON.stringify({ counter, ms: 77 }) }));
  assert.equal(ok.status, 200);

  const stats = await (await app(makeReq('/__powgate/stats', { 'x-powgate-token': 'admin-token-0123456789' }))).json();
  assert.equal(stats.abandoned, 1);
  assert.equal(stats.failed, 0);
  assert.equal(stats.passed, 1);
  await sink.flush();
  assert.ok(events.some((e) => e.type === 'gate.challenge.abandon' && e.reason === 'timeout' && e.ms === 4321));
  assert.ok(events.some((e) => e.type === 'gate.verify' && e.ok === true && e.solveMs === 77));
});
