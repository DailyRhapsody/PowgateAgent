import assert from 'node:assert/strict';
import { test } from 'node:test';
import { RedisStore } from '../src/store.js';
import { applyOutcome, emptyArmsState, normalizeAdaptive } from '../src/policy.js';

function fakeFetch(handler) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const cmd = JSON.parse(init.body);
    calls.push({ url, init, cmd });
    const result = handler(cmd);
    return { ok: true, status: 200, json: async () => ({ result }) };
  };
  return { calls, fetchImpl };
}

test('RedisStore speaks Upstash REST: auth header, GET/SET NX EX, EVAL incr', async () => {
  const { calls, fetchImpl } = fakeFetch((cmd) => {
    if (cmd[0] === 'GET') return '42';
    if (cmd[0] === 'SET') return 'OK';
    if (cmd[0] === 'EVAL' && cmd[1].includes("INCR")) return 3;
    return null;
  });
  const store = new RedisStore({ url: 'https://redis.test', token: 'secret-token', fetchImpl });
  assert.equal(await store.get('k'), '42');
  assert.equal(calls[0].cmd[0], 'GET');
  assert.equal(calls[0].cmd[1], 'powgate:k');
  assert.equal(calls[0].init.headers.Authorization, 'Bearer secret-token');

  assert.equal(await store.set('k', 'v', { nx: true, ex: 60 }), 'OK');
  assert.deepEqual(calls[1].cmd, ['SET', 'powgate:k', 'v', 'NX', 'EX', '60']);

  assert.equal(await store.incr('rl:x', 60), 3);
  assert.equal(calls[2].cmd[0], 'EVAL');
  assert.deepEqual(calls[2].cmd.slice(2), [1, 'powgate:rl:x', '60']);

  assert.equal(await store.get('missing'), '42');
});

test('RedisStore.applyOutcome uses the atomic Lua path for single-arm success updates', async () => {
  const cfg = normalizeAdaptive({ enabled: true, base: 4, min: 4, max: 5, cost: 0.2 });
  const base = emptyArmsState(cfg);
  const { calls, fetchImpl } = fakeFetch((cmd) => {
    if (cmd[0] === 'GET') return JSON.stringify(base);
    if (cmd[0] === 'EVAL') return JSON.stringify({ arms: { 4: [7, 1], 5: [1, 1] }, raisedAt: 0 });
    if (cmd[0] === 'SET') return 'OK';
    return null;
  });
  const store = new RedisStore({ url: 'https://redis.test', token: 't', fetchImpl });
  const out = await store.applyOutcome('arms:b1', {
    baseArms: base,
    ttlSeconds: 3600,
    apply: (s) => applyOutcome(s, 4, true, cfg, 1234),
  });
  assert.deepEqual(out, { arms: { 4: [7, 1], 5: [1, 1] }, raisedAt: 0 });
  const evalCall = calls.find((c) => c.cmd[0] === 'EVAL');
  assert.ok(evalCall && evalCall.cmd[1].includes("redis.call('SET'"));
  assert.equal(evalCall.cmd[3], 'powgate:arms:b1');
  assert.deepEqual(evalCall.cmd.slice(4, 9), ['4', '1', '0', '0', '3600']);
  assert.match(evalCall.cmd[9], /"arms":\{"4":\[6,1\],"5":\[1,1\]\}/);
});

test('RedisStore.applyOutcome falls back to SET when nothing changes (failure not learned)', async () => {
  const cfg = normalizeAdaptive({ enabled: true, base: 4, min: 4, max: 5, learnFromFailures: false });
  const base = emptyArmsState(cfg);
  const { calls, fetchImpl } = fakeFetch((cmd) => {
    if (cmd[0] === 'GET') return JSON.stringify(base);
    if (cmd[0] === 'SET') return 'OK';
    return null;
  });
  const store = new RedisStore({ url: 'https://redis.test', token: 't', fetchImpl });
  await store.applyOutcome('arms:b1', {
    baseArms: base,
    ttlSeconds: 3600,
    apply: (s) => applyOutcome(s, 4, false, cfg, 1234),
  });
  assert.ok(calls.some((c) => c.cmd[0] === 'SET'));
  assert.ok(!calls.some((c) => c.cmd[0] === 'EVAL'));
});

test('RedisStore surfaces HTTP and command errors', async () => {
  const store = new RedisStore({
    url: 'https://redis.test', token: 't',
    fetchImpl: async () => ({ ok: false, status: 503, json: async () => ({}) }),
  });
  await assert.rejects(() => store.get('k'), /redis http 503/);
  const store2 = new RedisStore({
    url: 'https://redis.test', token: 't',
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ error: 'ERR bad' }) }),
  });
  await assert.rejects(() => store2.get('k'), /ERR bad/);
  assert.throws(() => new RedisStore({ url: '', token: '' }), /requires url and token/);
});
