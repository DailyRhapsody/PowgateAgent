import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  applyOutcome, emptyArmsState, expectedHashes, normalizeAdaptive, normalizeArmsState,
  recommendDifficulty, sampleBeta,
} from '../src/policy.js';

function seeded(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const cfg = () => normalizeAdaptive({ enabled: true, base: 4, min: 4, max: 5, violationsToEscalate: 2, cooldownMs: 3600_000 });

test('config normalization clamps the ladder and keeps base inside [min,max]', () => {
  const c = normalizeAdaptive({ base: 9, min: 1, max: 99, cost: -1, violationsToEscalate: 0 });
  assert.equal(c.base, 6);
  assert.equal(c.max, 6);
  assert.equal(c.min, 2);
  assert.equal(c.cost, 0);
  assert.equal(c.violationsToEscalate, 1);
  assert.equal(expectedHashes(4), 65536);
  assert.equal(expectedHashes(5), 1048576);
});

test('guardrails: pass -> base; violations >= threshold -> max; disabled -> base', () => {
  const c = cfg();
  const s = emptyArmsState(c);
  assert.deepEqual(recommendDifficulty({ hasPass: true, violations: 99 }, s, c, 0, Math.random), { difficulty: 4, reason: 'pass' });
  assert.deepEqual(recommendDifficulty({ hasPass: false, violations: 2 }, s, c, 0, Math.random), { difficulty: 5, reason: 'violations' });
  const off = normalizeAdaptive({ enabled: false, shadow: false, base: 4, min: 4, max: 5 });
  assert.equal(recommendDifficulty({ hasPass: false, violations: 0 }, emptyArmsState(off), off, 0, Math.random).difficulty, 4);
});

test('Thompson: prior favours base; failures only move arms when learnFromFailures is on', () => {
  const c = { ...cfg(), learnFromFailures: true };
  const rng = seeded(7);
  let picks4 = 0;
  for (let i = 0; i < 400; i++) {
    if (recommendDifficulty({ hasPass: false, violations: 0 }, emptyArmsState(c), c, 0, rng).difficulty === 4) picks4++;
  }
  assert.ok(picks4 > 300, `fresh prior should mostly pick 4, got ${picks4}/400`);

  let s = emptyArmsState(c);
  for (let i = 0; i < 30; i++) s = applyOutcome(s, 4, false, c, 1000 * i);
  let picks5 = 0;
  for (let i = 0; i < 400; i++) {
    if (recommendDifficulty({ hasPass: false, violations: 0 }, s, c, 10_000_000, rng).difficulty === 5) picks5++;
  }
  assert.ok(picks5 > 300, `after failures on base, should mostly pick 5, got ${picks5}/400`);

  // default config: failures do not modify arms
  const safe = cfg();
  const before = JSON.stringify(emptyArmsState(safe));
  const after = applyOutcome(emptyArmsState(safe), 4, false, safe, 1000);
  assert.equal(JSON.stringify(after), before);
});

test('cooldown: recent raise blocks bandit elevating again; outcome sets raisedAt', () => {
  const c = cfg();
  const state = { arms: { '4': [0.1, 50], '5': [50, 0.1] }, raisedAt: 900_000 };
  const rng = seeded(1);
  for (let i = 0; i < 20; i++) {
    const rec = recommendDifficulty({ hasPass: false, violations: 0 }, state, c, 1_000_000, rng);
    assert.equal(rec.difficulty, 4);
    assert.equal(rec.reason, 'cooldown');
  }
  assert.equal(recommendDifficulty({ hasPass: false, violations: 0 }, state, c, 900_000 + c.cooldownMs + 1, rng).difficulty, 5);

  let s = emptyArmsState(c);
  s = applyOutcome(s, 5, true, c, 5000);
  assert.equal(s.raisedAt, 5000);
  assert.ok(s.arms['5'][0] > 1);
});

test('normalizeArmsState recovers from garbage', () => {
  const c = cfg();
  assert.deepEqual(normalizeArmsState('not json', c), emptyArmsState(c));
  const parsed = normalizeArmsState('{"arms":{"4":[9,2],"5":["x",1]},"raisedAt":42}', c);
  assert.deepEqual(parsed.arms['4'], [9, 2]);
  assert.deepEqual(parsed.arms['5'], [1, 1]);
  assert.equal(parsed.raisedAt, 42);
  const rng = seeded(3);
  for (let i = 0; i < 100; i++) {
    const v = sampleBeta(1, 1, rng);
    assert.ok(v >= 0 && v <= 1);
  }
});
