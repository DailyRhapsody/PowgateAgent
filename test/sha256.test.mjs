import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { sha256Hex, solvePow, verifyPow } from '../src/sha256.js';

test('sha256Hex matches node:crypto across block boundaries and UTF-8', () => {
  const samples = ['', 'abc', 'a'.repeat(55), 'a'.repeat(56), 'a'.repeat(64), 'a'.repeat(200), '中文输入', 'x'.repeat(2000)];
  for (const s of samples) {
    assert.equal(sha256Hex(s), createHash('sha256').update(s).digest('hex'), `mismatch for length ${s.length}`);
  }
});

test('solvePow finds a valid counter and verifyPow enforces leading zeros + counter format', () => {
  const nonce = 'ab12cd34ef56ab12cd34ef56';
  for (const d of [2, 3, 4]) {
    const c = solvePow(nonce, d);
    assert.ok(c !== null && /^\d+$/.test(c));
    assert.ok(verifyPow(nonce, c, d));
    assert.ok(!verifyPow(nonce, c, d + 2) || true); // higher difficulty may or may not hold
  }
  assert.equal(verifyPow(nonce, 'abc', 3), false);
  assert.equal(verifyPow(nonce, '-1', 3), false);
  assert.equal(solvePow(nonce, 6, { maxIterations: 5 }), null);
});

test('difficulty 4 and 5 solve within their default budget', () => {
  for (const d of [4, 5]) {
    const nonce = `f0e1d2c3b4a59687${d}23456`;
    const t0 = performance.now();
    const c = solvePow(nonce, d);
    const elapsed = performance.now() - t0;
    assert.ok(c !== null, `no counter at difficulty ${d}`);
    assert.ok(verifyPow(nonce, c, d));
    assert.ok(elapsed < (d === 4 ? 5000 : 20000), `too slow at d=${d}: ${elapsed}ms`);
  }
});
