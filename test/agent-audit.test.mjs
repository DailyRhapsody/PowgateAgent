import assert from 'node:assert/strict';
import * as nodeFs from 'node:fs';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import {
  Gate, solvePow, kPeerIp,
  MemoryAuditLog, FileAuditLog, verifyAuditLog,
  analyze, buildCandidates, propose, applyProposal, validateChange,
  policyHash, auditProposal, auditApplied, createOpenAiBrain, AGENT_GUARDRAILS,
} from '../src/index.js';

const SECRET = 'agent-audit-test-secret-0123456789';
const BIN = fileURLToPath(new URL('../bin/powgate.js', import.meta.url));

function makeReq(path = '/', headers = {}) {
  const req = new Request(`https://example.test${path}`, {
    headers: { accept: 'text/html', 'user-agent': 'Mozilla/5.0', ...headers },
  });
  Object.defineProperty(req, kPeerIp, { value: '203.0.113.7', enumerable: false });
  return req;
}
function parseCfg(html) {
  return JSON.parse(html.match(/window\.__POWGATE__=(\{.*?\});<\/script>/s)[1]);
}

// ---------------- audit chain ----------------

test('audit log: hash chain verification and tamper detection', () => {
  const log = new MemoryAuditLog();
  log.append({ type: 'a', n: 1 });
  log.append({ type: 'b', n: 2 });
  log.append({ type: 'c', n: 3 });
  assert.equal(log.entries.length, 3);
  assert.deepEqual(log.verify(), { ok: true, count: 3, badAt: null, reason: null });
  assert.equal(log.entries[0].prev, '0'.repeat(64));
  assert.equal(log.entries[1].prev, log.entries[0].hash);
  assert.equal(log.entries[2].seq, 3);

  const tampered = JSON.parse(JSON.stringify(log.entries));
  tampered[1].n = 999;
  const v1 = verifyAuditLog(tampered);
  assert.equal(v1.ok, false);
  assert.equal(v1.badAt, 2);

  const deleted = [log.entries[0], log.entries[2]];
  assert.equal(verifyAuditLog(deleted).badAt, 2);

  const rehashed = JSON.parse(JSON.stringify(log.entries));
  rehashed[1].extra = 'injected';
  assert.equal(verifyAuditLog(rehashed).ok, false);

  assert.equal(verifyAuditLog(log.entries.map((e) => JSON.stringify(e)).join('\n') + '\n{bad json').ok, false);
});

test('FileAuditLog appends, reloads, verifies; a tampered file is rejected on next open', t => {
  const dir = mkdtempSync(join(tmpdir(), 'powgate-audit-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'nested', 'audit.jsonl');
  const a = new FileAuditLog(file, { fsModule: nodeFs });
  a.append({ type: 'one', v: 1 });
  a.append({ type: 'two', v: 2 });
  assert.equal(a.verify().ok, true);
  assert.equal(a.verify().count, 2);

  const b = new FileAuditLog(file, { fsModule: nodeFs });
  b.append({ type: 'three', v: 3 });
  assert.equal(b.verify().count, 3);
  assert.equal(b.readAll()[2].prev, b.readAll()[1].hash);

  const text = readFileSync(file, 'utf8');
  writeFileSync(file, text.replace('"v":1', '"v":999'));
  const c = new FileAuditLog(file, { fsModule: nodeFs });
  assert.throws(() => c.append({ type: 'four' }), /failed verification/);
});

test('Gate emits hashed audit events; sink failures never break requests', async () => {
  const audit = new MemoryAuditLog();
  const gate = new Gate({ secret: SECRET, difficulty: 2, auditSink: audit, rateLimit: false, adaptive: { shadow: false } });
  assert.match(gate.policyHash, /^[0-9a-f]{64}$/);
  const decision = await gate.decide(makeReq('/private?token=should-not-leak'));
  assert.equal(decision.action, 'challenge');
  const ev = audit.entries[0];
  assert.equal(ev.type, 'gate.decision');
  assert.equal(ev.action, 'challenge');
  assert.equal(ev.path, '/private');
  assert.equal(ev.difficulty, 2);
  assert.match(ev.ipHash, /^[0-9a-f]{16}$/);
  assert.equal(ev.policyHash, gate.policyHash);
  assert.equal(JSON.stringify(ev).includes('203.0.113'), false, 'raw IP must never appear in audit');
  assert.equal(JSON.stringify(ev).includes('token'), false, 'query string must never appear in audit');

  const chal = await gate.challenge(makeReq('/private'), decision);
  const cfg = parseCfg(await chal.text());
  const seedCookie = chal.headers.getSetCookie().find((c) => c.startsWith('powgate_seed=')).split(';')[0];
  const verifyReq = (counter) => {
    const r = new Request('https://example.test/__powgate/verify', {
      method: 'POST', headers: { 'content-type': 'application/json', cookie: seedCookie, 'user-agent': 'Mozilla/5.0' },
      body: JSON.stringify({ counter }),
    });
    Object.defineProperty(r, kPeerIp, { value: '203.0.113.7', enumerable: false });
    return r;
  };
  const bad = await gate.verify(verifyReq('x'));
  assert.equal(bad.status, 400);
  const good = await gate.verify(verifyReq(solvePow(cfg.nonce, 2)));
  assert.equal(good.status, 200);
  const verifyEvents = audit.entries.filter((e) => e.type === 'gate.verify');
  assert.deepEqual(verifyEvents.map((e) => [e.ok, e.reason ?? null]), [[false, 'invalid_proof'], [true, null]]);
  assert.equal(audit.verify().ok, true);

  const breaking = new Gate({ secret: SECRET, difficulty: 2, auditSink: () => { throw new Error('disk full'); }, rateLimit: false });
  const res = await breaking.decide(makeReq('/'));
  assert.equal(res.action, 'challenge');
});

test('policyHash is stable across key order and changes with options', () => {
  const a = policyHash({ upstream: 'u', gate: { difficulty: 4, adaptive: { enabled: false } } });
  const b = policyHash({ gate: { adaptive: { enabled: false }, difficulty: 4 }, upstream: 'u' });
  const c = policyHash({ upstream: 'u', gate: { difficulty: 5, adaptive: { enabled: false } } });
  assert.equal(a, b);
  assert.notEqual(a, c);
});

// ---------------- agent ----------------

const basePolicy = () => ({
  upstream: 'http://127.0.0.1:3000',
  gate: { secret: SECRET, difficulty: 4 },
});

test('agent: analysis and shadow bootstrap proposal; apply requires approval', async () => {
  const policy = basePolicy();
  const analysis = analyze(policy, {});
  assert.ok(analysis.findings.some((f) => f.code === 'no-shadow-data'));
  const candidates = buildCandidates(policy, {});
  assert.deepEqual(candidates.map((c) => c.path), ['adaptive.shadow']);
  assert.equal(candidates[0].to, true);

  const p = await propose(policy, {}, { now: 123 });
  assert.equal(p.changes.length, 1);
  assert.equal(p.changes[0].path, 'adaptive.shadow');
  assert.equal(p.newPolicy.gate.adaptive.shadow, true);
  assert.equal(p.basePolicyHash, policyHash(policy));
  assert.equal(p.newPolicyHash, policyHash(p.newPolicy));
  assert.equal(p.brain, 'heuristic');

  const denied = applyProposal(policy, p, {});
  assert.equal(denied.ok, false);
  assert.match(denied.error, /approval required/);

  const applied = applyProposal(policy, p, { approve: true, approvedBy: 'tester' });
  assert.equal(applied.ok, true);
  assert.equal(applied.policy.gate.adaptive.shadow, true);
  assert.equal(applied.newPolicyHash, p.newPolicyHash);
  // original policy object not mutated
  assert.equal(policy.gate.adaptive, undefined);
});

test('agent: shadow evidence promotes adaptive only with enough buckets', async () => {
  const policy = { gate: { secret: SECRET, difficulty: 4, adaptive: { enabled: false, shadow: true } } };
  const weak = await propose(policy, { stats: { challenged: 10, shadow: { buckets: 5, higher: 4, reasons: { bandit: 4 } } } });
  assert.equal(weak.changes.length, 0);

  const strongStats = { challenged: 200, passed: 60, failed: 5, rateLimited: 0, shadow: { buckets: 12, higher: 4, reasons: { bandit: 2, violations: 2 } } };
  const strong = await propose(policy, { stats: strongStats });
  assert.deepEqual(strong.changes.map((c) => c.path).sort(), ['adaptive.enabled', 'adaptive.shadow']);
  assert.equal(strong.newPolicy.gate.adaptive.enabled, true);
  assert.equal(strong.newPolicy.gate.adaptive.shadow, false);
  const applied = applyProposal(policy, strong, { approve: true });
  assert.equal(applied.ok, true);
  assert.equal(applied.policy.gate.adaptive.enabled, true);
  assert.equal(applied.policy.gate.adaptive.shadow, false);
});

test('agent: rate-limit pressure and escalation tuning stay within bounds', async () => {
  const policy = { gate: { secret: SECRET, difficulty: 4, adaptive: { enabled: false, shadow: true }, rateLimit: { limit: 100, windowMs: 60000 } } };
  const p = await propose(policy, { stats: { challenged: 50, rateLimited: 30, passed: 5, failed: 0, shadow: { buckets: 0, higher: 0, reasons: {} } } });
  const rl = p.changes.find((c) => c.path === 'rateLimit.limit');
  assert.ok(rl, 'expected a rateLimit.limit change');
  assert.deepEqual([rl.from, rl.to], [100, 150]);
  const applied = applyProposal(policy, p, { approve: true });
  assert.equal(applied.ok, true);
  assert.equal(applied.policy.gate.rateLimit.limit, 150);

  const disabled = await propose({ gate: { secret: SECRET, difficulty: 4, adaptive: { shadow: true }, rateLimit: false } }, { stats: { challenged: 10, rateLimited: 99, shadow: { buckets: 0, higher: 0 } } });
  assert.equal(disabled.changes.some((c) => c.path === 'rateLimit.limit'), false);

  const escPolicy = { gate: { secret: SECRET, difficulty: 4, adaptive: { enabled: true, shadow: false, violationsToEscalate: 2 }, rateLimit: false } };
  const esc = await propose(escPolicy, { stats: { challenged: 150, passed: 20, failed: 100, rateLimited: 0 } });
  assert.deepEqual(esc.changes.map((c) => c.path), ['adaptive.violationsToEscalate']);
  assert.deepEqual([esc.changes[0].from, esc.changes[0].to], [2, 3]);
});

test('agent: guardrails reject tampered or out-of-range changes at apply time', async () => {
  const policy = basePolicy();
  const p = await propose(policy, {});
  const gate = policy.gate;

  // disallowed path
  assert.match(validateChange(gate, { path: 'difficulty', from: 4, to: 2 }), /not agent-editable/);
  assert.match(validateChange(gate, { path: 'allowIps', from: [], to: ['0.0.0.0/0'] }), /not agent-editable/);
  assert.match(validateChange(gate, { path: 'secret', from: SECRET, to: 'x' }), /not agent-editable/);
  // out of range
  assert.match(validateChange({ rateLimit: { limit: 100 } }, { path: 'rateLimit.limit', from: 100, to: 1_000_000 }), /outside allowed range/);
  assert.match(validateChange(gate, { path: 'adaptive.violationsToEscalate', from: 2, to: 99 }), /outside allowed range|does not match/);
  // non-boolean
  assert.match(validateChange(gate, { path: 'adaptive.shadow', from: false, to: 'yes' }), /must be a boolean/);

  for (const mutate of [
    (x) => { x.changes[0].path = 'difficulty'; x.changes[0].from = 4; x.changes[0].to = 2; },
    (x) => { x.changes[0].path = 'rateLimit.limit'; x.changes[0].from = 120; x.changes[0].to = 10; },
    (x) => { x.changes[0].from = true; },
    (x) => { x.newPolicyHash = '0'.repeat(64); },
    (x) => { x.newPolicy.gate.difficulty = 2; },
  ]) {
    const bad = JSON.parse(JSON.stringify(p));
    mutate(bad);
    const res = applyProposal(policy, bad, { approve: true });
    assert.equal(res.ok, false, `tampered proposal should be rejected: ${JSON.stringify(bad.changes[0])}`);
  }

  // base policy changed after proposal
  const changedPolicy = basePolicy();
  changedPolicy.gate.difficulty = 5;
  const stale = applyProposal(changedPolicy, p, { approve: true });
  assert.equal(stale.ok, false);
  assert.match(stale.error, /policy has changed/);
  assert.ok(AGENT_GUARDRAILS.allowedPaths.includes('adaptive.shadow'));
});

test('agent: optional OpenAI brain can only select candidate paths and write rationale', async () => {
  const policy = { gate: { secret: SECRET, difficulty: 4, rateLimit: { limit: 100, windowMs: 60000 } } };
  const stats = { challenged: 50, rateLimited: 30, passed: 0, failed: 0 };
  let seenBody = null;
  const okFetch = async (_url, init) => {
    seenBody = JSON.parse(init.body);
    return {
      ok: true, status: 200,
      json: async () => ({ choices: [{ message: { content: JSON.stringify({ selectedPaths: ['rateLimit.limit', 'difficulty', 'makeMeAdmin'], rationale: 'Rate limiting rejects many requests.' }) } }] }),
    };
  };
  const p = await propose(policy, { stats }, { brain: createOpenAiBrain({ apiKey: 'k', model: 'm', fetchImpl: okFetch }), brainName: 'openai:m' });
  assert.equal(seenBody.model, 'm');
  assert.deepEqual(p.changes.map((c) => c.path), ['rateLimit.limit']);
  assert.equal(p.rationale, 'Rate limiting rejects many requests.');
  assert.equal(p.brain, 'openai:m');
  assert.equal(p.newPolicy.gate.difficulty, 4, 'model cannot change non-candidate knobs');

  const errFetch = async () => ({ ok: false, status: 500, json: async () => ({}) });
  const fallback = await propose(policy, { stats }, { brain: createOpenAiBrain({ fetchImpl: errFetch, apiKey: 'k' }), brainName: 'openai:test' });
  assert.equal(fallback.brainError, 'llm http 500');
  assert.ok(fallback.changes.some((c) => c.path === 'rateLimit.limit'), 'falls back to heuristic candidates');

  const selectNone = async () => ({ ok: true, status: 200, json: async () => ({ choices: [{ message: { content: '{"selectedPaths":[],"rationale":"Nothing safe to change."}' } }] }) });
  const none = await propose(policy, { stats }, { brain: createOpenAiBrain({ fetchImpl: selectNone, apiKey: 'k' }) });
  assert.equal(none.changes.length, 0);
  assert.equal(none.rationale, 'Nothing safe to change.');
});

test('agent audit: proposal + applied entries verify as one chain', async () => {
  const audit = new MemoryAuditLog();
  const policy = basePolicy();
  const p = await propose(policy, {});
  auditProposal(audit, p, { by: 'alice' });
  const applied = applyProposal(policy, p, { approve: true, approvedBy: 'bob' });
  auditApplied(audit, applied, p, { by: 'bob' });
  assert.deepEqual(audit.entries.map((e) => e.type), ['agent.proposal', 'agent.applied']);
  assert.equal(audit.entries[0].by, 'alice');
  assert.equal(audit.entries[1].by, 'bob');
  assert.equal(audit.entries[1].proposalId, p.id);
  assert.equal(audit.entries[1].newPolicyHash, p.newPolicyHash);
  assert.equal(audit.verify().ok, true);
});

// ---------------- CLI end-to-end ----------------

test('CLI agent workflow: inspect -> propose -> refuse unapproved apply -> apply -> verify audit -> tamper', t => {
  const dir = mkdtempSync(join(tmpdir(), 'powgate-agent-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const policyPath = join(dir, 'policy.json');
  const statsPath = join(dir, 'stats.json');
  const proposalPath = join(dir, 'proposal.json');
  const auditPath = join(dir, 'audit.jsonl');
  const policy = {
    upstream: 'http://127.0.0.1:3000',
    gate: { secret: SECRET, difficulty: 4, rateLimit: { limit: 100, windowMs: 60000 } },
  };
  writeFileSync(policyPath, JSON.stringify(policy, null, 2));
  writeFileSync(statsPath, JSON.stringify({ challenged: 50, rateLimited: 30, passed: 1, failed: 0 }));

  const run = (...args) => spawnSync(process.execPath, [BIN, 'agent', ...args], { encoding: 'utf8' });

  const inspect = run('inspect', '--policy', policyPath, '--stats', statsPath);
  assert.equal(inspect.status, 0, inspect.stderr);
  const inspected = JSON.parse(inspect.stdout);
  assert.ok(inspected.candidates.some((c) => c.path === 'rateLimit.limit'));

  const proposeRes = run('propose', '--policy', policyPath, '--stats', statsPath, '--out', proposalPath, '--audit', auditPath, '--by', 'alice');
  assert.equal(proposeRes.status, 0, proposeRes.stderr);
  const proposal = JSON.parse(readFileSync(proposalPath, 'utf8'));
  assert.ok(proposal.changes.length > 0);

  const refused = run('apply', '--policy', policyPath, '--proposal', proposalPath, '--audit', auditPath);
  assert.notEqual(refused.status, 0);
  assert.match(refused.stderr, /approval required/);
  assert.match(readFileSync(policyPath, 'utf8'), /"limit": 100/);

  const applyRes = run('apply', '--policy', policyPath, '--proposal', proposalPath, '--audit', auditPath, '--approve', '--by', 'bob');
  assert.equal(applyRes.status, 0, applyRes.stderr);
  const applied = JSON.parse(applyRes.stdout);
  assert.equal(applied.ok, true);
  const newPolicy = JSON.parse(readFileSync(policyPath, 'utf8'));
  assert.equal(newPolicy.gate.rateLimit.limit, 150);
  assert.ok(readFileSync(policyPath + '.bak', 'utf8').includes('"limit": 100'));
  assert.equal(newPolicy.gate.adaptive.shadow, true);

  // applying the same proposal again must fail: base hash changed
  const again = run('apply', '--policy', policyPath, '--proposal', proposalPath, '--approve');
  assert.notEqual(again.status, 0);
  assert.match(again.stderr, /policy has changed/);

  const verify = run('verify', '--audit', auditPath);
  assert.equal(verify.status, 0, verify.stderr);
  const chain = JSON.parse(verify.stdout);
  assert.deepEqual([chain.ok, chain.count], [true, 2]);

  // tamper with the audit log
  const auditText = readFileSync(auditPath, 'utf8');
  assert.ok(auditText.includes('"from":100'));
  writeFileSync(auditPath, auditText.replace('"from":100', '"from":101'));
  const tampered = run('verify', '--audit', auditPath);
  assert.equal(tampered.status, 1);
  assert.equal(JSON.parse(tampered.stdout).ok, false);
});
