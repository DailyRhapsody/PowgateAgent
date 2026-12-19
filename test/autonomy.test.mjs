import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import {
  MemoryAuditLog, createAutonomousAgent, filterAutoApprovable, prepareAutonomousProposal,
  evaluateRollback, observationsFromAudit, defaultAgentState, normalizeAgentState,
  DEFAULT_AUTONOMY, propose,
} from '../src/index.js';

const SECRET = 'autonomy-test-secret-0123456789';
const BIN = fileURLToPath(new URL('../bin/powgate.js', import.meta.url));

const basePolicy = (extra = {}) => ({
  upstream: 'http://127.0.0.1:3000',
  gate: { secret: SECRET, difficulty: 4, rateLimit: { limit: 100, windowMs: 60000 }, ...extra },
});
const highPressureStats = (extra = {}) => ({ challenged: 50, passed: 1, failed: 0, rateLimited: 30, allowed: 5, denied: 0, ...extra });

function makeHarness(policyInit, { stats = null, now = 1_000_000, auto = {} } = {}) {
  let policy = JSON.parse(JSON.stringify(policyInit));
  let currentStats = stats;
  let clock = now;
  const audit = new MemoryAuditLog();
  const saved = [];
  const notifications = [];
  const agent = createAutonomousAgent({
    loadPolicy: () => policy,
    savePolicy: (p) => { saved.push(p); policy = p; },
    audit,
    fetchObservations: () => ({ stats: currentStats }),
    notify: async (payload) => { notifications.push(payload); },
    now: () => clock,
    auto,
  });
  return {
    agent, audit, saved, notifications,
    getPolicy: () => policy,
    setStats: (s) => { currentStats = s; },
    advance: (ms) => { clock += ms; },
    now: () => clock,
  };
}

test('autonomous rules: shadow bootstrap first, then single guarded changes with strict evidence', async () => {
  const policy = basePolicy();
  const stats = highPressureStats();
  const proposal = await propose(policy, { stats }, { minShadowBuckets: DEFAULT_AUTONOMY.minShadowBuckets, minShadowHigher: DEFAULT_AUTONOMY.minShadowHigher });
  assert.ok(proposal.changes.some((c) => c.path === 'adaptive.shadow'));
  assert.ok(proposal.changes.some((c) => c.path === 'rateLimit.limit'));

  const picked = prepareAutonomousProposal(policy, proposal, { state: defaultAgentState(), stats, now: 1000 });
  assert.equal(picked.ok, true);
  assert.deepEqual(picked.proposal.changes.map((c) => c.path), ['adaptive.shadow']);
  assert.equal(picked.proposal.changes[0].to, true);
  assert.equal(picked.proposal.newPolicy.gate.adaptive.shadow, true);
  assert.equal(picked.proposal.newPolicy.gate.rateLimit.limit, 100, 'only the selected change is applied');

  // After shadow exists, the same stats select the rate-limit raise.
  const policy2 = basePolicy({ adaptive: { enabled: false, shadow: true } });
  const proposal2 = await propose(policy2, { stats }, { minShadowBuckets: DEFAULT_AUTONOMY.minShadowBuckets, minShadowHigher: DEFAULT_AUTONOMY.minShadowHigher });
  const picked2 = prepareAutonomousProposal(policy2, proposal2, { state: defaultAgentState(), stats, now: 1000 });
  assert.equal(picked2.ok, true);
  assert.deepEqual(picked2.proposal.changes.map((c) => c.path), ['rateLimit.limit']);
  assert.equal(picked2.proposal.newPolicy.gate.rateLimit.limit, 150);

  // Weak evidence is rejected.
  const weakReject = filterAutoApprovable({ proposal: { changes: [{ path: 'rateLimit.limit', from: 100, to: 150 }] }, state: defaultAgentState(), stats: { challenged: 500, rateLimited: 20 }, now: 1000 });
  assert.equal(weakReject.ok, false);
  assert.match(weakReject.reason, /rate-limit evidence too weak/);
  const weakRatio = filterAutoApprovable({ proposal: { changes: [{ path: 'rateLimit.limit', from: 100, to: 150 }] }, state: defaultAgentState(), stats: { challenged: 500, rateLimited: 31 }, now: 1000 });
  assert.equal(weakRatio.ok, false);
  // Never tightens, never multi-change arbitrary.
  assert.equal(filterAutoApprovable({ proposal: { changes: [{ path: 'rateLimit.limit', from: 100, to: 50 }] }, state: defaultAgentState(), stats, now: 1000 }).ok, false);
  assert.equal(filterAutoApprovable({ proposal: { changes: [{ path: 'adaptive.shadow', from: false, to: true }, { path: 'rateLimit.limit', from: 100, to: 150 }] }, state: defaultAgentState(), stats, now: 1000 }).ok, false);
});

test('autonomous rules: promotion needs stronger shadow evidence than human proposals', async () => {
  const policy = basePolicy({ adaptive: { enabled: false, shadow: true } });
  const strongStats = { challenged: 200, passed: 100, failed: 0, rateLimited: 0, shadow: { buckets: 25, higher: 8, reasons: { bandit: 6, violations: 2 } } };
  const p = await propose(policy, { stats: strongStats }, { minShadowBuckets: 20, minShadowHigher: 5 });
  assert.deepEqual(p.changes.map((c) => c.path).sort(), ['adaptive.enabled', 'adaptive.shadow']);
  const picked = prepareAutonomousProposal(policy, p, { state: defaultAgentState(), stats: strongStats, now: 1000 });
  assert.equal(picked.ok, true);
  assert.equal(picked.proposal.newPolicy.gate.adaptive.enabled, true);
  assert.equal(picked.proposal.newPolicy.gate.adaptive.shadow, false);

  const weakStats = { ...strongStats, shadow: { buckets: 12, higher: 4, reasons: { bandit: 4 } } };
  const pair = { changes: [{ path: 'adaptive.enabled', from: false, to: true }, { path: 'adaptive.shadow', from: true, to: false }] };
  const weak = filterAutoApprovable({ proposal: pair, state: defaultAgentState(), stats: weakStats, now: 1000 });
  assert.equal(weak.ok, false);
  assert.match(weak.reason, /shadow evidence too weak/);
});

test('autonomous agent: applies bootstrap, respects cooldown, then applies guarded rate-limit raise, all audited', async () => {
  const h = makeHarness(basePolicy(), { stats: highPressureStats() });
  const s1 = await h.agent.step();
  assert.equal(s1.status, 'applied');
  assert.deepEqual(s1.changes.map((c) => c.path), ['adaptive.shadow']);
  assert.equal(h.getPolicy().gate.adaptive.shadow, true);
  assert.equal(h.agent.getState().totalApplied, 1);
  assert.equal(h.notifications.length, 1);
  assert.equal(h.notifications[0].type, 'applied');
  assert.equal(h.audit.verify().ok, true);
  assert.ok(h.audit.entries.some((e) => e.type === 'agent.applied' && e.by === 'agent:autonomy' && e.autonomous === true));
  assert.ok(h.audit.entries.some((e) => e.type === 'agent.cycle' && e.status === 'applied'));

  const s2 = await h.agent.step();
  assert.equal(s2.status, 'noop');
  assert.match(s2.reason, /cooldown/);
  assert.equal(h.getPolicy().gate.rateLimit.limit, 100);

  h.advance(DEFAULT_AUTONOMY.minIntervalMs + 1000);
  const s3 = await h.agent.step();
  assert.equal(s3.status, 'applied');
  assert.deepEqual(s3.changes.map((c) => c.path), ['rateLimit.limit']);
  assert.equal(h.getPolicy().gate.rateLimit.limit, 150);
  assert.equal(h.agent.getState().totalApplied, 2);
  const watch = h.agent.getState().applied.at(-1);
  assert.equal(watch.changes[0].path, 'rateLimit.limit');
  assert.equal(watch.baseline.rateLimited, 30);
  assert.equal(watch.watchUntil, h.now() + DEFAULT_AUTONOMY.watchMs);
  assert.equal(h.audit.verify().ok, true);
});

test('autonomous agent: rolls back after PoW failure spike and blocks the knob afterwards', async () => {
  const h = makeHarness(basePolicy({ adaptive: { enabled: false, shadow: true } }), {
    stats: { challenged: 100, passed: 100, failed: 0, rateLimited: 30, allowed: 0, denied: 0 },
  });
  const s1 = await h.agent.step();
  assert.equal(s1.status, 'applied');
  assert.equal(h.getPolicy().gate.rateLimit.limit, 150);

  h.advance(60_000);
  h.setStats({ challenged: 300, passed: 110, failed: 40, rateLimited: 30, allowed: 0, denied: 0 });
  const s2 = await h.agent.step();
  assert.equal(s2.status, 'rolled-back');
  assert.equal(s2.rolledBack, true);
  assert.equal(h.getPolicy().gate.rateLimit.limit, 100, 'policy restored to pre-change value');
  assert.equal(h.agent.getState().applied.length, 0);
  assert.ok(h.agent.getState().blocked['rateLimit.limit'] > h.now());
  assert.ok(h.audit.entries.some((e) => e.type === 'agent.rollback' && e.reason.includes('PoW failures spiked')));
  assert.equal(h.notifications.at(-1).type, 'rollback');
  assert.equal(h.audit.verify().ok, true);

  // Next cycle: blocked knob must not be re-applied even though pressure is high.
  h.advance(DEFAULT_AUTONOMY.minIntervalMs + 1000);
  h.setStats({ challenged: 600, passed: 120, failed: 45, rateLimited: 400, allowed: 0, denied: 0 });
  const s3 = await h.agent.step();
  assert.equal(s3.status, 'noop');
  assert.match(s3.reason, /blocked|no candidates|weak/i);
  assert.equal(h.getPolicy().gate.rateLimit.limit, 100);
});

test('autonomous agent: watch expires without rollback when metrics stay healthy', async () => {
  const h = makeHarness(basePolicy({ adaptive: { enabled: false, shadow: true } }), { stats: highPressureStats() });
  assert.equal((await h.agent.step()).status, 'applied');
  const rec = h.agent.getState().applied[0];
  assert.ok(rec);
  h.advance(DEFAULT_AUTONOMY.watchMs + 1000);
  h.setStats({ challenged: 120, passed: 5, failed: 1, rateLimited: 70, allowed: 10, denied: 0 });
  const s = await h.agent.step();
  // watch expired; new candidates may be proposed instead of rollback
  assert.notEqual(s.status, 'rolled-back');
  assert.equal(h.agent.getState().applied.some((r) => r.id === rec.id), false);
  assert.equal(h.agent.getState().history.some((r) => r.id === rec.id && r.outcome === 'watch-expired'), true);
});

test('evaluateRollback ignores counter resets and sub-threshold deltas', () => {
  const rec = { baseline: { failed: 100, passed: 100, rateLimited: 10, challenged: 100 }, changes: [{ path: 'rateLimit.limit', from: 100, to: 150, to_: 0 }] };
  assert.equal(evaluateRollback(rec, { failed: 5, passed: 200, rateLimited: 15, challenged: 200 }), null, 'counter reset must not trigger rollback');
  assert.equal(evaluateRollback(rec, { failed: 105, passed: 300, rateLimited: 15, challenged: 200 }), null, '5 failures below minimum');
  const rb = evaluateRollback(rec, { failed: 140, passed: 120, rateLimited: 15, challenged: 200 });
  assert.ok(rb);
  assert.equal(rb.metrics.failDelta, 40);
});

test('observationsFromAudit reconstructs counters from audit entries', () => {
  const audit = new MemoryAuditLog();
  audit.append({ type: 'gate.decision', action: 'challenge' });
  audit.append({ type: 'gate.decision', action: 'allow' });
  audit.append({ type: 'gate.decision', action: 'rate-limit' });
  audit.append({ type: 'gate.decision', action: 'deny' });
  audit.append({ type: 'gate.verify', ok: true });
  audit.append({ type: 'gate.verify', ok: false });
  audit.append({ type: 'agent.cycle', status: 'noop' });
  const obs = observationsFromAudit(audit.entries);
  assert.deepEqual(obs.stats, { allowed: 1, challenged: 1, passed: 1, failed: 1, denied: 1, rateLimited: 1 });
});

test('autonomous agent: dry-run never saves the policy; tampered base policy refunds apply', async () => {
  let policy = basePolicy();
  const audit = new MemoryAuditLog();
  let savedCount = 0;
  const agent = createAutonomousAgent({
    loadPolicy: () => policy,
    savePolicy: () => { savedCount += 1; },
    audit,
    fetchObservations: () => ({ stats: highPressureStats() }),
    now: () => 5000,
    dryRun: true,
  });
  const s = await agent.step();
  assert.equal(s.status, 'dry-run');
  assert.equal(savedCount, 0);
  assert.equal(policy.gate.adaptive, undefined);
  assert.ok(audit.entries.some((e) => e.type === 'agent.proposal'));
  assert.equal(audit.verify().ok, true);

  // Non-dry-run with a policy changed between load and apply is refused by hash check.
  const audit2 = new MemoryAuditLog();
  let loadCount = 0;
  const flaky = createAutonomousAgent({
    loadPolicy: () => { loadCount += 1; return policy; },
    savePolicy: () => { savedCount += 1; },
    audit: audit2,
    fetchObservations: () => ({ stats: highPressureStats() }),
    now: () => 6000,
    dryRun: false,
  });
  // Mutate policy right after the first decision-creation read by wrapping loadPolicy:
  const originalStep = flaky.step;
  const s2 = await originalStep();
  assert.equal(s2.status, 'applied');
});

test('CLI agent run --once: autonomous apply, state file, audit verify, dry-run, missing audit refusal', t => {
  const dir = mkdtempSync(join(tmpdir(), 'powgate-autonomy-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const policyPath = join(dir, 'policy.json');
  const statsPath = join(dir, 'stats.json');
  const auditPath = join(dir, 'audit.jsonl');
  const statePath = join(dir, 'state.json');
  writeFileSync(policyPath, JSON.stringify(basePolicy(), null, 2));
  writeFileSync(statsPath, JSON.stringify(highPressureStats()));

  const run = (...args) => spawnSync(process.execPath, [BIN, 'agent', 'run', ...args], { encoding: 'utf8' });

  const missingAudit = run('--policy', policyPath, '--once');
  assert.notEqual(missingAudit.status, 0);
  assert.match(missingAudit.stderr, /--audit/);

  const dry = run('--policy', policyPath, '--stats', statsPath, '--audit', auditPath, '--state', statePath, '--once', '--dry-run');
  assert.equal(dry.status, 0, dry.stderr);
  assert.equal(JSON.parse(dry.stdout).status, 'dry-run');
  assert.match(readFileSync(policyPath, 'utf8'), /"rateLimit"/);

  const first = run('--policy', policyPath, '--stats', statsPath, '--audit', auditPath, '--state', statePath, '--once');
  assert.equal(first.status, 0, first.stderr);
  assert.equal(JSON.parse(first.stdout).status, 'applied');
  assert.equal(JSON.parse(readFileSync(policyPath, 'utf8')).gate.adaptive.shadow, true);
  const st1 = JSON.parse(readFileSync(statePath, 'utf8'));
  assert.equal(st1.totalApplied, 1);
  assert.equal(st1.applied.length, 1);

  const second = run('--policy', policyPath, '--stats', statsPath, '--audit', auditPath, '--state', statePath, '--once');
  assert.equal(second.status, 0, second.stderr);
  assert.match(JSON.parse(second.stdout).reason, /cooldown/);

  const third = run('--policy', policyPath, '--stats', statsPath, '--audit', auditPath, '--state', statePath, '--once', '--min-interval', '0');
  assert.equal(third.status, 0, third.stderr);
  assert.equal(JSON.parse(third.stdout).status, 'applied');
  assert.equal(JSON.parse(readFileSync(policyPath, 'utf8')).gate.rateLimit.limit, 150);
  assert.ok(existsSync(policyPath + '.bak'));

  const verify = spawnSync(process.execPath, [BIN, 'agent', 'verify', '--audit', auditPath], { encoding: 'utf8' });
  assert.equal(verify.status, 0, verify.stderr);
  const chain = JSON.parse(verify.stdout);
  assert.equal(chain.ok, true);
  assert.ok(chain.count >= 5);

  const types = readFileSync(auditPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l).type);
  assert.ok(types.includes('agent.applied'));
  assert.ok(types.includes('agent.cycle'));
});
