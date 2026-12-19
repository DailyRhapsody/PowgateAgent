/**
 * Autonomous control-plane loop: observe -> propose -> auto-approve (strict rules)
 * -> apply -> watch -> rollback on degradation. Still bounded by the same
 * whitelist/bounds in agent.js; never touches the request path; every step is
 * written to the hash-chained audit log.
 *
 * The agent object is dependency-injected (load/save policy, fetch stats, audit,
 * notify, clock, state) so it can run in Node (CLI `powgate agent run`) and in
 * tests without touching the filesystem.
 */

import { applyProposal, policyHash, propose, auditProposal, auditApplied, heuristicBrain } from './agent.js';
import { canonicalJson } from './audit.js';

export const DEFAULT_AUTONOMY = Object.freeze({
  /** Minimum time between two autonomous auto-applies (prevents flapping). */
  minIntervalMs: 30 * 60_000,
  /** Promotion to adaptive.enabled needs at least this much shadow evidence. */
  minShadowBuckets: 20,
  minShadowHigher: 5,
  /** Rate-limit raise needs at least this many rejections and this share of gated requests. */
  rateLimitMinRejects: 30,
  rateLimitMinPressure: 0.10,
  /** Escalation tuning needs at least this many failures and this failure share. */
  failureMinCount: 100,
  failureMinRatio: 0.20,
  /** After apply, watch for this long and roll back if PoW failures spike. */
  watchMs: 60 * 60_000,
  rollbackMinFailed: 20,
  rollbackFailRatio: 0.25,
  /** After a rollback, do not auto-touch that knob for this long. */
  rollbackBlockMs: 6 * 60 * 60_000,
  /** Paths the autonomous loop is allowed to auto-apply. */
  allowedPaths: Object.freeze(['adaptive.shadow', 'adaptive.enabled', 'rateLimit.limit', 'adaptive.violationsToEscalate']),
});

export function normalizeAutonomy(input = {}) {
  const cfg = { ...DEFAULT_AUTONOMY, ...input };
  for (const k of ['minIntervalMs', 'minShadowBuckets', 'minShadowHigher', 'rateLimitMinRejects', 'failureMinCount', 'failureMinRatio', 'rateLimitMinPressure', 'failureMinCount', 'watchMs', 'rollbackMinFailed', 'rollbackFailRatio', 'rollbackBlockMs']) {
    if (typeof cfg[k] !== 'number' || !Number.isFinite(cfg[k])) cfg[k] = DEFAULT_AUTONOMY[k];
  }
  cfg.allowedPaths = Array.isArray(cfg.allowedPaths) ? cfg.allowedPaths : [...DEFAULT_AUTONOMY.allowedPaths];
  return cfg;
}

export function defaultAgentState() {
  return {
    version: 1,
    lastCycleAt: 0,
    lastAppliedAt: 0,
    totalCycles: 0,
    totalApplied: 0,
    applied: [], // records under watch for rollback
    blocked: {}, // path -> until ms (after rollback)
    history: [], // applied / rolled back / expired records
  };
}

export function normalizeAgentState(raw) {
  const base = defaultAgentState();
  if (!raw || typeof raw !== 'object') return base;
  return {
    version: 1,
    lastCycleAt: Number(raw.lastCycleAt) || 0,
    lastAppliedAt: Number(raw.lastAppliedAt) || 0,
    totalCycles: Number(raw.totalCycles) || 0,
    totalApplied: Number(raw.totalApplied) || 0,
    applied: Array.isArray(raw.applied) ? raw.applied.filter((r) => r && Array.isArray(r.changes)) : [],
    blocked: raw.blocked && typeof raw.blocked === 'object' ? { ...raw.blocked } : {},
    history: Array.isArray(raw.history) ? raw.history.slice(-200) : [],
  };
}

export function snapshotStats(stats) {
  if (!stats || typeof stats !== 'object') return null;
  const n = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
  return {
    challenged: n(stats.challenged),
    passed: n(stats.passed),
    failed: n(stats.failed),
    rateLimited: n(stats.rateLimited),
    allowed: n(stats.allowed),
    denied: n(stats.denied),
  };
}

/** Derive stats counters from an audit log when no /stats endpoint is reachable. */
export function observationsFromAudit(entries) {
  const stats = { allowed: 0, challenged: 0, passed: 0, failed: 0, denied: 0, rateLimited: 0 };
  for (const e of entries || []) {
    if (e.type === 'gate.decision') {
      if (e.action === 'challenge') stats.challenged += 1;
      else if (e.action === 'allow') stats.allowed += 1;
      else if (e.action === 'deny') stats.denied += 1;
      else if (e.action === 'rate-limit') stats.rateLimited += 1;
    } else if (e.type === 'gate.verify') {
      if (e.ok) stats.passed += 1;
      else stats.failed += 1;
    }
  }
  return { stats };
}

function cooldownReason(state, now, cfg) {
  if (state?.lastAppliedAt && now - state.lastAppliedAt < cfg.minIntervalMs) {
    return `cooldown (${Math.ceil((cfg.minIntervalMs - (now - state.lastAppliedAt)) / 1000)}s remaining)`;
  }
  return null;
}

function setNested(obj, path, value) {
  const parts = path.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    if (typeof cur[parts[i]] !== 'object' || cur[parts[i]] === null) cur[parts[i]] = {};
    cur = cur[parts[i]];
  }
  cur[parts[parts.length - 1]] = value;
}

/**
 * Validate an exact set of changes (single knob or the promotion pair) against the
 * autonomous rules. Returns { ok, reason }.
 */
export function filterAutoApprovable({ proposal, state = defaultAgentState(), stats = null, now = Date.now(), auto = DEFAULT_AUTONOMY }) {
  const cfg = normalizeAutonomy(auto);
  const changes = Array.isArray(proposal?.changes) ? proposal.changes : [];
  if (!changes.length) return { ok: false, reason: 'no-candidates' };
  const cd = cooldownReason(state, now, cfg);
  if (cd) return { ok: false, reason: cd };
  for (const c of changes) {
    if (!cfg.allowedPaths.includes(c.path)) return { ok: false, reason: `path ${c.path} is not auto-applicable` };
    if (Number.isFinite(state.blocked?.[c.path]) && state.blocked[c.path] > now) {
      return { ok: false, reason: `path ${c.path} is blocked after a rollback until ${new Date(state.blocked[c.path]).toISOString()}` };
    }
  }

  const paths = changes.map((c) => c.path).sort();
  const isShadowBootstrap = paths.length === 1 && paths[0] === 'adaptive.shadow' && changes[0].to === true;
  const isPromotion = paths.length === 2 && paths[0] === 'adaptive.enabled' && paths[1] === 'adaptive.shadow'
    && changes.find((c) => c.path === 'adaptive.enabled')?.to === true
    && changes.find((c) => c.path === 'adaptive.shadow')?.to === false;

  if (isShadowBootstrap) return { ok: true, reason: 'observe-only bootstrap' };

  if (isPromotion) {
    const shadow = stats?.shadow || {};
    const buckets = Number(shadow.buckets) || 0;
    const higher = Number(shadow.higher) || 0;
    if (buckets < cfg.minShadowBuckets || higher < cfg.minShadowHigher) {
      return { ok: false, reason: `shadow evidence too weak for autonomous promotion (buckets=${buckets}<${cfg.minShadowBuckets} or higher=${higher}<${cfg.minShadowHigher})` };
    }
    return { ok: true, reason: `promotion supported by shadow evidence (${higher}/${buckets})` };
  }

  if (paths.length !== 1) return { ok: false, reason: 'autonomous mode only applies a single knob change or the shadow->adaptive promotion pair' };

  const c = changes[0];
  if (c.path === 'rateLimit.limit') {
    if (c.to < c.from) return { ok: false, reason: 'autonomous mode never tightens the public rate limit' };
    const rejected = Number(stats?.rateLimited) || 0;
    const challenged = Number(stats?.challenged) || 0;
    const total = rejected + challenged;
    const pressure = total > 0 ? rejected / total : 0;
    if (rejected < cfg.rateLimitMinRejects || pressure < cfg.rateLimitMinPressure) {
      return { ok: false, reason: `rate-limit evidence too weak (rejected=${rejected}, pressure=${(pressure * 100).toFixed(1)}%)` };
    }
    return { ok: true, reason: `rate-limit pressure ${(pressure * 100).toFixed(1)}% over ${rejected} rejections` };
  }
  if (c.path === 'adaptive.violationsToEscalate') {
    if (c.to <= c.from) return { ok: false, reason: 'autonomous mode only raises the escalation threshold' };
    const failed = Number(stats?.failed) || 0;
    const passed = Number(stats?.passed) || 0;
    const ratio = failed + passed > 0 ? failed / (failed + passed) : 0;
    if (failed < cfg.failureMinCount || ratio < cfg.failureMinRatio) {
      return { ok: false, reason: `failure evidence too weak (failed=${failed}, ratio=${(ratio * 100).toFixed(1)}%)` };
    }
    return { ok: true, reason: `PoW failure ratio ${(ratio * 100).toFixed(1)}% over ${failed} failures` };
  }
  if (c.path === 'adaptive.shadow') {
    return { ok: false, reason: 'turning shadow off alone is not auto-applicable (must be paired with enabling adaptive)' };
  }
  return { ok: false, reason: `path ${c.path} has no autonomous rule` };
}

/**
 * Pick at most one logical action from a proposal (cooldown/blocked checked first).
 * Priority: shadow->adaptive promotion pair, observe-only bootstrap, then single
 * rateLimit / violationsToEscalate changes that pass their own evidence checks.
 * Returns a trimmed proposal recomputed from `policy` (the original proposal is
 * never trusted for values that were not selected).
 */
export function prepareAutonomousProposal(policy, proposal, ctx = {}) {
  const cfg = normalizeAutonomy(ctx.auto);
  const state = ctx.state || defaultAgentState();
  const now = ctx.now ?? Date.now();
  const stats = ctx.stats || null;
  const changes = Array.isArray(proposal?.changes) ? proposal.changes : [];
  if (!changes.length) return { ok: false, reason: 'no-candidates' };
  const cd = cooldownReason(state, now, cfg);
  if (cd) return { ok: false, reason: cd };

  const find = (p) => changes.find((c) => c.path === p);
  const en = find('adaptive.enabled');
  const sh = find('adaptive.shadow');
  const groups = [];
  if (en && sh && en.to === true && sh.to === false) groups.push([en, sh]);
  if (sh && sh.to === true) groups.push([sh]);
  for (const c of changes) {
    if (c.path === 'rateLimit.limit' || c.path === 'adaptive.violationsToEscalate') groups.push([c]);
  }

  const seen = new Set();
  const reasons = [];
  for (const group of groups) {
    const key = group.map((c) => `${c.path}:${c.from}->${c.to}`).join('|');
    if (seen.has(key)) continue;
    seen.add(key);
    const verdict = filterAutoApprovable({ proposal: { changes: group }, state, stats, now, auto: cfg });
    if (!verdict.ok) { reasons.push(verdict.reason); continue; }
    const next = JSON.parse(JSON.stringify(policy));
    const gate = next.gate && typeof next.gate === 'object' ? next.gate : next;
    for (const c of group) setNested(gate, c.path, c.to);
    const trimmed = {
      ...proposal,
      changes: group,
      newPolicy: next,
      newPolicyHash: policyHash(next),
      id: `${proposal.id}-${group.map((c) => c.path).join('+')}`,
    };
    return { ok: true, reason: verdict.reason, proposal: trimmed, group };
  }
  return { ok: false, reason: reasons.length ? reasons.join('; ') : 'no autonomous rule matched', reasons };
}

/** Check whether an applied change should be rolled back based on counters since its baseline. */
export function evaluateRollback(record, snapshot, auto = DEFAULT_AUTONOMY) {
  const cfg = normalizeAutonomy(auto);
  if (!record || !record.baseline || !snapshot) return null;
  const b = record.baseline;
  const failDelta = snapshot.failed - b.failed;
  const passDelta = snapshot.passed - b.passed;
  const rejDelta = snapshot.rateLimited - b.rateLimited;
  const chDelta = snapshot.challenged - b.challenged;
  // Counter reset (new deployment / stats cleared): refresh baseline, no rollback judgement.
  if (failDelta < 0 || passDelta < 0 || rejDelta < 0 || chDelta < 0) return null;
  const totalVer = failDelta + passDelta;
  const failRatio = totalVer > 0 ? failDelta / totalVer : 0;
  if (failDelta >= cfg.rollbackMinFailed && failRatio >= cfg.rollbackFailRatio) {
    return {
      reason: `PoW failures spiked after change: +${failDelta} failed vs +${passDelta} passed (${(failRatio * 100).toFixed(1)}% failure ratio)`,
      metrics: { failDelta, passDelta, failRatio },
    };
  }
  return null;
}

function buildReverseProposal(policy, record, now) {
  const next = JSON.parse(JSON.stringify(policy));
  const gate = next.gate && typeof next.gate === 'object' ? next.gate : next;
  for (const c of record.changes) {
    const parts = c.path.split('.');
    let cur = gate;
    for (let i = 0; i < parts.length - 1; i++) {
      if (typeof cur[parts[i]] !== 'object' || cur[parts[i]] === null) cur[parts[i]] = {};
      cur = cur[parts[i]];
    }
    cur[parts[parts.length - 1]] = c.from;
  }
  return {
    version: 1,
    guardrailsVersion: 1,
    id: `rollback-${record.id ?? 'unknown'}`,
    createdAt: now,
    basePolicyHash: policyHash(policy),
    newPolicyHash: policyHash(next),
    changes: record.changes.map((c) => ({ path: c.path, from: c.to, to: c.from, reason: `rollback of ${c.path}`, confidence: 1 })),
    rationale: 'automatic rollback after metric degradation',
    newPolicy: next,
    findings: [],
  };
}

function sleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }

/**
 * Create an autonomous agent.
 * Dependencies:
 *   loadPolicy(): Policy        (sync or async; normalized policy object)
 *   savePolicy(policy): void    (sync or async; must persist and keep a backup)
 *   audit: { append(event) }    required
 *   fetchObservations(): { stats } | {}   (sync or async)
 *   notify(payload): void|Promise   optional webhook notifier
 *   now(): ms                    optional clock
 *   state: object                optional loaded state (normalizeAgentState applied)
 *   auto: overrides for DEFAULT_AUTONOMY
 *   brain / brainName            optional model brain (same contract as propose)
 *   dryRun: boolean              propose + audit only, never savePolicy
 *   log: (line) => void          optional logger
 */
export function createAutonomousAgent(deps) {
  const {
    loadPolicy, savePolicy, audit, fetchObservations,
    notify = null, now = () => Date.now(), brain = null, brainName,
    dryRun = false, policyLabel = 'policy', log = () => {},
  } = deps;
  if (typeof loadPolicy !== 'function' || typeof savePolicy !== 'function') throw new Error('autonomous agent requires loadPolicy and savePolicy');
  if (!audit || typeof audit.append !== 'function') throw new Error('autonomous agent requires an audit log');
  if (typeof fetchObservations !== 'function') throw new Error('autonomous agent requires fetchObservations');
  const auto = normalizeAutonomy(deps.auto || {});
  let state = normalizeAgentState(deps.state);
  const auditSafe = (type, payload) => { try { return audit.append({ type, ...payload }); } catch (err) { log(`audit append failed: ${err?.message || err}`); return null; } };
  const notifySafe = async (payload) => {
    if (!notify) return;
    try { await notify(payload); } catch (err) { log(`notify failed: ${err?.message || err}`); auditSafe('agent.notify_failed', { error: String(err?.message || err), payloadType: payload?.type ?? null }); }
  };

  async function step() {
    const ts = now();
    state.totalCycles += 1;
    state.lastCycleAt = ts;
    const policy = await loadPolicy();
    const observations = (await fetchObservations()) || {};
    const stats = observations.stats || null;
    const snap = snapshotStats(stats);

    // 1. Expire old watch records.
    const stillWatching = [];
    for (const rec of state.applied) {
      if (Number(rec.watchUntil) > ts) stillWatching.push(rec);
      else state.history.push({ ...rec, expiredAt: ts, outcome: 'watch-expired' });
    }
    state.applied = stillWatching;

    // 2. Rollback check (first, before proposing anything new).
    for (const rec of [...state.applied]) {
      const rb = evaluateRollback(rec, snap, auto);
      if (!rb) continue;
      const reverse = buildReverseProposal(policy, rec, ts);
      const res = applyProposal(policy, reverse, { approve: true, approvedBy: 'agent:autonomy', now: ts });
      if (!res.ok) {
        auditSafe('agent.error', { phase: 'rollback', by: 'agent:autonomy', at: ts, proposalId: rec.id ?? null, error: res.error });
        return finalize({ status: 'rollback-failed', error: res.error, ts });
      }
      if (!dryRun) await savePolicy(res.policy);
      state.applied = state.applied.filter((r) => r !== rec);
      for (const c of rec.changes) state.blocked[c.path] = ts + auto.rollbackBlockMs;
      state.history.push({ ...rec, rolledBackAt: ts, outcome: 'rolled-back', rollbackReason: rb.reason });
      state.lastAppliedAt = ts; // treat rollback as an action for cooldown purposes
      auditSafe('agent.rollback', {
        by: 'agent:autonomy', at: ts, proposalId: rec.id ?? null,
        basePolicyHash: res.basePolicyHash, newPolicyHash: res.newPolicyHash,
        changes: res.applied, reason: rb.reason, metrics: rb.metrics, dryRun,
      });
      await notifySafe({
        source: 'powgate-agent', type: 'rollback', policy: policyLabel, at: ts,
        reason: rb.reason, changes: res.applied, newPolicyHash: res.newPolicyHash,
      });
      return finalize({ status: dryRun ? 'rollback-dry-run' : 'rolled-back', rolledBack: true, reason: rb.reason, changes: res.applied, ts });
    }

    // 3. Propose with autonomous evidence thresholds.
    const proposal = await propose(policy, observations, {
      now: ts,
      brain: brain || heuristicBrain,
      brainName: brain ? (brainName || 'custom') : 'heuristic',
      minShadowBuckets: auto.minShadowBuckets,
      minShadowHigher: auto.minShadowHigher,
    });
    if (!proposal.changes.length) {
      auditSafe('agent.cycle', { by: 'agent:autonomy', at: ts, status: 'noop', reason: 'no-candidates', stats: snap });
      return finalize({ status: 'noop', reason: 'no-candidates', ts });
    }

    // 4. Autonomous approval rules: pick at most one eligible action.
    const gateDecision = prepareAutonomousProposal(policy, proposal, { state, stats, now: ts, auto });
    if (!gateDecision.ok) {
      auditSafe('agent.noop', {
        by: 'agent:autonomy', at: ts, proposalId: proposal.id, reason: gateDecision.reason,
        proposed: proposal.changes.map((c) => ({ path: c.path, from: c.from, to: c.to })), stats: snap,
      });
      return finalize({ status: 'noop', reason: gateDecision.reason, proposalId: proposal.id, changes: proposal.changes.map((c) => ({ path: c.path, from: c.from, to: c.to })), ts });
    }
    const chosen = gateDecision.proposal;

    // 5. Apply.
    const applied = applyProposal(policy, chosen, { approve: true, approvedBy: 'agent:autonomy', now: ts });
    if (!applied.ok) {
      auditSafe('agent.error', { phase: 'apply', by: 'agent:autonomy', at: ts, proposalId: proposal.id, error: applied.error });
      return finalize({ status: 'apply-failed', error: applied.error, ts });
    }
    if (dryRun) {
      auditSafe('agent.proposal', { ...proposalAuditPayload(chosen, ts) });
      auditSafe('agent.cycle', { by: 'agent:autonomy', at: ts, status: 'dry-run', proposalId: chosen.id, stats: snap });
      return finalize({ status: 'dry-run', proposalId: chosen.id, changes: applied.applied, ts });
    }
    await savePolicy(applied.policy);
    state.lastAppliedAt = ts;
    state.totalApplied += 1;
    const record = {
      id: chosen.id, proposalId: chosen.id,
      appliedAt: ts, watchUntil: ts + auto.watchMs,
      changes: applied.applied,
      baseline: snap,
      basePolicyHash: applied.basePolicyHash, newPolicyHash: applied.newPolicyHash,
      rationale: chosen.rationale,
    };
    if (snap) state.applied.push(record);
    state.history.push({ ...record, outcome: 'applied' });
    auditSafe('agent.proposal', { ...proposalAuditPayload(chosen, ts) });
    auditSafe('agent.applied', {
      by: 'agent:autonomy', at: ts, proposalId: chosen.id,
      basePolicyHash: applied.basePolicyHash, newPolicyHash: applied.newPolicyHash,
      changes: applied.applied, rationale: chosen.rationale, autonomous: true,
    });
    auditSafe('agent.cycle', { by: 'agent:autonomy', at: ts, status: 'applied', proposalId: chosen.id, changes: applied.applied, stats: snap });
    await notifySafe({
      source: 'powgate-agent', type: 'applied', policy: policyLabel, at: ts,
      proposalId: chosen.id, changes: applied.applied,
      basePolicyHash: applied.basePolicyHash, newPolicyHash: applied.newPolicyHash,
      rationale: chosen.rationale,
    });
    return finalize({ status: 'applied', proposalId: chosen.id, changes: applied.applied, newPolicyHash: applied.newPolicyHash, reason: gateDecision.reason, ts });
  }

  function proposalAuditPayload(proposal, ts) {
    return {
      by: 'agent:autonomy', at: ts, proposalId: proposal.id,
      basePolicyHash: proposal.basePolicyHash, newPolicyHash: proposal.newPolicyHash,
      changes: proposal.changes.map((c) => ({ path: c.path, from: c.from, to: c.to })),
      rationale: proposal.rationale, brain: proposal.brain,
    };
  }

  function finalize(summary) {
    state.history = state.history.slice(-200);
    return summary;
  }

  return {
    step,
    getState: () => state,
    setState: (s) => { state = normalizeAgentState(s); },
    get auto() { return auto; },
    sleep,
  };
}

/** Run cycles forever until `shouldStop()`; used by the CLI daemon. */
export async function runAutonomousLoop(agent, { intervalMs, shouldStop = () => false, onCycle = () => {}, log = () => {} }) {
  while (!shouldStop()) {
    let summary;
    try {
      summary = await agent.step();
    } catch (err) {
      summary = { status: 'error', error: String(err?.message || err) };
    }
    onCycle(summary);
    if (shouldStop()) break;
    const waitMs = Math.max(1000, intervalMs);
    const until = Date.now() + waitMs;
    while (Date.now() < until && !shouldStop()) {
      await sleep(Math.min(5000, Math.max(50, until - Date.now())));
    }
  }
}
