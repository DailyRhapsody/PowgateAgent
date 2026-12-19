/**
 * Control-plane policy agent. It observes stats/shadow data, proposes bounded
 * policy changes and requires explicit human approval before a policy file is
 * rewritten. It never touches the request path and can only edit whitelisted
 * knobs (difficulty, IP/CIDR lists, paths and secrets are off-limits).
 *
 * The "brain" is pluggable: deterministic heuristics by default; an optional
 * OpenAI-compatible model can only re-rank/select from deterministic candidates
 * and write a rationale — its output is validated and clamped, so a bad or
 * prompt-injected completion cannot widen the change set.
 */

import { canonicalJson } from './audit.js';
import { sha256Hex } from './sha256.js';

export const AGENT_GUARDRAILS = Object.freeze({
  version: 1,
  allowedPaths: Object.freeze([
    'adaptive.enabled',
    'adaptive.shadow',
    'adaptive.violationsToEscalate',
    'adaptive.cooldownMs',
    'adaptive.cost',
    'rateLimit.limit',
    'verifyRateLimit.limit',
  ]),
  limits: Object.freeze({
    'adaptive.violationsToEscalate': { min: 1, max: 10, integer: true },
    'adaptive.cooldownMs': { min: 60_000, max: 86_400_000, integer: true },
    'adaptive.cost': { min: 0, max: 1, integer: false },
    'rateLimit.limit': { min: 5, max: 100_000, integer: true },
    'verifyRateLimit.limit': { min: 1, max: 1000, integer: true },
  }),
});

const BOOLEAN_DEFAULTS = Object.freeze({
  'adaptive.enabled': false,
  'adaptive.shadow': false,
});

export function policyHash(policy) {
  return sha256Hex(canonicalJson(policy));
}

function clone(value) { return JSON.parse(JSON.stringify(value)); }

function gateRoot(policy) {
  return policy && typeof policy.gate === 'object' && policy.gate !== null ? policy.gate : policy;
}

function getPath(obj, path) {
  return path.split('.').reduce((cur, k) => (cur && typeof cur === 'object' ? cur[k] : undefined), obj);
}

function setPath(obj, path, value) {
  const parts = path.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const k = parts[i];
    if (typeof cur[k] !== 'object' || cur[k] === null) cur[k] = {};
    cur = cur[k];
  }
  cur[parts[parts.length - 1]] = value;
}

function effectiveValue(gate, path) {
  const v = getPath(gate, path);
  if (v !== undefined) return v;
  if (path in BOOLEAN_DEFAULTS) return BOOLEAN_DEFAULTS[path];
  return undefined;
}

/** Validate a proposed change against the whitelist, bounds and the current policy. */
export function validateChange(gate, change) {
  if (!change || typeof change !== 'object' || typeof change.path !== 'string') return 'invalid change shape';
  const path = change.path;
  if (!AGENT_GUARDRAILS.allowedPaths.includes(path)) return `path "${path}" is not agent-editable`;
  const current = effectiveValue(gate, path);
  if (canonicalJson(current) !== canonicalJson(change.from)) {
    return `current value at ${path} (${JSON.stringify(current)}) does not match change.from (${JSON.stringify(change.from)})`;
  }
  const limit = AGENT_GUARDRAILS.limits[path];
  if (limit) {
    const v = change.to;
    if (typeof v !== 'number' || !Number.isFinite(v)) return `${path} must be a finite number`;
    if (limit.integer && !Number.isInteger(v)) return `${path} must be an integer`;
    if (v < limit.min || v > limit.max) return `${path}=${v} is outside allowed range ${limit.min}..${limit.max}`;
  } else {
    if (typeof change.to !== 'boolean') return `${path} must be a boolean`;
  }
  // Structural guard: rate limits must be enabled objects to be tuned.
  if (path === 'rateLimit.limit' && gate.rateLimit === false) return 'rateLimit is disabled (false); enabling it requires a manual policy edit';
  if (path === 'verifyRateLimit.limit' && gate.verifyRateLimit === false) return 'verifyRateLimit is disabled (false); enabling it requires a manual policy edit';
  return null;
}

// ---------- analysis ----------

export function analyze(policy, observations = {}) {
  const gate = gateRoot(policy);
  const stats = observations.stats || null;
  const shadow = stats?.shadow || observations.shadow || null;
  const adaptive = gate.adaptive || {};
  const findings = [];
  const buckets = Number(shadow?.buckets ?? 0);
  const higher = Number(shadow?.higher ?? 0);

  if (!stats) {
    findings.push({ code: 'no-stats', severity: 'info', message: 'No stats or shadow observations were supplied; only bootstrap proposals are possible.' });
  } else {
    const challenged = Number(stats.challenged ?? 0);
    const passed = Number(stats.passed ?? 0);
    const failed = Number(stats.failed ?? 0);
    const rateLimited = Number(stats.rateLimited ?? 0);
    findings.push({
      code: 'summary', severity: 'info',
      message: `challenged=${challenged}, passed=${passed}, failed=${failed}, rateLimited=${rateLimited}, mode=${stats.mode ?? 'unknown'}`,
      evidence: { challenged, passed, failed, rateLimited, allowed: Number(stats.allowed ?? 0), denied: Number(stats.denied ?? 0) },
    });
    if (rateLimited >= 20 && challenged > 0 && rateLimited / (challenged + rateLimited) > 0.05) {
      findings.push({
        code: 'rate-limit-pressure', severity: 'warning',
        message: `Rate limiting rejects ${(100 * rateLimited / (challenged + rateLimited)).toFixed(1)}% of gated requests; consider a higher limit if humans are being caught.`,
        evidence: { rateLimited, challenged },
      });
    }
    if (failed >= 50 && failed > passed) {
      findings.push({
        code: 'pow-failures-high', severity: 'warning',
        message: `More PoW verifications fail (${failed}) than pass (${passed}); check client solver compatibility or escalation settings.`,
        evidence: { failed, passed },
      });
    }
  }

  if (adaptive.enabled !== true) {
    if (buckets === 0 && adaptive.shadow !== true) {
      findings.push({ code: 'no-shadow-data', severity: 'info', message: 'Adaptive difficulty is off and no shadow data exists; start shadow observation before enabling it.' });
    } else if (buckets === 0) {
      findings.push({ code: 'shadow-collecting', severity: 'info', message: 'Shadow observation is enabled but no buckets have been recorded yet.' });
    } else {
      findings.push({
        code: 'shadow-observed', severity: 'info',
        message: `Shadow buckets=${buckets}, recommended above base=${higher} (${(100 * higher / buckets).toFixed(1)}%).`,
        evidence: { buckets, higher, reasons: shadow?.reasons ?? {} },
      });
    }
  }
  return { findings };
}

// ---------- candidate generation ----------

function heuristicRationale(analysis, candidates) {
  if (!candidates.length) return 'No policy changes: current observations do not cross any guardrail thresholds.';
  return candidates.map((c) => `${c.path}: ${c.from} -> ${c.to} (${c.reason})`).join('; ');
}

export function buildCandidates(policy, observations = {}, opts = {}) {
  const gate = gateRoot(policy);
  const stats = observations.stats || null;
  const shadow = stats?.shadow || observations.shadow || null;
  const adaptive = gate.adaptive || {};
  const candidates = [];
  const buckets = Number(shadow?.buckets ?? 0);
  const higher = Number(shadow?.higher ?? 0);
  const reasons = shadow?.reasons || {};

  // 1. Bootstrap: start observe-only mode when adaptive is off and nothing has been observed.
  if (adaptive.enabled !== true && adaptive.shadow !== true) {
    candidates.push({
      path: 'adaptive.shadow', from: false, to: true,
      reason: 'Adaptive difficulty is not enabled; turn on shadow observation to collect bucket-level recommendations without changing any visitor difficulty.',
      confidence: 0.9,
      evidence: { shadowBuckets: buckets },
    });
  }

  // 2. Promote shadow → active only with enough evidence.
  const minBuckets = Number(opts.minShadowBuckets ?? 10);
  const minHigher = Number(opts.minShadowHigher ?? 3);
  if (adaptive.enabled !== true && buckets >= minBuckets && higher >= minHigher) {
    const evidence = { buckets, higher, reasons };
    candidates.push({
      path: 'adaptive.enabled', from: false, to: true,
      reason: `Shadow data shows ${higher}/${buckets} buckets would have been raised in difficulty; enable adaptive decisions.`,
      confidence: Number(Math.min(0.95, 0.6 + higher / Math.max(1, buckets)).toFixed(2)),
      evidence,
    });
    candidates.push({
      path: 'adaptive.shadow', from: adaptive.shadow === true, to: false,
      reason: 'Switch from observe-only to active decisions (paired with adaptive.enabled).',
      confidence: 0.8,
      evidence,
    });
  }

  // 3. Rate limit pressure from real rejected traffic.
  if (stats && gate.rateLimit !== false) {
    const rateLimited = Number(stats.rateLimited ?? 0);
    const challenged = Number(stats.challenged ?? 0);
    const total = rateLimited + challenged;
    if (rateLimited >= 20 && total > 0 && rateLimited / total > 0.05) {
      const cur = Number(gate.rateLimit?.limit ?? 120);
      const next = Math.min(100000, Math.max(cur + 10, Math.ceil(cur * 1.5)));
      if (next > cur) {
        candidates.push({
          path: 'rateLimit.limit', from: cur, to: next,
          reason: `Rate limiting rejects ${(100 * rateLimited / total).toFixed(1)}% of gated requests; raise the per-IP limit conservatively (x1.5).`,
          confidence: 0.6,
          evidence: { rateLimited, challenged },
        });
      }
    }
  }

  // 4. Escalation tuning: if PoW failures dominate, make per-IP escalation stricter to protect shared subnets.
  if (adaptive.enabled === true && stats) {
    const failed = Number(stats.failed ?? 0);
    const passed = Number(stats.passed ?? 0);
    if (failed >= 50 && failed > passed) {
      const cur = Number(adaptive.violationsToEscalate ?? 2);
      const next = Math.min(10, cur + 1);
      if (next > cur) {
        candidates.push({
          path: 'adaptive.violationsToEscalate', from: cur, to: next,
          reason: `PoW failures (${failed}) exceed passes (${passed}); let one IP fail more times before its subnet bucket is raised.`,
          confidence: 0.5,
          evidence: { failed, passed },
        });
      }
    }
  }

  return candidates;
}

// ---------- brains ----------

export async function heuristicBrain({ findings, candidates }) {
  return { rationale: heuristicRationale({ findings, candidates }) };
}

/**
 * Optional OpenAI-compatible brain. It receives the deterministic findings and
 * candidates and may only (a) choose a subset of candidate paths and (b) write a
 * rationale. Values still come from the candidates and are re-validated at apply time.
 */
export function createOpenAiBrain({ url, apiKey, model, fetchImpl = globalThis.fetch, timeoutMs = 20_000 }) {
  return async function openAiBrain({ policy, observations, findings, candidates }) {
    if (!candidates.length) return { rationale: heuristicRationale({ findings, candidates }) };
    const endpoint = url || 'https://api.openai.com/v1/chat/completions';
    const payload = {
      model: model || 'gpt-4o-mini',
      temperature: 0,
      messages: [
        {
          role: 'system',
          content: 'You are a conservative web-security reviewer. You may only choose a subset of the provided candidate policy changes and explain why in one short paragraph. Return strict JSON: {"selectedPaths": string[], "rationale": string}. Never invent paths or values.',
        },
        {
          role: 'user',
          content: JSON.stringify({ findings, candidates, policySummary: { difficulty: gateRoot(policy).difficulty, adaptive: gateRoot(policy).adaptive ?? null }, observations: observations?.stats ?? null }),
        },
      ],
    };
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    try {
      const res = await fetchImpl(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(apiKey ? { authorization: `Bearer ${apiKey}` } : {}) },
        body: JSON.stringify(payload),
        signal: controller?.signal,
      });
      if (!res.ok) throw new Error(`llm http ${res.status}`);
      const data = await res.json();
      const content = data?.choices?.[0]?.message?.content;
      if (typeof content !== 'string') throw new Error('llm returned no content');
      const match = content.match(/\{[\s\S]*\}/);
      const parsed = JSON.parse(match ? match[0] : content);
      const selected = Array.isArray(parsed.selectedPaths) ? parsed.selectedPaths.filter((p) => typeof p === 'string') : null;
      return {
        selectedPaths: selected,
        rationale: typeof parsed.rationale === 'string' ? parsed.rationale.slice(0, 2000) : null,
      };
    } catch (err) {
      return { selectedPaths: null, rationale: null, error: String(err && err.message ? err.message : err) };
    } finally {
      if (timer) clearTimeout(timer);
    }
  };
}

// ---------- proposal + apply ----------

export async function propose(policy, observations = {}, opts = {}) {
  const now = opts.now ?? Date.now();
  const analysis = analyze(policy, observations);
  const candidates = buildCandidates(policy, observations, opts);
  const brain = opts.brain || heuristicBrain;
  let brainOut = null;
  try { brainOut = await brain({ policy, observations, findings: analysis.findings, candidates }); } catch { brainOut = null; }

  let chosen = candidates;
  if (brainOut && Array.isArray(brainOut.selectedPaths)) {
    const allowed = new Set(candidates.map((c) => c.path));
    const wanted = new Set(brainOut.selectedPaths.filter((p) => allowed.has(p)));
    chosen = candidates.filter((c) => wanted.has(c.path));
  }
  const rationale = (brainOut && typeof brainOut.rationale === 'string' && brainOut.rationale.trim())
    ? brainOut.rationale.trim()
    : heuristicRationale(analysis, chosen);

  const nextPolicy = clone(policy);
  const gate = gateRoot(nextPolicy);
  for (const c of chosen) setPath(gate, c.path, c.to);

  const basePolicyHash = policyHash(policy);
  const newPolicyHash = policyHash(nextPolicy);
  const changes = chosen.map(({ path, from, to, reason, confidence, evidence }) => ({ path, from, to, reason, confidence, evidence }));
  const id = sha256Hex(canonicalJson({ basePolicyHash, newPolicyHash, changes: changes.map((c) => [c.path, c.from, c.to]) }));

  return {
    version: 1,
    guardrailsVersion: AGENT_GUARDRAILS.version,
    id,
    createdAt: now,
    basePolicyHash,
    newPolicyHash,
    changes,
    rationale,
    brain: opts.brain ? (opts.brainName || 'custom') : 'heuristic',
    ...(brainOut?.error ? { brainError: brainOut.error } : {}),
    findings: analysis.findings,
    newPolicy: nextPolicy,
  };
}

/**
 * Apply a proposal to the current policy object. Requires explicit approval,
 * verifies the base policy hash and re-validates every change against guardrails.
 */
export function applyProposal(currentPolicy, proposal, opts = {}) {
  if (!proposal || typeof proposal !== 'object') return { ok: false, error: 'proposal missing' };
  if (opts.approve !== true) return { ok: false, error: 'approval required: pass --approve after reviewing the proposal' };
  const currentHash = policyHash(currentPolicy);
  if (currentHash !== proposal.basePolicyHash) {
    return { ok: false, error: 'policy has changed since the proposal was created; re-run propose' };
  }
  if (!Array.isArray(proposal.changes)) return { ok: false, error: 'proposal has no changes list' };
  const next = clone(currentPolicy);
  const gate = gateRoot(next);
  for (const change of proposal.changes) {
    const err = validateChange(gate, change);
    if (err) return { ok: false, error: `guardrail rejected ${change.path}: ${err}` };
    setPath(gate, change.path, change.to);
  }
  const newHash = policyHash(next);
  if (proposal.newPolicyHash && newHash !== proposal.newPolicyHash) {
    return { ok: false, error: 'recomputed policy hash does not match proposal.newPolicyHash' };
  }
  if (proposal.newPolicy && canonicalJson(next) !== canonicalJson(proposal.newPolicy)) {
    return { ok: false, error: 'recomputed policy does not match proposal.newPolicy' };
  }
  return {
    ok: true,
    applied: proposal.changes.map((c) => ({ path: c.path, from: c.from, to: c.to })),
    policy: next,
    basePolicyHash: currentHash,
    newPolicyHash: newHash,
    approvedBy: opts.approvedBy || 'unknown',
    at: opts.now ?? Date.now(),
  };
}

export function auditProposal(audit, proposal, { by = 'powgate-agent', at } = {}) {
  if (!audit) return null;
  return audit.append({
    type: 'agent.proposal',
    by,
    at: at ?? Date.now(),
    proposalId: proposal.id,
    basePolicyHash: proposal.basePolicyHash,
    newPolicyHash: proposal.newPolicyHash,
    changes: proposal.changes.map((c) => ({ path: c.path, from: c.from, to: c.to })),
    rationale: proposal.rationale,
    brain: proposal.brain,
  });
}

export function auditApplied(audit, result, proposal, { by = 'unknown', at } = {}) {
  if (!audit) return null;
  return audit.append({
    type: 'agent.applied',
    by,
    at: at ?? result.at ?? Date.now(),
    proposalId: proposal?.id ?? null,
    basePolicyHash: result.basePolicyHash,
    newPolicyHash: result.newPolicyHash,
    changes: result.applied,
    rationale: proposal?.rationale ?? null,
  });
}
