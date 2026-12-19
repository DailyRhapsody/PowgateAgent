#!/usr/bin/env node
/**
 * adaptive-pow-gate CLI
 *   powgate demo   [--port 8787] [--difficulty 4] [--audit audit.jsonl]
 *   powgate proxy  --upstream http://127.0.0.1:3000 [--port 8787] [--host 127.0.0.1]
 *                  [--policy file.json] [--audit audit.jsonl]
 *   powgate sim    [--difficulty 4|5]
 *   powgate check  --policy file.json
 *   powgate solve  --nonce <hex> --difficulty 4
 *   powgate agent  inspect|propose|apply|verify|run ...(control-plane policy agent; run = autonomous loop)
 */
import * as nodeFs from 'node:fs';
import { readFileSync, realpathSync, writeFileSync, existsSync } from 'node:fs';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import {
  Gate, createProxyServer, simulate, formatSimTable, solvePow,
  analyze, buildCandidates, propose, applyProposal, auditProposal, auditApplied,
  createOpenAiBrain, heuristicBrain, policyHash, FileAuditLog,
  createAutonomousAgent, observationsFromAudit,
} from '../src/index.js';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) out[key] = true;
      else { out[key] = next; i++; }
    } else out._.push(a);
  }
  return out;
}

const TOP_LEVEL_POLICY_KEYS = new Set(['upstream', 'upstreams', 'port', 'host', 'maxBodyBytes', 'allowNoUpstream']);

/** Accepts both nested `{ upstream, gate: {...} }` and flat `{ upstream, difficulty, ... }` shapes. */
export function normalizePolicy(raw) {
  if (!raw || typeof raw !== 'object') throw new Error('policy must be a JSON object');
  if (raw.gate && typeof raw.gate === 'object') return raw;
  const top = {};
  const gate = {};
  for (const [k, v] of Object.entries(raw)) {
    if (TOP_LEVEL_POLICY_KEYS.has(k)) top[k] = v;
    else gate[k] = v;
  }
  return { ...top, gate };
}

function loadPolicy(file) {
  return normalizePolicy(JSON.parse(readFileSync(file, 'utf8')));
}

function buildGateOptions(policy) {
  const gateOpts = { ...(policy.gate || {}) };
  // Environment variable wins so a file copied from an example can never pin a known secret.
  gateOpts.secret = process.env.POWGATE_SECRET || gateOpts.secret;
  if (!gateOpts.secret) throw new Error('powgate: set gate.secret in the policy file or POWGATE_SECRET');
  return gateOpts;
}

function attachAudit(gateOpts, auditPath) {
  if (!auditPath) return gateOpts;
  const audit = new FileAuditLog(auditPath, { fsModule: nodeFs });
  audit.verify(); // refuse to start with a tampered audit file
  return { ...gateOpts, auditSink: audit };
}

function cmdDemo(args) {
  const port = Number(args.port || 8787);
  const difficulty = Number(args.difficulty || 4);
  const secret = process.env.POWGATE_SECRET || 'powgate-demo-local-secret-0123456789';
  const originPort = port + 1;
  const origin = http.createServer((req, res) => {
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.end(`<!doctype html><meta charset="utf-8"><title>powgate demo site</title>
<h1>powgate demo origin</h1>
<p>This page came from the origin server (port ${originPort}).</p>
${req.url.startsWith('/protected') ? '<p id="secret">Protected content unlocked — your browser solved the proof of work.</p>' : ''}`);
  });
  origin.listen(originPort, '127.0.0.1', () => {
    const gateOpts = attachAudit({
      secret, difficulty,
      adaptive: { enabled: false, shadow: true, base: difficulty, min: difficulty, max: Math.min(6, difficulty + 1) },
      siteName: 'powgate demo',
    }, args.audit);
    const gate = new Gate(gateOpts);
    const proxy = createProxyServer({ gate, upstream: `http://127.0.0.1:${originPort}` });
    proxy.listen(port, '127.0.0.1', () => {
      console.log('powgate demo running:');
      console.log(`  gated site: http://127.0.0.1:${port}/protected`);
      console.log(`  origin:     http://127.0.0.1:${originPort}/protected`);
      console.log(`  stats:      http://127.0.0.1:${port}/__powgate/stats`);
      console.log(`  metrics:    http://127.0.0.1:${port}/__powgate/metrics`);
      console.log(`Mode: fixed difficulty ${difficulty} (shadow observation on). Ctrl+C to stop.`);
      if (args.audit) console.log(`Audit log: ${args.audit} (hash-chained JSONL)`);
    });
    process.on('SIGINT', () => { proxy.close(); origin.close(); process.exit(0); });
  });
}

function cmdProxy(args) {
  const policy = args.policy ? loadPolicy(args.policy) : {};
  const gateOpts = attachAudit(buildGateOptions(policy), args.audit);
  const port = Number(args.port || policy.port || 8787);
  const host = args.host || policy.host || '127.0.0.1';
  const upstream = args.upstream || policy.upstream;
  const upstreams = policy.upstreams;
  if (!upstream && !upstreams) throw new Error('powgate: set --upstream <url> or upstream(s) in the policy file');
  const gate = new Gate(gateOpts);
  const server = createProxyServer({ gate, upstream, upstreams, maxBodyBytes: policy.maxBodyBytes });
  server.listen(port, host, () => {
    console.log(`powgate proxy listening on http://${host}:${port} -> ${upstream || JSON.stringify(upstreams)}`);
    console.log(`difficulty=${gate.difficulty} adaptive=${gate.adaptive.enabled ? (gate.adaptive.shadow ? 'shadow' : 'on') : gate.adaptive.shadow ? 'shadow' : 'off'} policyHash=${gate.policyHash.slice(0, 12)}`);
    if (args.audit) console.log(`audit log: ${args.audit}`);
  });
}

function cmdSim(args) {
  const base = Number(args.difficulty || 4);
  if (base !== 4 && base !== 5) throw new Error('powgate sim: --difficulty must be 4 or 5 (the synthetic populations only model those)');
  const rows = simulate({ base });
  console.log(formatSimTable(rows));
  console.log(`\nSynthetic model (base=${base}): human 120 buckets x4 (d4 98.5%/100ms, d5 95%/1600ms);`);
  console.log('naive-bot 60x8 (35%/2%); smart-bot 20x10 (98%/98%). Violations approximated by consecutive failures.');
  console.log('Adaptive row simulates learnFromFailures=true (the library default is false) to exercise the ladder.');
}

function cmdCheck(args) {
  if (!args.policy) throw new Error('powgate check: --policy <file.json> required');
  const policy = loadPolicy(args.policy);
  const gateOpts = buildGateOptions(policy);
  const gate = new Gate(gateOpts);
  if (!policy.upstream && !policy.upstreams && !policy.allowNoUpstream) {
    throw new Error('powgate check: policy must define `upstream` or `upstreams` (set allowNoUpstream:true to skip)');
  }
  console.log(JSON.stringify({
    ok: true,
    baseDifficulty: gate.difficulty,
    adaptive: {
      enabled: gate.adaptive.enabled, shadow: gate.adaptive.shadow,
      min: gate.adaptive.min, max: gate.adaptive.max,
      learnFromFailures: gate.adaptive.learnFromFailures,
    },
    upstream: policy.upstream || null,
    upstreams: policy.upstreams ? Object.keys(policy.upstreams) : [],
    trustedProxies: gate.trustedProxies,
    policyHash: gate.policyHash,
  }, null, 2));
}

function cmdSolve(args) {
  if (!args.nonce || !args.difficulty) throw new Error('powgate solve: --nonce <hex> --difficulty <n>');
  const t0 = Date.now();
  const counter = solvePow(String(args.nonce), Number(args.difficulty));
  console.log(JSON.stringify({ counter, ms: Date.now() - t0 }));
}

// ---------- control-plane agent ----------

function currentUser() {
  try {
    return process.env.USER || process.env.USERNAME || process.env.LOGNAME || 'unknown';
  } catch { return 'unknown'; }
}

async function readObservations(src) {
  if (!src) return {};
  if (/^https?:\/\//i.test(src)) {
    const res = await fetch(src);
    if (!res.ok) throw new Error(`failed to fetch stats: HTTP ${res.status}`);
    return { stats: await res.json() };
  }
  return { stats: JSON.parse(readFileSync(src, 'utf8')) };
}

async function cmdAgent(args) {
  const sub = args._[1] || 'help';
  if (sub === 'inspect') {
    if (!args.policy) throw new Error('powgate agent inspect: --policy <file.json> required');
    const policy = loadPolicy(args.policy);
    const observations = await readObservations(args.stats);
    const analysis = analyze(policy, observations);
    const candidates = buildCandidates(policy, observations);
    console.log(JSON.stringify({ policyHash: policyHash(policy), findings: analysis.findings, candidates }, null, 2));
    return;
  }

  if (sub === 'propose') {
    if (!args.policy) throw new Error('powgate agent propose: --policy <file.json> required');
    const policy = loadPolicy(args.policy);
    const observations = await readObservations(args.stats);
    let brain;
    let brainName = 'heuristic';
    if (args.brain && args.brain !== 'heuristic') {
      if (args.brain !== 'openai') throw new Error('powgate agent propose: --brain must be heuristic or openai');
      brain = createOpenAiBrain({
        url: process.env.POWGATE_LLM_URL,
        apiKey: process.env.POWGATE_LLM_KEY,
        model: process.env.POWGATE_LLM_MODEL,
      });
      brainName = `openai:${process.env.POWGATE_LLM_MODEL || 'default'}`;
    }
    const proposal = await propose(policy, observations, brain ? { brain, brainName } : {});
    if (args.out) writeFileSync(args.out, JSON.stringify(proposal, null, 2) + '\n');
    const by = typeof args.by === 'string' ? args.by : currentUser();
    if (args.audit) {
      const audit = new FileAuditLog(args.audit, { fsModule: nodeFs });
      auditProposal(audit, proposal, { by });
    }
    console.log(JSON.stringify({
      ok: true,
      id: proposal.id,
      changes: proposal.changes.map((c) => ({ path: c.path, from: c.from, to: c.to })),
      rationale: proposal.rationale,
      brain: proposal.brain,
      ...(proposal.brainError ? { brainError: proposal.brainError } : {}),
      out: args.out || null,
      approved: false,
      next: args.out ? `review, then: powgate agent apply --policy ${args.policy} --proposal ${args.out} --approve` : null,
    }, null, 2));
    return;
  }

  if (sub === 'apply') {
    if (!args.policy || !args.proposal) throw new Error('powgate agent apply: --policy <file.json> --proposal <proposal.json> --approve required');
    const raw = JSON.parse(readFileSync(args.policy, 'utf8'));
    const current = normalizePolicy(raw);
    const proposal = JSON.parse(readFileSync(args.proposal, 'utf8'));
    const by = typeof args.by === 'string' ? args.by : currentUser();
    const result = applyProposal(current, proposal, { approve: args.approve === true, approvedBy: by });
    if (!result.ok) throw new Error(`powgate agent apply: ${result.error}`);
    const backup = `${args.policy}.bak`;
    writeFileSync(backup, JSON.stringify(raw, null, 2) + '\n');
    writeFileSync(args.policy, JSON.stringify(result.policy, null, 2) + '\n');
    if (args.audit) {
      const audit = new FileAuditLog(args.audit, { fsModule: nodeFs });
      auditApplied(audit, result, proposal, { by });
    }
    console.log(JSON.stringify({
      ok: true,
      applied: result.applied,
      basePolicyHash: result.basePolicyHash,
      newPolicyHash: result.newPolicyHash,
      approvedBy: result.approvedBy,
      backup,
      audit: args.audit || null,
    }, null, 2));
    return;
  }

  if (sub === 'run') {
    if (!args.policy) throw new Error('powgate agent run: --policy <file.json> required');
    if (typeof args.audit !== 'string') throw new Error('powgate agent run: --audit <audit.jsonl> is required (autonomous changes must be audited)');
    const policyPath = args.policy;
    const audit = new FileAuditLog(args.audit, { fsModule: nodeFs });
    audit.verify(); // refuse to run against a tampered log
    const statePath = typeof args.state === 'string' ? args.state : `${policyPath}.agent-state.json`;
    const readState = () => { try { return JSON.parse(readFileSync(statePath, 'utf8')); } catch { return undefined; } };
    const writeState = (st) => {
      const tmp = `${statePath}.tmp`;
      writeFileSync(tmp, JSON.stringify(st, null, 2) + '\n');
      nodeFs.renameSync(tmp, statePath);
    };
    const savePolicy = (pol) => {
      try { if (existsSync(policyPath)) nodeFs.copyFileSync(policyPath, `${policyPath}.bak`); } catch { /* backup best-effort */ }
      const tmp = `${policyPath}.tmp`;
      writeFileSync(tmp, JSON.stringify(pol, null, 2) + '\n');
      nodeFs.renameSync(tmp, policyPath);
    };
    const statsHeaders = process.env.POWGATE_ADMIN_TOKEN ? { 'x-powgate-token': process.env.POWGATE_ADMIN_TOKEN } : {};
    const fetchObservations = async () => {
      if (typeof args.stats === 'string') {
        if (/^https?:\/\//i.test(args.stats)) {
          const r = await fetch(args.stats, { headers: statsHeaders });
          if (!r.ok) throw new Error(`stats HTTP ${r.status}`);
          return { stats: await r.json() };
        }
        return { stats: JSON.parse(readFileSync(args.stats, 'utf8')) };
      }
      // fall back to counters derived from the audit log (no shadow bucket data)
      return observationsFromAudit(typeof audit.readAll === 'function' ? audit.readAll() : []);
    };
    let brain = null;
    let brainName = 'heuristic';
    if (args.brain && args.brain !== 'heuristic') {
      if (args.brain !== 'openai') throw new Error('powgate agent run: --brain must be heuristic or openai');
      brain = createOpenAiBrain({ url: process.env.POWGATE_LLM_URL, apiKey: process.env.POWGATE_LLM_KEY, model: process.env.POWGATE_LLM_MODEL });
      brainName = `openai:${process.env.POWGATE_LLM_MODEL || 'default'}`;
    }
    const notifyUrl = typeof args['notify-url'] === 'string' ? args['notify-url'] : process.env.POWGATE_NOTIFY_URL;
    const notify = notifyUrl ? async (payload) => {
      const text = `[powgate ${payload.type}] ${policyPath}: ${payload.reason || (payload.changes || []).map((c) => `${c.path} ${c.from}->${c.to}`).join(', ')}`;
      const r = await fetch(notifyUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ text, ...payload }) });
      if (!r.ok) throw new Error(`notify HTTP ${r.status}`);
    } : null;
    const auto = {};
    if (typeof args['min-interval'] === 'string') auto.minIntervalMs = Math.max(0, Number(args['min-interval'])) * 1000;
    if (typeof args.watch === 'string') auto.watchMs = Math.max(0, Number(args.watch)) * 1000;
    const agent = createAutonomousAgent({
      loadPolicy: () => loadPolicy(policyPath),
      savePolicy: (pol) => savePolicy(pol),
      audit,
      fetchObservations,
      notify,
      brain,
      brainName,
      state: readState(),
      auto,
      dryRun: args['dry-run'] === true,
      policyLabel: policyPath,
      log: (line) => console.error(`[powgate-agent] ${line}`),
    });
    if (args.once) {
      const summary = await agent.step();
      writeState(agent.getState());
      console.log(JSON.stringify(summary, null, 2));
      return;
    }
    const intervalMs = Math.max(5, Number(args.interval || 300)) * 1000;
    console.log(`powgate agent running: policy=${policyPath} interval=${intervalMs / 1000}s dryRun=${args['dry-run'] === true} state=${statePath}`);
    let stopping = false;
    const stop = () => { stopping = true; };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
    while (!stopping) {
      let summary;
      try { summary = await agent.step(); } catch (err) { summary = { status: 'error', error: String(err?.message || err) }; }
      writeState(agent.getState());
      console.log(JSON.stringify({ at: new Date().toISOString(), ...summary }));
      if (stopping) break;
      const until = Date.now() + intervalMs;
      while (Date.now() < until && !stopping) {
        await new Promise((r) => setTimeout(r, Math.min(5000, Math.max(100, until - Date.now()))));
      }
    }
    return;
  }

  if (sub === 'verify') {
    if (!args.audit) throw new Error('powgate agent verify: --audit <audit.jsonl> required');
    if (!existsSync(args.audit)) throw new Error(`powgate agent verify: ${args.audit} does not exist`);
    const audit = new FileAuditLog(args.audit, { fsModule: nodeFs });
    const result = audit.verify();
    console.log(JSON.stringify(result, null, 2));
    if (!result.ok) process.exitCode = 1;
    return;
  }

  console.log(`powgate agent — control-plane policy agent (never changes live traffic directly)

Usage:
  powgate agent inspect --policy file.json [--stats stats.json|http://.../__powgate/stats]
      Print findings and the bounded candidate changes the agent would consider.

  powgate agent propose --policy file.json [--stats <file|url>] [--out proposal.json]
                        [--audit audit.jsonl] [--brain heuristic|openai] [--by name]
      Write a proposal. Nothing is applied. --brain openai uses an OpenAI-compatible
      endpoint (POWGATE_LLM_URL, POWGATE_LLM_KEY, POWGATE_LLM_MODEL) only to select
      from candidates and write the rationale; values stay heuristic and validated.

  powgate agent apply --policy file.json --proposal proposal.json --approve
                      [--audit audit.jsonl] [--by name]
      Human approval step. Verifies base policy hash, guardrails and new policy hash,
      writes a .bak backup, then replaces the policy file and appends an audit entry.

  powgate agent verify --audit audit.jsonl
      Verify the SHA-256 hash chain of an audit log (exit 1 on the first bad entry).

  powgate agent run --policy file.json --audit audit.jsonl [--stats <file|url>]
                    [--state state.json] [--interval 300] [--once] [--dry-run]
                    [--min-interval 1800] [--watch 3600]
                    [--notify-url https://...] [--brain heuristic|openai]
      Fully autonomous loop: observe -> propose -> auto-approve (strict evidence rules)
      -> apply -> watch -> rollback on degradation. Requires --audit. --once runs one
      cycle (for cron/systemd timers). --dry-run never writes the policy.`);
}

// Resolve symlinks: npm/npx invoke the CLI through node_modules/.bin/powgate,
// so comparing raw argv[1] with import.meta.url would wrongly treat it as a library import.
let isMain = false;
try {
  isMain = Boolean(process.argv[1]) &&
    realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
} catch { isMain = false; }
if (isMain) {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0] || 'help';
  try {
    if (args.version || cmd === '--version') { console.log(pkg.version); process.exit(0); }
    if (cmd === 'demo') cmdDemo(args);
    else if (cmd === 'proxy') cmdProxy(args);
    else if (cmd === 'sim') cmdSim(args);
    else if (cmd === 'check') cmdCheck(args);
    else if (cmd === 'solve') cmdSolve(args);
    else if (cmd === 'agent') await cmdAgent(args);
    else {
      console.log(`adaptive-pow-gate ${pkg.version}

Usage:
  powgate demo   [--port 8787] [--difficulty 4] [--audit audit.jsonl]
                                                       Local demo (origin + gated proxy, in-memory)
  powgate proxy  --upstream <url> [--port 8787]        Reverse proxy in front of any site
                 [--policy file.json] [--host 127.0.0.1] [--audit audit.jsonl]
  powgate sim    [--difficulty 4|5]                    Offline policy simulation table
  powgate check  --policy file.json                    Validate a policy file
  powgate solve  --nonce <hex> --difficulty <n>        Solve a PoW locally (testing)
  powgate agent  inspect|propose|apply|verify|run      Control-plane policy agent + audit chain (+ autonomous loop)

Run 'powgate agent' for the agent workflow.`);
    }
  } catch (err) {
    console.error(String(err && err.message ? err.message : err));
    process.exit(1);
  }
}
