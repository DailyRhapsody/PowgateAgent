#!/usr/bin/env node
/**
 * adaptive-pow-gate CLI
 *   powgate demo   [--port 8787] [--difficulty 4]
 *   powgate proxy  --upstream http://127.0.0.1:3000 [--port 8787] [--host 0.0.0.0] [--policy file.json]
 *   powgate sim
 *   powgate check  --policy file.json
 *   powgate solve  --nonce <hex> --difficulty 4
 */
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { Gate, createProxyServer, simulate, formatSimTable, solvePow, normalizeAdaptive } from '../src/index.js';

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

function loadPolicy(file) {
  const raw = JSON.parse(readFileSync(file, 'utf8'));
  // Allow top-level `gate` object or flat options.
  return raw.gate ? { ...raw, gate: raw.gate } : { gate: raw };
}

function buildGateOptions(policy) {
  const gateOpts = { ...(policy.gate || {}) };
  gateOpts.secret = gateOpts.secret || process.env.POWGATE_SECRET;
  if (!gateOpts.secret) throw new Error('powgate: set gate.secret in the policy file or POWGATE_SECRET');
  return gateOpts;
}

function cmdDemo(args) {
  const port = Number(args.port || 8787);
  const difficulty = Number(args.difficulty || 4);
  const secret = process.env.POWGATE_SECRET || 'powgate-demo-secret-change-me';
  const originPort = port + 1;
  const origin = http.createServer((req, res) => {
    const isProtected = req.url.startsWith('/protected');
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.end(`<!doctype html><meta charset="utf-8"><title>powgate demo site</title>
<h1>powgate demo origin</h1>
<p>This page came from the origin server (port ${originPort}).</p>
<p><a href="/protected">Protected page</a></p>
${isProtected ? '<p id="secret">Protected content unlocked — your browser solved the proof of work.</p>' : ''}`);
  });
  origin.listen(originPort, '127.0.0.1', () => {
    const gate = new Gate({
      secret, difficulty,
      adaptive: { enabled: false, shadow: true, base: difficulty, min: difficulty, max: Math.min(6, difficulty + 1) },
      siteName: 'powgate demo',
    });
    const proxy = createProxyServer({ gate, upstream: `http://127.0.0.1:${originPort}` });
    proxy.listen(port, '127.0.0.1', () => {
      console.log(`powgate demo running:`);
      console.log(`  site (behind gate): http://127.0.0.1:${port}/protected`);
      console.log(`  origin (not gated): http://127.0.0.1:${originPort}/protected`);
      console.log(`  stats:  http://127.0.0.1:${port}/__powgate/stats`);
      console.log(`  metrics:http://127.0.0.1:${port}/__powgate/metrics`);
      console.log(`Policy mode: fixed difficulty ${difficulty} (shadow observation on). Ctrl+C to stop.`);
    });
    process.on('SIGINT', () => { proxy.close(); origin.close(); process.exit(0); });
  });
}

function cmdProxy(args) {
  const policy = args.policy ? loadPolicy(args.policy) : {};
  const gateOpts = buildGateOptions(policy);
  const port = Number(args.port || policy.port || 8787);
  const host = args.host || policy.host || '0.0.0.0';
  const upstream = args.upstream || policy.upstream;
  const upstreams = policy.upstreams;
  if (!upstream && !upstreams) throw new Error('powgate: set --upstream <url> or upstream(s) in the policy file');
  const gate = new Gate(gateOpts);
  const server = createProxyServer({ gate, upstream, upstreams });
  server.listen(port, host, () => {
    console.log(`powgate proxy listening on http://${host}:${port} -> ${upstream || JSON.stringify(upstreams)}`);
    console.log(`difficulty=${gate.difficulty} adaptive=${gate.adaptive.enabled ? (gate.adaptive.shadow ? 'shadow' : 'on') : 'off'}`);
  });
}

function cmdSim(args) {
  const base = Number(args.difficulty || 4);
  const rows = simulate({ base, min: base, max: Math.min(6, base + 1), enabled: true });
  console.log(formatSimTable(rows));
  console.log('\nSynthetic model: human 120 buckets x4 (d4 98.5%/100ms, d5 95%/1600ms);');
  console.log('naive-bot 60x8 (35%/2%); smart-bot 20x10 (98%/98%). Violations approximated by consecutive failures.');
}

function cmdCheck(args) {
  if (!args.policy) throw new Error('powgate check: --policy <file.json> required');
  const policy = loadPolicy(args.policy);
  const gateOpts = buildGateOptions(policy);
  const gate = new Gate(gateOpts);
  const adaptive = normalizeAdaptive(gate.adaptive);
  if (!policy.upstream && !policy.upstreams && !policy.allowNoUpstream) {
    console.log('note: no upstream/upstreams in policy (required for `powgate proxy`)');
  }
  console.log(JSON.stringify({
    ok: true, baseDifficulty: gate.difficulty, adaptive: {
      enabled: adaptive.enabled, shadow: adaptive.shadow, min: adaptive.min, max: adaptive.max,
    }, upstream: policy.upstream || null, upstreams: policy.upstreams ? Object.keys(policy.upstreams) : [],
  }, null, 2));
}

function cmdSolve(args) {
  if (!args.nonce || !args.difficulty) throw new Error('powgate solve: --nonce <hex> --difficulty <n>');
  const t0 = Date.now();
  const counter = solvePow(String(args.nonce), Number(args.difficulty));
  console.log(JSON.stringify({ counter, ms: Date.now() - t0 }));
}

const args = parseArgs(process.argv.slice(2));
const cmd = args._[0] || 'help';

if (args.version || cmd === '--version') { console.log(pkg.version); process.exit(0); }
try {
  if (cmd === 'demo') cmdDemo(args);
  else if (cmd === 'proxy') cmdProxy(args);
  else if (cmd === 'sim') cmdSim(args);
  else if (cmd === 'check') cmdCheck(args);
  else if (cmd === 'solve') cmdSolve(args);
  else {
    console.log(`adaptive-pow-gate ${pkg.version}

Usage:
  powgate demo   [--port 8787] [--difficulty 4]         Local demo (origin + gated proxy, in-memory)
  powgate proxy  --upstream <url> [--port 8787]        Reverse proxy in front of any site
                 [--policy file.json] [--host 0.0.0.0]
  powgate sim    [--difficulty 4]                      Offline policy simulation table
  powgate check  --policy file.json                    Validate a policy file
  powgate solve  --nonce <hex> --difficulty <n>        Solve a PoW locally (testing)`);
  }
} catch (err) {
  console.error(String(err && err.message ? err.message : err));
  process.exit(1);
}
