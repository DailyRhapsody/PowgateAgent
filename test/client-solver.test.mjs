import assert from 'node:assert/strict';
import vm from 'node:vm';
import { test } from 'node:test';
import { renderChallengePage, solverSource } from '../src/challenge.js';
import { verifyPow } from '../src/sha256.js';

test('inline browser solver finds a valid counter and posts it to the verify endpoint', async () => {
  const html = renderChallengePage({ nonce: 'abcdef0123456789abcdef01', difficulty: 2, verifyPath: '/__powgate/verify', locale: 'en', siteName: 'test' });
  const cfgMatch = html.match(/window\.__POWGATE__=(\{.*?\});<\/script>/s);
  assert.ok(cfgMatch);
  const cfg = JSON.parse(cfgMatch[1]);
  // last inline script is the solver
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
  const inline = scripts[scripts.length - 1];
  assert.equal(inline, solverSource());

  const elements = {};
  for (const id of ['pg-status', 'pg-bar', 'pg-retry']) {
    elements[id] = { textContent: '', style: {}, addEventListener() {}, display: '' };
  }
  let posted = null;
  let reloaded = false;
  const sandbox = {
    window: {
      __POWGATE__: cfg,
      location: { reload() { reloaded = true; } },
    },
    document: { getElementById: (id) => elements[id] || null },
    fetch: async (url, opts) => { posted = { url, opts }; return { ok: true }; },
    setTimeout: (fn) => setTimeout(fn, 0),
  };
  sandbox.window.window = sandbox.window;
  vm.createContext(sandbox);
  vm.runInContext(inline, sandbox, { timeout: 10_000 });

  const deadline = Date.now() + 5000;
  while (!reloaded && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
  assert.ok(posted, 'solver should POST to verify');
  assert.equal(posted.url, '/__powgate/verify');
  const body = JSON.parse(posted.opts.body);
  assert.ok(verifyPow(cfg.nonce, body.counter, cfg.difficulty));
  assert.equal(posted.opts.credentials, 'same-origin');
  assert.ok(reloaded, 'page reloads after successful verification');
  assert.equal(elements['pg-retry'].display, '');
});

test('challenge page is self-contained (no external assets) and localises zh', () => {
  const html = renderChallengePage({ nonce: 'aa', difficulty: 3, verifyPath: '/__powgate/verify', locale: 'zh', siteName: '站' });
  assert.ok(!/<script[^>]+src=/.test(html));
  assert.ok(!/<link[^>]+href=/.test(html));
  assert.match(html, /正在校验浏览器/);
  assert.match(html, /<meta name="robots" content="noindex">/);
});
