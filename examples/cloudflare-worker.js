// Cloudflare Worker example (ES modules). Deploy with wrangler:
//   wrangler deploy examples/cloudflare-worker.js --main examples/cloudflare-worker.js
// Secret: wrangler secret put POWGATE_SECRET
import { createFetchGate } from 'adaptive-pow-gate';

// Cache per isolate so counters survive across requests; env secrets are only
// available per request, so build lazily on first use.
let cached = null;

function getGate(env) {
  if (!cached) {
    cached = createFetchGate({
      secret: env.POWGATE_SECRET,
      difficulty: 4,
      siteName: 'example.com',
      adminToken: env.POWGATE_ADMIN_TOKEN,
      // For consistent limits across isolates, pass a RedisStore backed by Upstash REST.
    });
  }
  return cached;
}

export default {
  async fetch(request, env) {
    const { wrap } = getGate(env);
    return wrap(async () => new Response(
      '<!doctype html><meta charset="utf-8"><title>Example</title><h1>Hello from the origin</h1>',
      { headers: { 'content-type': 'text/html; charset=utf-8' } },
    ))(request);
  },
};
