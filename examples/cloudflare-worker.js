// Cloudflare Worker template (ES modules). This file is a reference template, not a
// deployable project on its own. To deploy:
//   1. create a Worker project:  npm create cloudflare@latest my-powgate && cd my-powgate
//   2. add the dependency:       npm install github:DailyRhapsody/adaptive-pow-gate#v1.1.0
//   3. paste this module as src/index.js (with a wrangler.toml containing name +
//      compatibility_date), then:  npx wrangler secret put POWGATE_SECRET
//   4. npx wrangler deploy
import { createFetchGate } from 'adaptive-pow-gate';

let cached = null;

function getGate(env) {
  if (!cached) {
    cached = createFetchGate({
      secret: env.POWGATE_SECRET,
      difficulty: 4,
      siteName: 'example.com',
      adminToken: env.POWGATE_ADMIN_TOKEN,
      // Cloudflare overwrites cf-connecting-ip at its edge, so it is safe to trust.
      clientIpHeader: 'cf-connecting-ip',
      // For consistent limits across isolates, pass a RedisStore backed by Upstash REST.
    });
  }
  return cached;
}

export default {
  async fetch(request, env, ctx) {
    return getGate(env).wrap(() => new Response(
      '<!doctype html><meta charset="utf-8"><title>Example</title><h1>Hello from the origin</h1>',
      { headers: { 'content-type': 'text/html; charset=utf-8' } },
    ))(request, env, ctx);
  },
};
