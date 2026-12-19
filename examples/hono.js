import { Hono } from 'hono';
import { createHonoMiddleware } from 'adaptive-pow-gate';

const app = new Hono();

// Module-scope secret (Node/Bun/Deno). On Cloudflare Workers build the middleware
// from `c.env` inside a handler or a lazy factory instead of process.env.
app.use('*', createHonoMiddleware({
  secret: process.env.POWGATE_SECRET,
  difficulty: 4,
  clientIpHeader: 'cf-connecting-ip', // only if deployed on Cloudflare Workers
}));

app.get('/', (c) => c.html('<!doctype html><meta charset="utf-8"><title>Example</title><h1>Hello from Hono</h1>'));

export default app;
