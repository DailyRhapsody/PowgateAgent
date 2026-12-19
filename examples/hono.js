import { Hono } from 'hono';
import { createHonoMiddleware } from 'adaptive-pow-gate';

const app = new Hono();

app.use('*', createHonoMiddleware({
  secret: process.env.POWGATE_SECRET || 'hono-example-secret-0123456789',
  difficulty: 4,
}));

app.get('/', (c) => c.html('<!doctype html><meta charset="utf-8"><title>Example</title><h1>Hello from Hono</h1>'));

export default app;
