import express from 'express';
import { createNodeMiddleware } from 'adaptive-pow-gate';

const app = express();

app.use(createNodeMiddleware({
  secret: process.env.POWGATE_SECRET,
  difficulty: 4,
  adminToken: process.env.POWGATE_ADMIN_TOKEN,
  trustedProxies: ['127.0.0.1', '::1'],
  rateLimit: { limit: 120, windowMs: 60_000 },
}));

app.get('/', (_req, res) => {
  res.type('html').send('<!doctype html><meta charset="utf-8"><title>Example</title><h1>Hello from Express</h1>');
});

app.post('/api/echo', express.json(), (req, res) => res.json({ echo: req.body }));

const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`express example on http://127.0.0.1:${port}`));
