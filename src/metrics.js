import http from 'node:http';
import client from 'prom-client';
import mongoose from 'mongoose';

export const registry = new client.Registry();
client.collectDefaultMetrics({ register: registry }); // CPU, memory, event-loop lag, GC

// Labels must stay a small fixed set: never IP, email or free-text reasons (each new value = a new time series).
// Per-IP or per-account detail lives in the audit logs, which carry the same `event` name.
export const authEvents = new client.Counter({
  name: 'auth_events_total',
  help: 'Audit events (logins, registrations, CSRF blocks, rate limits) by event and login method',
  labelNames: ['event', 'method'],
  registers: [registry],
});
// Alerts use increase(): a series that appears with value 1 has no earlier sample, so its first failure would be missed.
for (const method of ['local', 'github', 'google']) authEvents.labels('auth.login.failure', method).inc(0);

// Same signal as /health, read at scrape time: a running process with no DB still can't serve logins.
new client.Gauge({
  name: 'mongodb_connected',
  help: '1 if the MongoDB connection is up, else 0',
  registers: [registry],
  collect() {
    this.set(mongoose.connection.readyState === 1 ? 1 : 0);
  },
});

// Separate port, never the public one: metrics reveal traffic, error rates and versions. Only Prometheus on the
// internal Docker network can reach it; the platform's router (Render) only forwards PORT.
export const startMetricsServer = (port) =>
  http
    .createServer(async (req, res) => {
      if (req.method !== 'GET' || req.url !== '/metrics') return res.writeHead(404).end();
      res.writeHead(200, { 'Content-Type': registry.contentType }).end(await registry.metrics());
    })
    .listen(port);
