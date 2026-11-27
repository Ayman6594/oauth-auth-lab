import request from 'supertest';
import { setup, teardown, captureLogs, post } from './helpers.js';
import { authEvents, startMetricsServer } from '../src/metrics.js';

let app;
const count = async (event, method) =>
  (await authEvents.get()).values.find((v) => v.labels.event === event && v.labels.method === method)?.value;

beforeAll(async () => {
  captureLogs();
  app = await setup();
});
afterAll(teardown);

test('login-failure series exist at 0 before any failure (so increase() sees the first one)', async () => {
  expect(await count('auth.login.failure', 'github')).toBe(0);
});

test('every audit event is counted by event and method', async () => {
  const before = (await count('auth.login.failure', 'local')) ?? 0;
  await post(request(app), '/auth/login', { email: 'nobody@lab.test', password: 'wrong password 123' });
  expect(await count('auth.login.failure', 'local')).toBe(before + 1);
});

test('the public app does not expose /metrics', async () => {
  expect((await request(app).get('/metrics')).status).toBe(404);
});

test('the internal metrics server serves Prometheus text format, and nothing else', async () => {
  const server = startMetricsServer(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const res = await fetch(`${base}/metrics`);
    expect(res.headers.get('content-type')).toMatch(/^text\/plain/);
    const body = await res.text();
    expect(body).toMatch(/auth_events_total\{event="auth.login.failure",method="local"\} \d+/);
    expect(body).toContain('process_cpu_seconds_total');
    expect(body).toContain('mongodb_connected 1');
    expect((await fetch(`${base}/`)).status).toBe(404);
  } finally {
    server.close();
  }
});
