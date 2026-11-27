import request from 'supertest';
import mongoose from 'mongoose';
import { setup, teardown, captureLogs } from './helpers.js';

let app, logs;

beforeAll(async () => {
  logs = captureLogs();
  app = await setup();
});
afterAll(teardown);

test('200 when MongoDB is connected; no session, no log line, no caching', async () => {
  logs.clear();
  const res = await request(app).get('/health');
  expect(res.status).toBe(200);
  expect(res.body).toEqual({ status: 'ok' });
  expect(res.headers['set-cookie']).toBeUndefined();
  expect(res.headers['cache-control']).toBe('no-store');
  expect(logs.all()).toHaveLength(0);
});

test('503 when MongoDB is down, so the orchestrator stops sending traffic', async () => {
  // connect-mongo creates its TTL index right after connecting; cutting the DB mid-way would fail that, not /health.
  const sessions = mongoose.connection.db.collection('sessions');
  const ready = () => sessions.indexExists('expires_1').catch(() => false); // throws until the collection exists
  while (!(await ready())) await new Promise((r) => setTimeout(r, 50));
  await mongoose.disconnect();
  const res = await request(app).get('/health');
  expect(res.status).toBe(503);
  expect(res.body).toEqual({ status: 'unavailable' });
});
