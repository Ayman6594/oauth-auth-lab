import { jest } from '@jest/globals';
import request from 'supertest';

// Google is configured, but discovery fails like the ENOTFOUND seen in Phase 4.
// ESM mocks must be registered before the app modules are imported, hence the dynamic imports below.
Object.assign(process.env, {
  GOOGLE_CLIENT_ID: 'test-google-id',
  GOOGLE_CLIENT_SECRET: 'test-google-secret',
  GOOGLE_CALLBACK_URL: 'http://localhost:3000/auth/google/callback',
});
const dnsError = Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } });
jest.unstable_mockModule('openid-client', () => ({
  discovery: jest.fn().mockRejectedValue(dnsError),
  randomState: jest.fn(),
  randomNonce: jest.fn(),
}));

const { setup, teardown, captureLogs, post } = await import('./helpers.js');
const { config } = await import('../src/config.js');

let app, logs;
afterAll(teardown);

test('the app still starts when Google discovery fails; only Google is disabled', async () => {
  logs = captureLogs();
  app = await setup(); // calls configurePassport(): must not throw

  expect(config.google).toBeNull();
  expect(logs.all()).toContainEqual(expect.objectContaining({ level: 50, msg: expect.stringMatching(/google/i) }));
  expect((await request(app).get('/providers')).body).toEqual({ google: false, github: true });
  expect((await request(app).get('/auth/google')).status).toBe(404);

  // Local login is unaffected.
  const res = await post(request(app), '/auth/register', { email: 'up@lab.test', password: 'correct horse battery staple' });
  expect(res.headers.location).toBe('/');
});
