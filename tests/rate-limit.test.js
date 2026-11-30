import request from 'supertest';
import { setup, teardown, captureLogs, post } from './helpers.js';

// Own file = fresh in-memory counters. Every request here comes from the same IP (::ffff:127.0.0.1).
const PW = 'correct horse battery staple';
let app, logs, sent = 0; // requests that reached the IP limiter (20 per window)

const login = async (email, password = 'wrong password', headers = {}) => {
  sent++;
  return (await post(request(app), '/auth/login', { email, password }).set(headers)).status;
};

beforeAll(async () => {
  logs = captureLogs();
  app = await setup();
  sent++;
  await post(request(app), '/auth/register', { email: 'bob@lab.test', password: PW });
});
afterAll(teardown);
beforeEach(() => logs.clear());

describe('per-account limiter (5 failures / 15 min)', () => {
  test('blocks the 6th failure, counting case/space variants as the same account', async () => {
    const statuses = [];
    for (const e of ['victim@lab.test', 'VICTIM@lab.test', ' victim@lab.test', 'Victim@Lab.Test', 'victim@LAB.test', 'victim@lab.test']) {
      statuses.push(await login(e));
    }
    expect(statuses).toEqual([302, 302, 302, 302, 302, 429]);
    expect(logs.audit()).toContainEqual(expect.objectContaining({ event: 'security.rate_limited', limiter: 'account' }));
  });

  test('another account is not affected', async () => {
    expect(await login('other@lab.test')).toBe(302);
  });

  test('a successful login resets the account counter', async () => {
    for (let i = 0; i < 4; i++) expect(await login('bob@lab.test')).toBe(302);
    expect(await login('bob@lab.test', PW)).toBe(302);
    expect(logs.audit()).toContainEqual(expect.objectContaining({ event: 'auth.login.success' }));
    // After the reset bob gets a full 5 failures again (a typo after logging in must not lock him out).
    const after = [];
    for (let i = 0; i < 5; i++) after.push(await login('bob@lab.test'));
    expect(after).toEqual([302, 302, 302, 302, 302]);
  });
});

describe('per-IP limiter (20 requests / 15 min)', () => {
  test('blocks the 21st request; a spoofed X-Forwarded-For does not help', async () => {
    let i = 0;
    while (sent < 20) expect(await login(`spray${i++}@lab.test`, 'pw', { 'X-Forwarded-For': `10.0.0.${i}` })).toBe(302);
    expect(await login('fresh@lab.test', 'pw', { 'X-Forwarded-For': '10.9.9.9' })).toBe(429);
    expect(logs.audit()).toContainEqual(expect.objectContaining({ event: 'security.rate_limited', limiter: 'ip' }));
  });
});

describe('general limiter (300 requests / 15 min, all routes but /health)', () => {
  test('blocks a flood from one IP; health probes still pass', async () => {
    let status, n = sent; // earlier login requests already count toward the 300
    while (n++ < 301 && (status = (await request(app).get('/providers')).status) === 200);
    expect(status).toBe(429);
    expect(logs.audit()).toContainEqual(expect.objectContaining({ event: 'security.rate_limited', limiter: 'general' }));
    expect((await request(app).get('/health')).status).toBe(200);
  });
});
