import request from 'supertest';
import { setup, teardown, captureLogs, post, ORIGIN } from './helpers.js';

let app, logs;

beforeAll(async () => {
  logs = captureLogs();
  app = await setup();
});
afterAll(teardown);
beforeEach(() => logs.clear());

const creds = { email: 'x@lab.test', password: 'whatever-password' };

describe('security headers', () => {
  test('strict CSP, Permissions-Policy, no framework fingerprint', async () => {
    const res = await request(app).get('/');
    const csp = res.headers['content-security-policy'];
    for (const d of ["default-src 'self'", "script-src 'self'", "style-src 'self'", "font-src 'self'", "object-src 'none'", "frame-ancestors 'self'"]) {
      expect(csp).toContain(d);
    }
    expect(csp).not.toMatch(/unsafe-inline|https:/);
    expect(res.headers['permissions-policy']).toContain('camera=()');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-powered-by']).toBeUndefined();
  });

  test('unknown paths are a JSON 404 with headers too', async () => {
    const res = await request(app).get('/.git/config');
    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: 'not_found' });
    expect(res.headers['content-security-policy']).toBeDefined();
  });
});

describe('CSRF gate (Fetch Metadata + Origin)', () => {
  test.each([
    ['no Origin and no Sec-Fetch-Site (old client / tool)', {}],
    ['Origin of another site', { Origin: 'https://evil.example' }],
    ['Sec-Fetch-Site: cross-site', { 'Sec-Fetch-Site': 'cross-site', Origin: ORIGIN }],
    ['Sec-Fetch-Site: same-site (a sibling subdomain)', { 'Sec-Fetch-Site': 'same-site' }],
  ])('blocks a POST with %s', async (_, headers) => {
    const res = await request(app).post('/auth/login').set(headers).type('form').send(creds);
    expect(res.status).toBe(403);
    expect(logs.audit()).toContainEqual(expect.objectContaining({ event: 'security.csrf_blocked', path: '/auth/login' }));
  });

  test('lets a same-origin POST through', async () => {
    const res = await request(app).post('/auth/login').set('Sec-Fetch-Site', 'same-origin').type('form').send(creds);
    expect(res.status).toBe(302);
  });
});

describe('input validation at the login trust boundary', () => {
  test.each([
    ['NoSQL operators', 'email[$ne]=x&password[$ne]=x'],
    ['repeated params (array)', 'email=a@lab.test&email=b@lab.test&password=whatever-password'],
    ['invalid email', 'email=not-an-email&password=whatever-password'],
    ['password over 128 chars (argon2 DoS)', `email=a@lab.test&password=${'a'.repeat(129)}`],
  ])('rejects %s without touching the database', async (_, body) => {
    const res = await request(app).post('/auth/login').set('Origin', ORIGIN).type('form').send(body);
    expect(res.headers.location).toBe('/?error=login');
    expect(logs.audit()).toContainEqual(expect.objectContaining({ event: 'auth.login.failure', reason: 'invalid_input' }));
  });

  test('a JSON body is not parsed at all', async () => {
    const res = await request(app).post('/auth/login').set('Origin', ORIGIN).send({ email: { $ne: null }, password: { $ne: null } });
    expect(res.headers.location).toBe('/?error=login');
    expect(logs.audit()).toContainEqual(expect.objectContaining({ reason: 'invalid_input' }));
  });

  test('a 10kb+ body is refused as a client error (413), not a server error', async () => {
    const res = await post(request(app), '/auth/login', { email: 'a@lab.test', password: 'x'.repeat(11 * 1024) });
    expect(res.status).toBe(413);
    expect(res.body).toEqual({ error: 'bad_request' }); // no parser details leak
    expect(logs.all().filter((l) => l.level >= 50)).toHaveLength(0); // client mistakes must not fire error alerts
  });
});
