import request from 'supertest';
import { setup, teardown, captureLogs, post } from './helpers.js';
import { User } from '../src/models/User.js';

const PW = 'correct horse battery staple';
let app, logs;

beforeAll(async () => {
  logs = captureLogs();
  app = await setup();
});
afterAll(teardown);
beforeEach(() => logs.clear());

const sid = (res) => res.headers['set-cookie']?.find((c) => c.startsWith('sid='))?.split(';')[0];

describe('register', () => {
  test('rejects a password shorter than 15 characters', async () => {
    const res = await post(request(app), '/auth/register', { email: 'short@lab.test', password: 'only-14-chars!' });
    expect(res.headers.location).toBe('/?error=register');
    expect(logs.audit()).toContainEqual(expect.objectContaining({ event: 'auth.register.failure', reason: 'invalid_input' }));
  });

  test('creates the account, stores an argon2id hash and sets a hardened session cookie', async () => {
    const res = await post(request(app), '/auth/register', { email: '  Alice@Lab.TEST ', password: PW });
    expect(res.headers.location).toBe('/');

    const cookie = res.headers['set-cookie'].find((c) => c.startsWith('sid='));
    expect(cookie).toMatch(/HttpOnly/i);
    expect(cookie).toMatch(/SameSite=Lax/i);

    const user = await User.findOne({ email: 'alice@lab.test' }).select('+passwordHash');
    expect(user.passwordHash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    expect(user.passwordHash).not.toContain(PW);
  });

  test('an existing email gets the same response as invalid input (no account enumeration)', async () => {
    const res = await post(request(app), '/auth/register', { email: 'alice@lab.test', password: PW });
    expect(res.headers.location).toBe('/?error=register');
    expect(sid(res)).toBeUndefined();
    expect(logs.audit()).toContainEqual(expect.objectContaining({ event: 'auth.register.failure', reason: 'email_exists' }));
  });

  test('two simultaneous registrations for one email: one succeeds, the other is a normal failure (no 500)', async () => {
    const body = { email: 'race@lab.test', password: PW };
    const results = await Promise.all([post(request(app), '/auth/register', body), post(request(app), '/auth/register', body)]);
    expect(results.map((r) => r.headers.location).sort()).toEqual(['/', '/?error=register']);
  });
});

describe('login, session, logout', () => {
  test('wrong password and unknown email get the identical response', async () => {
    const wrong = await post(request(app), '/auth/login', { email: 'alice@lab.test', password: 'wrong password' });
    const unknown = await post(request(app), '/auth/login', { email: 'nobody@lab.test', password: 'wrong password' });
    for (const res of [wrong, unknown]) {
      expect(res.status).toBe(302);
      expect(res.headers.location).toBe('/?error=login');
      expect(sid(res)).toBeUndefined();
    }
    expect(logs.audit().filter((e) => e.reason === 'invalid_credentials')).toHaveLength(2);
  });

  test('login issues a NEW session id (session fixation) and /profile returns no secrets', async () => {
    const agent = request.agent(app);
    const before = sid(await agent.get('/auth/github')); // the OAuth state creates a pre-login session
    expect(before).toBeDefined();

    const res = await post(agent, '/auth/login', { email: 'alice@lab.test', password: PW });
    expect(res.headers.location).toBe('/');
    expect(sid(res)).toBeDefined();
    expect(sid(res)).not.toBe(before);
    expect(logs.audit()).toContainEqual(expect.objectContaining({ event: 'auth.login.success', method: 'local' }));

    const profile = await agent.get('/profile');
    expect(profile.status).toBe(200);
    expect(profile.headers['cache-control']).toBe('no-store');
    expect(profile.body).toMatchObject({ email: 'alice@lab.test', providers: [] });
    expect(JSON.stringify(profile.body)).not.toMatch(/passwordHash|argon2/);
  });

  test('logout only works as POST and destroys the session', async () => {
    const agent = request.agent(app);
    await post(agent, '/auth/login', { email: 'alice@lab.test', password: PW });

    expect((await agent.get('/auth/logout')).status).toBe(404); // a GET logout could be triggered by <img src>
    expect((await agent.get('/profile')).status).toBe(200);

    const res = await post(agent, '/auth/logout', {});
    expect(res.headers.location).toBe('/');
    expect(res.headers['set-cookie'].join()).toMatch(/sid=;/); // cookie cleared
    expect((await agent.get('/profile')).status).toBe(401);
    expect(logs.audit()).toContainEqual(expect.objectContaining({ event: 'auth.logout' }));
  });

  test('/profile without a session is 401', async () => {
    expect((await request(app).get('/profile')).status).toBe(401);
  });
});
