import request from 'supertest';
import { setup, teardown, captureLogs } from './helpers.js';
import { resolveOAuthUser } from '../src/auth/passport.js';
import { User } from '../src/models/User.js';

let app, logs;

beforeAll(async () => {
  logs = captureLogs();
  app = await setup();
});
afterAll(teardown);
beforeEach(() => logs.clear());

describe('resolveOAuthUser (account resolution)', () => {
  test('a new identity creates a user', async () => {
    const [user] = await resolveOAuthUser(undefined, 'github', '1001', 'new@lab.test', 'New');
    expect(user.providers).toEqual([expect.objectContaining({ provider: 'github', providerId: '1001' })]);
  });

  test('a known identity logs in as the same user', async () => {
    const [user] = await resolveOAuthUser(undefined, 'github', '1001', 'new@lab.test', 'New');
    expect(await User.countDocuments({ 'providers.providerId': '1001' })).toBe(1);
    expect(user.email).toBe('new@lab.test');
  });

  test('REFUSES a new identity whose email belongs to an existing account (pre-account takeover)', async () => {
    await User.create({ email: 'victim@lab.test', passwordHash: 'x' });
    const [user, info] = await resolveOAuthUser(undefined, 'google', 'g-attacker', 'victim@lab.test', 'Evil');
    expect(user).toBe(false);
    expect(info).toEqual({ message: 'email_in_use' });
    expect((await User.findOne({ email: 'victim@lab.test' })).providers).toHaveLength(0);
  });

  test('a logged-in user links a new identity, and only that case is reported as a link', async () => {
    const me = await User.create({ email: 'me@lab.test' });
    const [linked, linkInfo] = await resolveOAuthUser(me, 'google', 'g-me', 'me@gmail.test', 'Me');
    expect(linked.id).toBe(me.id);
    expect(linkInfo).toEqual({ linked: true });

    // Same identity again while logged in: nothing changes, so it is not a link.
    const [again, againInfo] = await resolveOAuthUser(me, 'google', 'g-me', 'me@gmail.test', 'Me');
    expect(again.id).toBe(me.id);
    expect(againInfo?.linked).toBeFalsy();
    expect((await User.findById(me.id)).providers).toHaveLength(1);
  });

  test('refuses to link an identity that belongs to another user', async () => {
    const other = await User.create({ email: 'other@lab.test' });
    const [user, info] = await resolveOAuthUser(other, 'github', '1001', undefined, 'x');
    expect(user).toBe(false);
    expect(info).toEqual({ message: 'identity_linked_elsewhere' });
  });
});

describe('GitHub flow (no network: every case is rejected before the token request)', () => {
  test('GET /auth/github sends state + PKCE (S256) and the exact configured redirect_uri', async () => {
    const res = await request(app).get('/auth/github');
    const url = new URL(res.headers.location);
    expect(url.origin + url.pathname).toBe('https://github.com/login/oauth/authorize');
    expect(url.searchParams.get('state')).toMatch(/^.{16,}$/);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('code_challenge')).toMatch(/^[\w-]{43}$/);
    expect(url.searchParams.get('redirect_uri')).toBe('http://localhost:3000/auth/github/callback');
  });

  test('a Host header cannot change the redirect_uri', async () => {
    const res = await request(app).get('/auth/github').set('Host', 'evil.example').set('X-Forwarded-Host', 'evil.example');
    expect(new URL(res.headers.location).searchParams.get('redirect_uri')).toBe('http://localhost:3000/auth/github/callback');
  });

  const ISS = 'https://github.com/login/oauth';
  const callback = async (query) => {
    const agent = request.agent(app);
    const state = new URL((await agent.get('/auth/github')).headers.location).searchParams.get('state');
    const res = await agent.get('/auth/github/callback').query(query(state));
    expect(res.headers.location).toBe('/?error=oauth');
    expect((await agent.get('/profile')).status).toBe(401);
    return logs.audit().find((e) => e.event === 'auth.login.failure').reason;
  };

  test('missing state is rejected', async () => {
    expect(await callback(() => ({ code: 'c', iss: ISS }))).toBe('Invalid authorization request state.');
  });

  test('tampered state is rejected', async () => {
    expect(await callback((s) => ({ code: 'c', state: `${s}x`, iss: ISS }))).toBe('Invalid authorization request state.');
  });

  test('a callback without any session is rejected', async () => {
    const res = await request(app).get('/auth/github/callback').query({ code: 'c', state: 's', iss: ISS });
    expect(res.headers.location).toBe('/?error=oauth');
    expect(logs.audit()).toContainEqual(expect.objectContaining({ reason: 'Unable to verify authorization request state.' }));
  });

  test('a wrong issuer (RFC 9207 mix-up) is rejected before anything else', async () => {
    expect(await callback((s) => ({ code: 'c', state: s, iss: 'https://evil.example' }))).toBe('iss_mismatch');
  });
});
