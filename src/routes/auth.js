import { Router } from 'express';
import { passport } from '../auth/passport.js';
import { hashPassword } from '../auth/password.js';
import { User } from '../models/User.js';
import { config } from '../config.js';
import { audit } from '../logger.js';
import { ipLimiter, accountLimiter, accountKey } from '../security.js';

export const authRouter = Router();

/**
 * Runs a Passport strategy and writes one audit event for every outcome.
 * OAuth libraries THROW on state/nonce/PKCE/ID-token validation errors; for callbacks we treat
 * those as a failed login (403-style redirect + audit), not a 500 - they are what an attack looks like.
 */
const authenticate = (strategy, failureUrl) => (req, res, next) =>
  passport.authenticate(strategy, (err, user, info) => {
    const isOAuth = strategy !== 'local';
    if (err && !isOAuth) return next(err);
    if (err || !user) {
      // err.error = IdP error (e.g. invalid_grant); openid-client puts "state missing / bad state / bad issuer" in err.cause (err.code is the same for all).
      const reason = err ? (err.error ?? err.cause?.message ?? err.message) : (info?.message ?? 'invalid_credentials');
      if (err) req.log.warn({ err }, 'oauth callback rejected');
      audit(req, 'auth.login.failure', { method: strategy, reason, email: isOAuth ? undefined : req.body.email });
      return res.redirect(failureUrl);
    }
    req.login(user, (loginErr) => {
      if (loginErr) return next(loginErr);
      if (!isOAuth) accountLimiter.resetKey(accountKey(req)); // a typo after a good login must not lock the user out
      audit(req, info?.linked ? 'auth.link' : 'auth.login.success', { method: strategy, userId: user.id });
      res.redirect('/');
    });
  })(req, res, next);

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Trust boundary: accept exactly two strings with sane sizes, or nothing.
 * Arrays/objects (`email[]=a&email[]=b`) are rejected instead of coerced; the 128-char cap
 * stops multi-KB passwords from being fed to argon2 (CPU/memory DoS).
 * minPassword: NIST SP 800-63B-4, 15+ chars when a password is the only factor (not enforced at login).
 */
function readCredentials(body, minPassword) {
  const { email, password } = body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') return null;
  const normalized = email.trim().toLowerCase();
  if (normalized.length > 254 || !EMAIL_RE.test(normalized)) return null;
  if (password.length < minPassword || password.length > 128) return null;
  return { email: normalized, password };
}

authRouter.post('/register', ipLimiter, async (req, res, next) => {
  const creds = readCredentials(req.body, 15);
  if (!creds) {
    audit(req, 'auth.register.failure', { reason: 'invalid_input' });
    return res.redirect('/?error=register');
  }
  // Always hash first, so "email taken" and "new email" take the same time.
  const passwordHash = await hashPassword(creds.password);
  let user;
  try {
    // The unique index decides, not a prior exists() check: two parallel sign-ups could both pass that check.
    user = await User.create({ email: creds.email, passwordHash });
  } catch (err) {
    if (err.code !== 11000) throw err;
    audit(req, 'auth.register.failure', { reason: 'email_exists', email: creds.email });
    return res.redirect('/?error=register'); // same response as invalid input: no account enumeration
  }
  audit(req, 'auth.register.success', { userId: user.id });
  req.login(user, (err) => (err ? next(err) : res.redirect('/')));
});

authRouter.post(
  '/login',
  ipLimiter,
  (req, res, next) => {
    const creds = readCredentials(req.body, 1);
    if (!creds) {
      audit(req, 'auth.login.failure', { method: 'local', reason: 'invalid_input' });
      return res.redirect('/?error=login');
    }
    req.body = creds;
    next();
  },
  accountLimiter,
  authenticate('local', '/?error=login'),
);

// POST, not GET: a GET logout can be triggered by any <img src> on another site.
authRouter.post('/logout', (req, res, next) => {
  const userId = req.user?.id;
  req.logout((err) => {
    if (err) return next(err);
    req.session.destroy((err2) => {
      if (err2) return next(err2);
      audit(req, 'auth.logout', { userId });
      res.clearCookie(config.cookieName, { httpOnly: true, sameSite: 'lax', secure: config.isProd }); // __Host- cookies are only cleared with matching attributes
      res.redirect('/');
    });
  });
});

/**
 * RFC 9207: GitHub names itself in `iss` on the callback. Another issuer = a response from (or mixed up with) another IdP.
 * Missing `iss` is allowed (GitHub's error redirects may omit it); per-provider callback URLs are the main mix-up defense.
 * Google's `iss` is already enforced by openid-client.
 */
const GITHUB_ISSUER = 'https://github.com/login/oauth';
function checkGitHubIssuer(req, res, next) {
  if (req.query.iss === undefined || req.query.iss === GITHUB_ISSUER) return next();
  audit(req, 'auth.login.failure', { method: 'github', reason: 'iss_mismatch' });
  res.redirect('/?error=oauth');
}

for (const name of ['google', 'github']) {
  if (!config[name]) continue;
  // Checked per request: configurePassport() can disable a provider after these routes are registered (Google outage at startup).
  const enabled = (req, res, next) => (config[name] ? next() : next('router'));
  const callback = authenticate(name, '/?error=oauth');
  authRouter.get(`/${name}`, enabled, passport.authenticate(name));
  authRouter.get(`/${name}/callback`, enabled, name === 'github' ? [checkGitHubIssuer, callback] : callback);
}
