import { Router } from 'express';
import { passport } from '../auth/passport.js';
import { hashPassword } from '../auth/password.js';
import { User } from '../models/User.js';
import { config } from '../config.js';

export const authRouter = Router();

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

authRouter.post('/register', async (req, res, next) => {
  const email = String(req.body.email ?? '').trim().toLowerCase();
  const password = String(req.body.password ?? '');
  // shortcut: minimal validation (NIST 800-63B: >=15 chars for password-only auth); Phase 3 adds a schema validator.
  const valid = EMAIL_RE.test(email) && email.length <= 254 && password.length >= 15 && password.length <= 128;
  // Same response for "invalid" and "already exists": don't tell an attacker which emails are registered.
  if (!valid || (await User.exists({ email }))) return res.redirect('/?error=register');

  const user = await User.create({ email, passwordHash: await hashPassword(password) });
  req.login(user, (err) => (err ? next(err) : res.redirect('/')));
});

authRouter.post(
  '/login',
  passport.authenticate('local', { successRedirect: '/', failureRedirect: '/?error=login' }),
);

// POST, not GET: a GET logout can be triggered by any <img src> on another site.
authRouter.post('/logout', (req, res, next) => {
  req.logout((err) => {
    if (err) return next(err);
    req.session.destroy((err2) => {
      if (err2) return next(err2);
      res.clearCookie('sid');
      res.redirect('/');
    });
  });
});

for (const name of ['google', 'github']) {
  if (!config[name]) continue;
  authRouter.get(`/${name}`, passport.authenticate(name));
  authRouter.get(
    `/${name}/callback`,
    passport.authenticate(name, { successRedirect: '/', failureRedirect: '/?error=oauth' }),
  );
}
