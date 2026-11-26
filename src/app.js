import express from 'express';
import session from 'express-session';
import MongoStore from 'connect-mongo';
import mongoose from 'mongoose';
import { config } from './config.js';
import { passport } from './auth/passport.js';
import { authRouter } from './routes/auth.js';

const requireAuth = (req, res, next) =>
  req.isAuthenticated() ? next() : res.status(401).json({ error: 'unauthorized' });

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  // Behind a TLS-terminating proxy (Render/Railway) Express must trust X-Forwarded-Proto to set Secure cookies.
  if (config.isProd) app.set('trust proxy', 1);

  app.use(express.urlencoded({ extended: false, limit: '10kb' }));
  app.use(
    session({
      name: 'sid', // don't advertise the framework (default is connect.sid)
      secret: config.sessionSecret,
      resave: false,
      saveUninitialized: false, // no session (and no cookie) until there is something to store
      store: MongoStore.create({ client: mongoose.connection.getClient() }),
      cookie: {
        httpOnly: true, // JavaScript can't read it -> XSS can't steal it
        sameSite: 'lax', // sent on top-level redirects back from Google/GitHub; 'strict' would break the OAuth callback
        secure: config.isProd, // HTTPS-only in production; localhost is plain HTTP
        maxAge: 8 * 60 * 60 * 1000,
      },
    }),
  );
  app.use(passport.authenticate('session'));

  app.use(express.static('public'));
  app.use('/auth', authRouter);

  app.get('/profile', requireAuth, (req, res) => {
    const { id, email, displayName, providers } = req.user;
    res.json({ id, email, displayName, providers: providers.map((p) => p.provider) });
  });

  app.get('/providers', (req, res) => res.json({ google: !!config.google, github: !!config.github }));

  // Never leak stack traces or internals to the client.
  app.use((err, req, res, next) => {
    console.error(err);
    res.status(500).json({ error: 'internal_error' });
  });

  return app;
}
