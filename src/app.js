import express from 'express';
import session from 'express-session';
import MongoStore from 'connect-mongo';
import mongoose from 'mongoose';
import { config } from './config.js';
import { passport } from './auth/passport.js';
import { authRouter } from './routes/auth.js';
import { httpLogger } from './logger.js';
import { securityHeaders, sameOriginOnly, generalLimiter } from './security.js';

// Not connection.asPromise(): it resolves immediately (with no client) if connect() hasn't been called yet.
const mongoClient = () =>
  mongoose.connection.readyState === 1
    ? Promise.resolve(mongoose.connection.getClient())
    : new Promise((resolve) => mongoose.connection.once('connected', () => resolve(mongoose.connection.getClient())));

const requireAuth =(req, res, next) =>
  req.isAuthenticated() ? next() : res.status(401).json({ error: 'unauthorized' });

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  // Behind a TLS-terminating proxy (Render/Railway) Express must trust X-Forwarded-* for req.ip and Secure cookies.
  if (config.isProd) app.set('trust proxy', 1);

  app.use(securityHeaders); // first: every response gets the headers, including errors and 404s

  // Before the logger and sessions: probes every few seconds must not flood logs or create sessions.
  // 200 only when the app can really serve logins (DB connected). Reveals nothing else.
  app.get('/health', (req, res) => {
    const up = mongoose.connection.readyState === 1;
    res.set('Cache-Control', 'no-store').status(up ? 200 : 503).json({ status: up ? 'ok' : 'unavailable' });
  });

  app.use(httpLogger);
  app.use(generalLimiter); // before body parsing and sessions: a flood is rejected before any DB or IdP work
  app.use(express.urlencoded({ extended: false, limit: '10kb' }));
  app.use(sameOriginOnly); // CSRF gate before anything that changes state
  app.use(
    session({
      name: config.cookieName,
      secret: config.sessionSecret,
      resave: false,
      saveUninitialized: false, // no session (and no cookie) until there is something to store
      // Reuse mongoose's pool; resolve only once it is really connected, so the app can be created before the DB is up.
      store: MongoStore.create({ clientPromise: mongoClient() }),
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
    res.set('Cache-Control', 'no-store'); // personal data: never keep it in browser or proxy caches
    const { id, email, displayName, providers } = req.user;
    res.json({ id, email, displayName, providers: providers.map((p) => p.provider) });
  });

  app.get('/providers', (req, res) => res.json({ google: !!config.google, github: !!config.github }));

  app.use((req, res) => res.status(404).json({ error: 'not_found' }));

  // Full error goes to the log (with the request id); the client gets nothing it could use.
  // 4xx from libraries (e.g. 413 body too large) are client mistakes: warn, so they can't flood error alerts.
  app.use((err, req, res, _next) => {
    if (err.status >= 400 && err.status < 500) {
      req.log.warn({ err }, 'client error');
      return res.status(err.status).json({ error: 'bad_request' });
    }
    req.log.error({ err }, 'unhandled error');
    res.status(500).json({ error: 'internal_error' });
  });

  return app;
}
