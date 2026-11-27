import helmet from 'helmet';
import { rateLimit, ipKeyGenerator } from 'express-rate-limit';
import { config } from './config.js';
import { audit } from './logger.js';

export const securityHeaders = [
  helmet({
    contentSecurityPolicy: {
      directives: {
        // Only our own scripts; no inline JS, so an injected <script> won't run.
        // Helmet's defaults also allow inline/https: styles and https: fonts; we use neither (injected CSS can leak page data).
        styleSrc: ["'self'"],
        fontSrc: ["'self'"],
        // http://localhost would be broken by upgrade-insecure-requests, so prod only.
        upgradeInsecureRequests: config.isProd ? [] : null,
      },
    },
  }),
  // Helmet doesn't set this: deny powerful browser features we never use.
  (req, res, next) => {
    res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    next();
  },
];

/**
 * CSRF defense without tokens: browsers send `Sec-Fetch-Site` on every request and `Origin`
 * on every cross-origin POST, and a page on another site can't forge either.
 * (OWASP CSRF Cheat Sheet: "Fetch Metadata" + "Verifying Origin".) Missing headers = rejected.
 */
export function sameOriginOnly(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const site = req.get('sec-fetch-site');
  if (site ? site === 'same-origin' : req.get('origin') === config.origin) return next();
  audit(req, 'security.csrf_blocked', { path: req.path, secFetchSite: site, origin: req.get('origin') });
  res.status(403).json({ error: 'forbidden' });
}

const tooMany = (req, res, next, options) => {
  audit(req, 'security.rate_limited', { path: req.path, limiter: options.identifier });
  res.status(429).send('Too many attempts. Try again in 15 minutes.');
};

// shortcut: in-memory counters reset on restart and aren't shared between instances; use a Redis/Mongo store when scaling out.
const window = 15 * 60 * 1000;

// Per IP: slows one machine hammering login/register (brute force, mass registration).
export const ipLimiter = rateLimit({
  windowMs: window,
  limit: 20,
  identifier: 'ip',
  keyGenerator: (req) => ipKeyGenerator(req.ip),
  handler: tooMany,
});

// Per account: stops a botnet spreading guesses for ONE email across many IPs. Only failures count.
export const accountLimiter = rateLimit({
  windowMs: window,
  limit: 5,
  identifier: 'account',
  keyGenerator: (req) => `acct:${String(req.body?.email ?? '').trim().toLowerCase()}`,
  requestWasSuccessful: (req) => req.isAuthenticated(),
  skipSuccessfulRequests: true,
  handler: tooMany,
});
