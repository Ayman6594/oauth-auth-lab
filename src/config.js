// Fail fast: an auth service must never start half-configured.
const env = process.env;

for (const key of ['MONGODB_URI', 'SESSION_SECRET', 'BASE_URL']) {
  if (!env[key]) throw new Error(`Missing required env var ${key} (see .env.example)`);
}
if (env.SESSION_SECRET.length < 32 || env.SESSION_SECRET === 'change-me') {
  throw new Error('SESSION_SECRET must be a random string of at least 32 characters');
}

const isProd = env.NODE_ENV === 'production';
const origin = new URL(env.BASE_URL).origin;
if (isProd && !origin.startsWith('https://')) throw new Error('BASE_URL must use https in production');

// A provider is enabled only if its client ID and secret are both set.
const provider = (name) => {
  if (!env[`${name}_CLIENT_ID`] || !env[`${name}_CLIENT_SECRET`]) return null;
  const callbackURL = env[`${name}_CALLBACK_URL`];
  // The IdP sends the authorization code to this URL: it must be ours, exactly.
  if (!callbackURL || new URL(callbackURL).origin !== origin) {
    throw new Error(`${name}_CALLBACK_URL must be an absolute URL on ${origin}`);
  }
  return { clientId: env[`${name}_CLIENT_ID`], clientSecret: env[`${name}_CLIENT_SECRET`], callbackURL };
};

export const config = {
  isProd,
  origin,
  port: Number(env.PORT ?? 3000),
  metricsPort: env.METRICS_PORT ? Number(env.METRICS_PORT) : null, // off unless set (docker-compose sets it)
  mongoUri: env.MONGODB_URI,
  sessionSecret: env.SESSION_SECRET,
  // __Host- prefix: browser only accepts it with Secure, Path=/ and no Domain, so a subdomain can't overwrite it.
  cookieName: isProd ? '__Host-sid' : 'sid',
  google: provider('GOOGLE'),
  github: provider('GITHUB'),
};
