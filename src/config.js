// Fail fast: an auth service must never start half-configured.
const env = process.env;

for (const key of ['MONGODB_URI', 'SESSION_SECRET']) {
  if (!env[key]) throw new Error(`Missing required env var ${key} (see .env.example)`);
}
if (env.SESSION_SECRET.length < 32 || env.SESSION_SECRET === 'change-me') {
  throw new Error('SESSION_SECRET must be a random string of at least 32 characters');
}

// A provider is enabled only if its client ID and secret are both set.
const provider = (name) =>
  env[`${name}_CLIENT_ID`] && env[`${name}_CLIENT_SECRET`]
    ? {
        clientId: env[`${name}_CLIENT_ID`],
        clientSecret: env[`${name}_CLIENT_SECRET`],
        callbackURL: env[`${name}_CALLBACK_URL`],
      }
    : null;

export const config = {
  isProd: env.NODE_ENV === 'production',
  port: Number(env.PORT ?? 3000),
  mongoUri: env.MONGODB_URI,
  sessionSecret: env.SESSION_SECRET,
  google: provider('GOOGLE'),
  github: provider('GITHUB'),
};
