// Runs before each test file's imports: config.js reads env at import time. Never loads the real .env.
import { randomBytes } from 'node:crypto';

Object.assign(process.env, {
  NODE_ENV: 'test',
  LOG_LEVEL: 'info', // audit lines are asserted on; tests/helpers.js silences the output
  BASE_URL: 'http://localhost:3000',
  MONGODB_URI: process.env.TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/oauth-auth-lab-test',
  SESSION_SECRET: randomBytes(48).toString('base64url'),
  // Fake GitHub app: enables the routes; nothing here can reach GitHub successfully.
  GITHUB_CLIENT_ID: 'test-client-id',
  GITHUB_CLIENT_SECRET: 'test-client-secret',
  GITHUB_CALLBACK_URL: 'http://localhost:3000/auth/github/callback',
  GOOGLE_CLIENT_ID: '',
  GOOGLE_CLIENT_SECRET: '',
});
