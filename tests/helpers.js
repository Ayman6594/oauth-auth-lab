import mongoose from 'mongoose';
import pino from 'pino';
import { config } from '../src/config.js';
import { logger } from '../src/logger.js';
import { configurePassport } from '../src/auth/passport.js';
import { createApp } from '../src/app.js';
import { User } from '../src/models/User.js';

export const ORIGIN = 'http://localhost:3000';

/** Fresh test DB (with the real unique indexes) + app with Passport strategies registered. */
export async function setup() {
  await mongoose.connect(config.mongoUri);
  await mongoose.connection.dropDatabase();
  await User.syncIndexes();
  await configurePassport();
  return createApp();
}

export const teardown = () => mongoose.disconnect();

/**
 * Collects log lines instead of printing them. All child loggers (req.log) share the root logger's stream,
 * so replacing its write() catches every audit event.
 */
export function captureLogs() {
  const lines = [];
  logger[pino.symbols.streamSym].write = (chunk) => lines.push(JSON.parse(chunk));
  return {
    audit: () => lines.filter((l) => l.audit),
    all: () => lines,
    clear: () => (lines.length = 0),
  };
}

/** A same-origin form POST, as the browser sends it from our own page. */
export const post = (agent, path, body) => agent.post(path).set('Origin', ORIGIN).type('form').send(body);
