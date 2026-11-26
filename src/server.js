import mongoose from 'mongoose';
import { config } from './config.js';
import { logger } from './logger.js';
import { configurePassport } from './auth/passport.js';
import { createApp } from './app.js';

await mongoose.connect(config.mongoUri);
await configurePassport();
createApp().listen(config.port, () => logger.info({ port: config.port, origin: config.origin }, 'listening'));
