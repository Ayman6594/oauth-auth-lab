import mongoose from 'mongoose';
import { config } from './config.js';
import { configurePassport } from './auth/passport.js';
import { createApp } from './app.js';

await mongoose.connect(config.mongoUri);
await configurePassport();
createApp().listen(config.port, () => console.log(`listening on http://localhost:${config.port}`));
