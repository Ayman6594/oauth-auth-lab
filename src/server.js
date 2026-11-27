import mongoose from 'mongoose';
import { config } from './config.js';
import { logger } from './logger.js';
import { configurePassport } from './auth/passport.js';
import { createApp } from './app.js';
import { startMetricsServer } from './metrics.js';

await mongoose.connect(config.mongoUri);
await configurePassport();
const server = createApp().listen(config.port, () => logger.info({ port: config.port, origin: config.origin }, 'listening'));
if (config.metricsPort) startMetricsServer(config.metricsPort).unref(); // unref: never delays graceful shutdown

// `docker stop` / a deploy sends SIGTERM. As PID 1 in a container Node ignores it by default and gets SIGKILLed after 10 s,
// cutting requests mid-way. Instead: stop accepting connections, let in-flight requests finish, close the DB, exit.
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.once(signal, () => {
    logger.info({ signal }, 'shutting down');
    server.close(() => mongoose.disconnect().then(() => process.exit(0)));
    server.closeIdleConnections(); // keep-alive sockets would otherwise hold close() open
    setTimeout(() => process.exit(1), 8000).unref(); // never outlive Docker's 10 s grace period
  });
}
