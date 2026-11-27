import pino from 'pino';
import { pinoHttp } from 'pino-http';
import { authEvents } from './metrics.js';

// JSON lines on stdout: the platform (Docker, Render, Grafana Loki...) collects and indexes them.
export const logger = pino({ level: process.env.LOG_LEVEL ?? 'info' });

export const httpLogger = pinoHttp({
  logger,
  // Log only what we need. Default serializers include all headers (Cookie, Set-Cookie)
  // and the full URL, whose query string holds the OAuth `code` and `state` on callbacks.
  serializers: {
    req: (req) => ({ id: req.id, method: req.method, path: req.url.split('?')[0] }),
    res: (res) => ({ statusCode: res.statusCode }),
  },
});

/**
 * Audit event: one stable `event` name per security-relevant action so alerts can query it.
 * Never pass passwords, tokens, codes or session IDs here.
 */
export const audit = (req, event, fields = {}) => {
  authEvents.inc({ event, method: fields.method ?? '' });
  req.log.info({ audit: true, event, ip: req.ip, ...fields });
};
