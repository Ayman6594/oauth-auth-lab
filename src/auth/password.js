import { argon2, randomBytes, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const argon2Async = promisify(argon2);

// OWASP Password Storage Cheat Sheet minimum for argon2id: m=19 MiB, t=2, p=1.
const DEFAULTS = { m: 19456, t: 2, p: 1 };
const b64 = (buf) => buf.toString('base64').replace(/=+$/, ''); // PHC strings use unpadded base64

const derive = (password, salt, { m, t, p }) =>
  argon2Async('argon2id', { message: password, nonce: salt, memory: m, passes: t, parallelism: p, tagLength: 32 });

// Stored as a standard PHC string, so params can be raised later and old hashes still verify.
export async function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = await derive(password, salt, DEFAULTS);
  const { m, t, p } = DEFAULTS;
  return `$argon2id$v=19$m=${m},t=${t},p=${p}$${b64(salt)}$${b64(hash)}`;
}

export async function verifyPassword(stored, password) {
  const [, algo, , params, salt, hash] = stored.split('$');
  if (algo !== 'argon2id') return false;
  const { m, t, p } = Object.fromEntries(params.split(',').map((kv) => kv.split('=')).map(([k, v]) => [k, Number(v)]));
  const expected = Buffer.from(hash, 'base64');
  const actual = await derive(password, Buffer.from(salt, 'base64'), { m, t, p });
  return timingSafeEqual(actual, expected); // constant-time: no timing leak on partial matches
}

// Verified against when the email doesn't exist, so "unknown user" takes as long as "wrong password".
export const DUMMY_HASH = await hashPassword(randomBytes(16).toString('hex'));
