// LAB: why password hashing algorithm choice matters. Measures guesses/second on THIS machine.
// Run from the repo root: node attacks/hash-cost.mjs
import { createHash } from 'node:crypto';
import { hashPassword } from '../src/auth/password.js';

const md5 = (s) => createHash('md5').update(s).digest('hex');

// 1. Unsalted fast hashes leak equality: same password -> same hash (rainbow tables, "who reuses what").
console.log('md5("Winter2026!") twice     :', md5('Winter2026!'), '|', md5('Winter2026!'));
console.log('argon2id("Winter2026!") twice:', (await hashPassword('Winter2026!')).slice(30, 52), '|', (await hashPassword('Winter2026!')).slice(30, 52));

// 2. Guessing speed on one CPU core.
let n = 0;
let end = performance.now() + 1000;
while (performance.now() < end) { md5(`guess${n}`); n++; }
const md5Rate = n;

n = 0;
end = performance.now() + 3000;
while (performance.now() < end) { await hashPassword(`guess${n}`); n++; }
const argonRate = n / 3;

const space = 36 ** 8; // 8 chars, lowercase + digits
const fmt = (sec) => (sec < 86400 ? `${(sec / 3600).toFixed(1)} hours` : `${(sec / 86400 / 365).toFixed(1)} years`);
console.table({
  md5: { 'guesses/sec (1 core)': Math.round(md5Rate), 'all 8-char [a-z0-9] (1 core)': fmt(space / md5Rate), 'with 1 GPU (~10,000x md5)': fmt(space / (md5Rate * 1e4)) },
  argon2id: { 'guesses/sec (1 core)': Math.round(argonRate), 'all 8-char [a-z0-9] (1 core)': fmt(space / argonRate), 'with 1 GPU (~10,000x md5)': 'memory-hard: GPUs gain little' },
});
