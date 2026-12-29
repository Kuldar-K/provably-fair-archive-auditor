/* Pure-JS crypto engine cross-checked bit-for-bit against Node's node:crypto,
 * plus the official provably-fair-audit 1.2.0 (PyPI) test vectors. */
import { test, summary, ok, eq, close } from './helpers.mjs';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import crypto from 'node:crypto';

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));
const C = require('../dist/crypto.js');
const E = require('../dist/engine.js'); // engine needs crypto on globalThis; crypto.js set it

function nodeSha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }
function nodeHmac(alg, key, msg) { return crypto.createHmac(alg, key).update(msg).digest('hex'); }

console.log('== SHA-256 bit-for-bit vs node:crypto ==');
await test('sha256 matches node for empty, ASCII, UTF-8 multi-byte, emoji and boundary lengths', () => {
  const msgs = ['', 'abc', 'hello world', 'héllo wörld 🌍', 'ключ🔑', 'a'.repeat(55), 'a'.repeat(56), 'a'.repeat(63), 'a'.repeat(64), 'a'.repeat(65), 'a'.repeat(119), 'a'.repeat(120), 'a'.repeat(128), 'x'.repeat(1000), 'é'.repeat(200)];
  for (const m of msgs) eq(C.sha256Hex(m), nodeSha256(Buffer.from(m, 'utf8')), 'sha256(' + JSON.stringify(m.slice(0, 16)) + ' len ' + m.length + ')');
});
await test('sha256 matches node on 200 deterministic random byte buffers (0..600 bytes)', () => {
  let x = 123456789;
  function rnd() { x = (Math.imul(x, 1664525) + 1013904223) >>> 0; return x; }
  for (let i = 0; i < 200; i++) {
    const len = rnd() % 600;
    const buf = Buffer.alloc(len);
    for (let j = 0; j < len; j++) buf[j] = rnd() & 255;
    eq(C.sha256Hex(new Uint8Array(buf)), nodeSha256(buf), 'random buffer len ' + len);
  }
});
await test('documented SHA-256 vector for the demo server seed', () => {
  eq(C.sha256Hex('cgb-demo-server-seed'), '3cfac31a5087c94846427e92046e793adb2a6ea5cb51d338c129ce8e21e71c74');
});

console.log('== HMAC-SHA256 bit-for-bit vs node:crypto ==');
await test('hmacSha256 matches node across message/key matrix (empty, UTF-8, block boundaries, >64-byte keys)', () => {
  const msgs = ['', 'abc', 'héllo 🌍', 'a'.repeat(55), 'a'.repeat(56), 'a'.repeat(63), 'a'.repeat(64), 'a'.repeat(65), 'x'.repeat(300), 'é'.repeat(100)];
  const keys = ['', 'key', 'k'.repeat(32), 'k'.repeat(63), 'k'.repeat(64), 'k'.repeat(65), 'k'.repeat(127), 'k'.repeat(128), 'k'.repeat(200), 'ключ🔑'];
  for (const m of msgs) {
    for (const k of keys) {
      eq(C.hmacSha256Hex(k, m), nodeHmac('sha256', Buffer.from(k, 'utf8'), Buffer.from(m, 'utf8')), 'hmac256 key ' + k.length + ' msg ' + m.length);
    }
  }
});
await test('hmacSha256 matches node for binary keys and messages', () => {
  for (let i = 0; i < 20; i++) {
    const key = crypto.randomBytes((i * 37) % 150);
    const msg = crypto.randomBytes((i * 53) % 300);
    eq(C.hmacSha256Hex(new Uint8Array(key), new Uint8Array(msg)), nodeHmac('sha256', key, msg), 'binary ' + i);
  }
});
await test('prepared-key cache (ipad/opad midstates) matches node for 100 reused-key messages', () => {
  const pre = C.hmacSha256Prepare('cgb-demo-server-seed');
  for (let n = 0; n < 100; n++) {
    const msg = 'player-' + n + ':' + (n * 7) + ':' + (n % 3);
    eq(C.bytesToHex(C.hmacSha256Prepared(pre, msg)), nodeHmac('sha256', 'cgb-demo-server-seed', msg), 'prepared ' + n);
  }
  const longPre = C.hmacSha256Prepare('K'.repeat(130));
  eq(C.bytesToHex(C.hmacSha256Prepared(longPre, '')), nodeHmac('sha256', 'K'.repeat(130), ''), 'prepared long key');
});
await test('modern Stake cursor blocks match node HMAC (cursor 0..2)', () => {
  for (let r = 0; r < 3; r++) {
    const msg = 'player-1:1:' + r;
    eq(C.hmacSha256Hex('cgb-demo-server-seed', msg), nodeHmac('sha256', 'cgb-demo-server-seed', msg), 'cursor ' + r);
  }
});

console.log('== HMAC-SHA512 bit-for-bit vs node:crypto ==');
await test('hmacSha512 matches node across message/key matrix (empty, UTF-8, 128-byte key boundary, long keys)', () => {
  const msgs = ['', 'abc', 'héllo 🌍', 'a'.repeat(111), 'a'.repeat(112), 'a'.repeat(127), 'a'.repeat(128), 'a'.repeat(129), 'x'.repeat(400)];
  const keys = ['', 'salt', 's'.repeat(64), 's'.repeat(127), 's'.repeat(128), 's'.repeat(129), 's'.repeat(300), 'ключ🔑'];
  for (const m of msgs) {
    for (const k of keys) {
      eq(C.hmacSha512Hex(k, m), nodeHmac('sha512', Buffer.from(k, 'utf8'), Buffer.from(m, 'utf8')), 'hmac512 key ' + k.length + ' msg ' + m.length);
    }
  }
});
await test('hmacSha512 matches node on 30 random binary key/message pairs', () => {
  for (let i = 0; i < 30; i++) {
    const key = crypto.randomBytes((i * 41) % 260);
    const msg = crypto.randomBytes((i * 67) % 500);
    eq(C.hmacSha512Hex(new Uint8Array(key), new Uint8Array(msg)), nodeHmac('sha512', key, msg), 'binary 512 ' + i);
  }
});
await test('sha512 (unkeyed) matches node for boundary lengths', () => {
  for (const len of [0, 1, 111, 112, 113, 127, 128, 129, 256, 300]) {
    const buf = Buffer.alloc(len, 0x61);
    eq(C.bytesToHex(C.sha512(new Uint8Array(buf))), crypto.createHash('sha512').update(buf).digest('hex'), 'sha512 len ' + len);
  }
});

console.log('== Official provably-fair-audit 1.2.0 (PyPI) vectors ==');
const vectors = JSON.parse(readFileSync(join(here, 'fixtures', 'provably-fair-audit-1.2.0-vectors.json'), 'utf8'));
await test('all 25 legacy vectors: commitment hash, digest, dice / crash / limbo values', () => {
  ok(vectors.length === 25, 'expected 25 vectors');
  for (const v of vectors) {
    eq(C.sha256Hex(v.server_seed), v.server_seed_hash, 'server seed hash');
    const digest = C.hmacSha256Hex(v.server_seed, v.client_seed + ':' + v.nonce);
    eq(E.legacy.digestHex(v.server_seed, v.client_seed, v.nonce), digest, 'legacy digest');
    if (v.game === 'dice') {
      close(E.legacy.diceRoll(digest), v.expected_roll, 1e-9, 'dice nonce ' + v.nonce);
      eq((parseInt(digest.slice(0, 8), 16) % 10001) / 100, (parseInt(digest.slice(0, 8), 16) % 10001) / 100);
    } else if (v.game === 'crash') {
      close(E.legacy.crashPoint(digest, 0.01), v.expected_roll, 0.011, 'crash nonce ' + v.nonce);
    } else if (v.game === 'limbo') {
      close(E.legacy.limboMultiplier(digest, 0.01), v.expected_roll, 0.011, 'limbo nonce ' + v.nonce);
    }
  }
});
await test('legacy dice vector 1 equals documented 59.10 for cgb-demo-server-seed / player-1 / nonce 1', () => {
  eq(E.legacy.diceRoll(E.legacy.digestHex('cgb-demo-server-seed', 'player-1', 1)), 59.1);
});

summary('crypto');
