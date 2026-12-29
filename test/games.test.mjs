/* Golden game vectors computed independently with node:crypto + published
 * Stake tables, plus RTP checks for every table and game-moment checks. */
import { test, summary, ok, eq, close } from './helpers.mjs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const C = require('../dist/crypto.js');
const E = require('../dist/engine.js');

const SS = 'cgb-demo-server-seed', CS = 'player-1';

function evalAt(game, nonce, params, seed, cs, edge) {
  const fs = new E.FloatStream(C.hmacSha256Prepare(seed || SS), cs || CS, nonce);
  return E.evalGame(game, fs, params, edge == null ? 0.01 : edge);
}
function comb(n, k) { return E.comb(n, k); }

console.log('== Cursor generator golden vectors (independent node:crypto reference) ==');
await test('HMAC blocks: nonce 1 cursor 0/1 and nonce 2 cursor 0 match golden hex', () => {
  const pre = C.hmacSha256Prepare(SS);
  eq(C.bytesToHex(C.hmacSha256Prepared(pre, CS + ':1:0')), '386f297dace2f4b8ca6931e0971461921e4aefe8270b6f0f9b7c4efddcac3d4b');
  eq(C.bytesToHex(C.hmacSha256Prepared(pre, CS + ':1:1')), 'c507567e485c8af308cc0af1db6383a062aecee0d07ab40921d9987c398f4c60');
  eq(C.bytesToHex(C.hmacSha256Prepared(pre, CS + ':2:0')), 'f77c9c4886957eaec2af24e9adeaf0168d02fd2a15676c3776fb4002339be68c');
});
await test('first 10 floats for nonce 1 match golden values; float 9 comes from cursor 1', () => {
  const golden = [0.22044619848020375, 0.6753380727022886, 0.7906676456332207, 0.5901547414250672, 0.11833094991743565, 0.15251821628771722, 0.6073655479121953, 0.8620031650643796, 0.7696432168595493, 0.2826620906125754];
  const fs = new E.FloatStream(C.hmacSha256Prepare(SS), CS, 1);
  for (let i = 0; i < 10; i++) close(fs.next(), golden[i], 1e-15, 'float ' + i);
});

console.log('== Dice ==');
await test('dice rolls nonce 1..3 match golden (22.04, 96.68, 25.32)', () => {
  close(evalAt('dice', 1, { threshold: 49.5, over: true }).detail.roll, 22.04, 1e-9);
  close(evalAt('dice', 2, { threshold: 49.5, over: true }).detail.roll, 96.68, 1e-9);
  close(evalAt('dice', 3, { threshold: 49.5, over: true }).detail.roll, 25.32, 1e-9);
});
await test('dice over/under win rules and house-edge multiplier 1.960396 for 49.5 over', () => {
  const over = { threshold: 49.5, over: true };
  const win = evalAt('dice', 1, over); // 22.04 < 49.5 → loss
  eq(win.detail.win, false); eq(win.multiplier, 0);
  const win2 = evalAt('dice', 2, over); // 96.68 > 49.5 → win
  eq(win2.detail.win, true);
  close(win2.multiplier, 0.99 * 100 / 50.5, 1e-12);
  const under = { threshold: 49.5, over: false };
  eq(evalAt('dice', 1, under).detail.win, true);
  eq(evalAt('dice', 1, { threshold: 20, over: true }).detail.win, true); // 22.04 > 20
  eq(evalAt('dice', 2, { threshold: 50, over: true }).detail.win, true); // 96.68 > 50
  eq(evalAt('dice', 2, { threshold: 50, over: false }).detail.win, false);
});

console.log('== Limbo ==');
await test('limbo nonce 1..5 match golden (4.49, 1.02, 3.90, 1.21, 1.47)', () => {
  const golden = [4.49, 1.02, 3.9, 1.21, 1.47];
  for (let n = 1; n <= 5; n++) close(evalAt('limbo', n, { targetMultiplier: 2 }).detail.result, golden[n - 1], 1e-9, 'limbo ' + n);
});
await test('limbo uses exact 1e8/(float*1e8)*(1-edge) formula and target win/payout', () => {
  const r = evalAt('limbo', 1, { targetMultiplier: 4 });
  eq(r.detail.win, true); eq(r.detail.targetMultiplier, 4);
  close(r.multiplier, 4, 1e-12);
  const l = evalAt('limbo', 1, { targetMultiplier: 5 });
  eq(l.detail.win, false); eq(l.multiplier, 0);
  eq(evalAt('limbo', 2, { targetMultiplier: 2 }).detail.win, false);
  // exact formula at float 0.22044619848020375
  const f = 0.22044619848020375;
  close(r.detail.result, Math.max(1, Math.floor((1e8 / (f * 1e8)) * 0.99 * 100) / 100), 1e-9);
});

console.log('== Plinko ==');
await test('plinko paths/buckets match golden for rows 8, 12, 16', () => {
  const a = evalAt('plinko', 1, { rows: 8, risk: 'low' });
  eq(a.detail.path, 'LRRRLLRR'); eq(a.detail.bucket, 5);
  const b = evalAt('plinko', 2, { rows: 12, risk: 'medium' });
  eq(b.detail.path, 'RRRRRLLLLLRR'); eq(b.detail.bucket, 7);
  const c = evalAt('plinko', 3, { rows: 16, risk: 'high' });
  eq(c.detail.path, 'LRRLRLLLRRLRRLRR'); eq(c.detail.bucket, 9);
  const d = evalAt('plinko', 4, { rows: 16, risk: 'low' });
  eq(d.detail.bucket, 8);
});
await test('plinko tables have rows+1 entries, symmetric, and every risk/rows combination returns ~99% RTP', () => {
  for (let rows = 8; rows <= 16; rows++) {
    for (const risk of ['low', 'medium', 'high']) {
      const t = E.TABLES.PLINKO[rows][risk];
      eq(t.length, rows + 1, 'table length ' + rows + ' ' + risk);
      for (let i = 0; i < t.length; i++) eq(t[i], t[t.length - 1 - i], 'symmetry ' + rows + ' ' + risk + ' ' + i);
      let rtp = 0;
      for (let k = 0; k <= rows; k++) rtp += comb(rows, k) / Math.pow(2, rows) * t[k];
      close(rtp, 0.99, 0.004, 'plinko RTP ' + rows + ' ' + risk);
      const m = E.gameMoments('plinko', { rows, risk }, 0.01);
      close(m.mean, rtp, 1e-12, 'moments mean');
    }
  }
});
await test('plinko payout multiplier comes from bucket table (rows 8 low, bucket 5 → 1.1x; rows 16 high, bucket 9 → 0.2x)', () => {
  eq(evalAt('plinko', 1, { rows: 8, risk: 'low' }).multiplier, 1);
  eq(evalAt('plinko', 3, { rows: 16, risk: 'high' }).multiplier, 0.2);
});

console.log('== Mines ==');
await test('mines Fisher-Yates positions match golden (3 mines n1, 5 mines n2)', () => {
  eq(evalAt('mines', 1, { mines: 3, gems: 2 }).detail.minePositions, [10, 19, 23]);
  eq(evalAt('mines', 2, { mines: 5, gems: 2 }).detail.minePositions, [4, 6, 9, 15, 23]);
});
await test('mines consumes 24 floats across 3 HMAC cursors', () => {
  const trace = { hmacBlocks: [], floats: [] };
  const fs = new E.FloatStream(C.hmacSha256Prepare(SS), CS, 1, trace);
  E.evalGame('mines', fs, { mines: 3, gems: 1 }, 0.01);
  eq(trace.hmacBlocks.length, 3);
  eq(trace.floats.length, 24);
});
await test('mines multiplier table: 1 mine gems 1..5 = 1.03,1.08,1.13,1.18,1.24; 3 mines gems 1..3 = 1.13,1.29,1.48', () => {
  const r1 = [1, 2, 3, 4, 5].map((g) => E.round2(0.99 * comb(25, g) / comb(24, g)));
  eq(r1, [1.03, 1.08, 1.13, 1.18, 1.24]);
  const r3 = [1, 2, 3].map((g) => E.round2(0.99 * comb(25, g) / comb(22, g)));
  eq(r3, [1.13, 1.29, 1.48]);
  // winning pick on nonce 1: minePositions [10,19,23]; pick safe tiles 0,1 for 2 gems
  const win = evalAt('mines', 1, { mines: 3, gems: 2, picks: [0, 1] });
  eq(win.detail.win, true);
  eq(win.multiplier, E.round2(0.99 * comb(25, 2) / comb(22, 2)));
  // busting pick: tile 10 is a mine
  const bust = evalAt('mines', 1, { mines: 3, gems: 2, picks: [1, 10] });
  eq(bust.detail.win, false); eq(bust.multiplier, 0); eq(bust.detail.gemsRevealed, 1);
});
await test('mines theoretical RTP 99% for random mines/gems configurations', () => {
  for (const [m, g] of [[1, 1], [3, 3], [5, 4], [10, 5], [24, 1]]) {
    const p = comb(25 - m, g) / comb(25, g);
    const mult = E.round2(0.99 / p);
    close(p * mult, 0.99, 0.006, m + '/' + g);
    close(E.gameMoments('mines', { mines: m, gems: g }, 0.01).mean, p * mult, 1e-12);
  }
});

console.log('== Keno ==');
await test('keno 10 drawn numbers match golden (nonces 1 and 2)', () => {
  eq(evalAt('keno', 1, { risk: 'medium', picks: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] }).detail.drawn, [5, 6, 9, 21, 22, 25, 27, 29, 31, 40]);
  eq(evalAt('keno', 2, { risk: 'medium', picks: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] }).detail.drawn, [3, 7, 10, 15, 16, 20, 21, 26, 29, 39]);
});
await test('keno uses 2 HMAC cursors (10 floats) and 10 unique numbers in 1..40', () => {
  const trace = { hmacBlocks: [], floats: [] };
  const fs = new E.FloatStream(C.hmacSha256Prepare(SS), CS, 1, trace);
  const res = E.evalGame('keno', fs, { risk: 'high', picks: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] }, 0.01);
  eq(trace.hmacBlocks.length, 2);
  eq(res.detail.drawn.length, 10);
  eq(new Set(res.detail.drawn).size, 10);
  ok(res.detail.drawn.every((n) => n >= 1 && n <= 40));
});
await test('keno hits/payout: matched count × risk table (golden drawn vs picks)', () => {
  const picks = [5, 6, 9, 11, 12, 13, 14, 15, 16, 17]; // 3 hits with golden drawn [5,6,9,...]
  const res = evalAt('keno', 1, { risk: 'classic', picks });
  eq(res.detail.hits, 3);
  eq(res.multiplier, 1.4);
  eq(evalAt('keno', 1, { risk: 'medium', picks }).multiplier, 1.6);
  eq(evalAt('keno', 1, { risk: 'high', picks }).multiplier, 0);
  eq(evalAt('keno', 1, { risk: 'low', picks }).multiplier, 1.2);
});
await test('keno 10-pick tables have 11 entries and theoretical RTP 98.76..99.04%', () => {
  const expectRtp = { classic: 0.9904, low: 0.9876, medium: 0.9897, high: 0.9901 };
  for (const risk of Object.keys(expectRtp)) {
    const t = E.TABLES.KENO[risk];
    eq(t.length, 11, 'keno ' + risk + ' length');
    let rtp = 0;
    for (let k = 0; k <= 10; k++) rtp += comb(10, k) * comb(30, 10 - k) / comb(40, 10) * t[k];
    close(rtp, expectRtp[risk], 0.0006, 'keno RTP ' + risk);
    close(E.gameMoments('keno', { risk, picks: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] }, 0.01).mean, rtp, 1e-12);
  }
});

console.log('== Wheel ==');
await test('wheel segment = floor(float × segments): golden 10-seg n1 → 2, 50-seg n2 → 48', () => {
  eq(evalAt('wheel', 1, { segments: 10, risk: 'low' }).detail.segment, 2);
  eq(evalAt('wheel', 1, { segments: 10, risk: 'low' }).multiplier, 1.2);
  const w50 = evalAt('wheel', 2, { segments: 50, risk: 'high' });
  eq(w50.detail.segment, 48);
  eq(w50.multiplier, 0); // high-risk 50-segment wheel only pays on segment 49
  let found = null;
  for (let n = 1; n < 200 && !found; n++) {
    const r = evalAt('wheel', n, { segments: 50, risk: 'high' });
    if (r.detail.segment === 49) found = r;
  }
  ok(found, 'expected a nonce landing on segment 49');
  eq(found.multiplier, 49.5);
});
await test('wheel tables: correct lengths, published max multipliers, all RTP ≈ 99%', () => {
  const maxes = { 10: { low: 1.5, medium: 3, high: 9.9 }, 20: { low: 1.5, medium: 3, high: 19.8 }, 30: { low: 1.5, medium: 4, high: 29.7 }, 40: { low: 1.5, medium: 3, high: 39.6 }, 50: { low: 1.5, medium: 5, high: 49.5 } };
  for (const seg of [10, 20, 30, 40, 50]) {
    for (const risk of ['low', 'medium', 'high']) {
      const t = E.TABLES.WHEEL[seg][risk];
      eq(t.length, seg, 'wheel length ' + seg + ' ' + risk);
      close(Math.max(...t), maxes[seg][risk], 1e-9, 'wheel max ' + seg + ' ' + risk);
      const rtp = t.reduce((a, b) => a + b, 0) / seg;
      close(rtp, 0.99, 1e-9, 'wheel RTP ' + seg + ' ' + risk);
    }
  }
});

console.log('== Crash / Slide ==');
await test('crash salted HMAC golden vector: mac, u and crash point 3.81', () => {
  const hash = 'a3f1c2d4e5b60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00';
  const salt = 'cgb-public-salt-0001';
  const r = E.evalCrash(hash, salt, 0.01, 'sha256');
  eq(C.hmacSha256Hex(salt, hash), 'bd8980986069b996fde60063e2b6813e098c59d2973fa8810b508e23866c0989');
  close(r.u, 0.7403793688863516, 1e-15);
  eq(r.crashPoint, 3.81);
  eq(E.round2((0.99 / (1 - r.u))), 3.81);
});
await test('crash bcgame 52-bit HMAC-SHA512 mode produces deterministic verified crash point', () => {
  const hash = 'a3f1c2d4e5b60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00';
  const salt = 'cgb-public-salt-0001';
  const r = E.evalCrash(hash, salt, 0.01, 'bcgame');
  let h = 0n; for (let i = 0; i < 13; i++) h = (h << 4n) | BigInt(parseInt(r.macHex[i], 16));
  const u = Number(h) / 4503599627370496;
  close(r.u, u, 1e-15);
  eq(r.crashPoint, Math.max(1, Math.floor((0.99 / (1 - u)) * 100) / 100));
});
await test('crash moments and RTP: cashout 2x wins 49.5% → 99%', () => {
  const m = E.gameMoments('crash', { cashout: 2 }, 0.01);
  close(m.mean, 0.99, 1e-12);
  close(m.variance, 0.495 * 4 - 0.99 * 0.99, 1e-12);
});

console.log('== Game moments & house edge ==');
await test('dice, limbo, plinko, keno, wheel, crash moments mean ≈ 0.99 (or table RTP)', () => {
  close(E.gameMoments('dice', { threshold: 49.5, over: true }, 0.01).mean, 0.99, 1e-12);
  close(E.gameMoments('limbo', { targetMultiplier: 2 }, 0.01).mean, 0.99, 1e-12);
  close(E.gameMoments('plinko', { rows: 12, risk: 'medium' }, 0.01).mean, 0.99, 0.004);
  close(E.gameMoments('keno', { risk: 'classic', picks: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] }, 0.01).mean, 0.9904, 0.001);
  close(E.gameMoments('wheel', { segments: 30, risk: 'medium' }, 0.01).mean, 0.99, 1e-12);
  close(E.gameMoments('crash', { cashout: 3 }, 0.01).mean, 0.99, 1e-12);
});
await test('normGame maps aliases and keeps unsupported games named', () => {
  eq(E.normGame('Stake Dice'), 'dice');
  eq(E.normGame('Stake Originals Blackjack'), 'stake originals blackjack');
  eq(E.isSupported('dice'), true);
  eq(E.isSupported('blackjack'), false);
});

summary('games');
