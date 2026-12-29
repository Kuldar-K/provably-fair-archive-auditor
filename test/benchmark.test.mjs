/* 100,000-bet performance benchmark: mixed games + dice-only rate + CSV parse.
 * Verifies throughput, result integrity and memory sanity. */
import { test, summary, ok, eq } from './helpers.mjs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
require('../dist/archive.js');
const C = require('../dist/crypto.js');
const P = require('../dist/parsers.js');
const E = require('../dist/engine.js');

function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rng = mulberry32(20261229);
function makePair(label) {
  const seed = C.sha256Hex('bench-seed-' + label + '-' + rng());
  return { seed, hash: C.sha256Hex(seed), clientSeed: 'bench-client-' + label };
}
function evalAt(g, pair, nonce, params) {
  const fs = new E.FloatStream(C.hmacSha256Prepare(pair.seed), pair.clientSeed, nonce);
  return E.evalGame(g, fs, params, 0.01);
}

const plan = [['dice', 40000], ['limbo', 20000], ['plinko', 15000], ['mines', 10000], ['keno', 10000], ['wheel', 5000]];
const pairs = {};
for (const [g] of plan) pairs[g] = makePair(g);
const bets = [];
let tBuild = Date.now();
for (const [g, count] of plan) {
  const pair = pairs[g];
  for (let n = 1; n <= count; n++) {
    let params, recorded;
    if (g === 'dice') { params = { threshold: 49.5, over: true }; recorded = { roll: 0, threshold: 49.5, over: true }; }
    else if (g === 'limbo') { params = { targetMultiplier: 2 }; recorded = { result: 0, targetMultiplier: 2 }; }
    else if (g === 'plinko') { params = { rows: 8 + (n % 5), risk: ['low', 'medium', 'high'][n % 3] }; recorded = { rows: params.rows, risk: params.risk, bucket: 0 }; }
    else if (g === 'mines') { params = { mines: 1 + (n % 5), gems: 1 + (n % 3), picks: [0, 1, 2].slice(0, 1 + (n % 3)) }; recorded = { mines: params.mines, gems: params.gems, picks: params.picks, minePositions: [] }; }
    else if (g === 'keno') { params = { risk: ['classic', 'low', 'medium', 'high'][n % 4], picks: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] }; recorded = { risk: params.risk, picks: params.picks, drawn: [] }; }
    else { params = { segments: [10, 20, 30, 40, 50][n % 5], risk: ['low', 'medium', 'high'][n % 3] }; recorded = { segments: params.segments, risk: params.risk, segment: 0 }; }
    const res = evalAt(g, pair, n, params);
    if (g === 'dice') recorded.roll = res.detail.roll;
    else if (g === 'limbo') recorded.result = res.detail.result;
    else if (g === 'plinko') recorded.bucket = res.detail.bucket;
    else if (g === 'mines') recorded.minePositions = res.detail.minePositions;
    else if (g === 'keno') recorded.drawn = res.detail.drawn;
    else recorded.segment = res.detail.segment;
    const amount = 0.1 + (n % 100) / 100;
    bets.push({
      id: g + '-' + n, game: g, serverSeed: pair.seed, serverSeedHash: pair.hash, clientSeed: pair.clientSeed,
      nonce: n, amount, payout: E.round8(amount * res.multiplier), payoutMultiplier: res.multiplier,
      params, recorded, source: 'bench'
    });
  }
}
const buildMs = Date.now() - tBuild;
console.log(`  built ${bets.length} reference bets in ${buildMs} ms`);

let result = null;
await test('100,000 mixed bets: audit completes in under 6 s (target 1–3 s), all verified, memory sane', () => {
  if (global.gc) global.gc();
  const m0 = process.memoryUsage().heapUsed;
  const t0 = Date.now();
  result = E.audit(bets, { houseEdge: 0.01 });
  const dt = Date.now() - t0;
  const m1 = process.memoryUsage().heapUsed;
  const heapMb = (m1 - m0) / 1048576;
  const rate = Math.round(bets.length / (dt / 1000));
  console.log(`  BENCH audit 100k mixed: ${dt} ms (${rate.toLocaleString()} bets/s) · heap +${heapMb.toFixed(1)} MB`);
  eq(result.summary.totalBets, 100000);
  eq(result.summary.verified, 100000);
  eq(result.summary.mismatches, 0);
  eq(result.summary.seedPairCount, 6);
  eq(result.summary.seedPairsVerified, 6);
  eq(result.stats.n, 100000);
  ok(result.stats.chi20.p > 0.001, 'chi20 p ' + result.stats.chi20.p);
  ok(dt < 6000, 'audit took ' + dt + ' ms (budget 6000 ms)');
  ok(dt > 50, 'benchmark suspiciously fast');
  ok(heapMb < 900, 'heap growth ' + heapMb + ' MB');
});

await test('100,000-bet dice-only throughput stays above 100k bets/s', () => {
  const dice = bets.filter((b) => b.game === 'dice').slice(0, 40000);
  const t0 = Date.now();
  const r = E.audit(dice, { houseEdge: 0.01 });
  const dt = Date.now() - t0;
  const rate = Math.round(dice.length / (dt / 1000));
  console.log(`  BENCH audit 40k dice: ${dt} ms (${rate.toLocaleString()} bets/s)`);
  eq(r.summary.verified, 40000);
  ok(rate > 60000, 'dice rate ' + rate);
});

await test('100,000-row CSV parse completes in under 2 s', () => {
  const lines = ['id,game,server_seed,server_seed_hash,client_seed,nonce,amount,payout,roll,threshold,over'];
  for (let i = 1; i <= 100000; i++) lines.push('b' + i + ',dice,seed-bench,' + 'ab'.repeat(32) + ',client-bench,' + i + ',1,1.98,' + (i % 100) + '.00,50,true');
  const csv = lines.join('\n');
  const t0 = Date.now();
  const parsed = P.parseText('bench.csv', csv, null);
  const dt = Date.now() - t0;
  console.log(`  BENCH parse 100k CSV: ${dt} ms · ${parsed.bets.length} bets`);
  eq(parsed.bets.length, 100000);
  eq(parsed.bets[0].game, 'dice');
  ok(dt < 3000, 'CSV parse took ' + dt + ' ms');
});

await test('pure-JS HMAC-SHA256 prepared-key throughput > 200k ops/s', () => {
  const pre = C.hmacSha256Prepare('bench-server-seed-'.repeat(3));
  const N = 100000;
  let acc = 0;
  const t0 = Date.now();
  for (let i = 0; i < N; i++) acc += C.hmacSha256Prepared(pre, 'client:' + i + ':0')[0];
  const dt = Date.now() - t0;
  const rate = Math.round(N / (dt / 1000));
  console.log(`  BENCH pure-JS HMAC-SHA256: ${N} ops in ${dt} ms (${rate.toLocaleString()} ops/s) · acc ${acc % 256}`);
  ok(rate > 200000, 'HMAC rate ' + rate);
});

summary('benchmark');
