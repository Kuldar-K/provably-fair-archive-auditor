/* Statistical engine: exact p-values, chi-square / KS / runs / autocorrelation
 * behaviour on uniform vs biased sequences, and the RTP variance Z-score. */
import { test, summary, ok, eq, close } from './helpers.mjs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
require('../dist/archive.js');
const C = require('../dist/crypto.js');
require('../dist/parsers.js');
const E = require('../dist/engine.js');
const S = require('../dist/engine.js').stats;

function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

console.log('== Exact chi-square p-values (regularized upper incomplete gamma) ==');
await test('df=9 critical values 16.919 → p≈0.05 and 21.666 → p≈0.01', () => {
  close(S.gammaQ(4.5, 16.919 / 2), 0.05, 0.0006);
  close(S.gammaQ(4.5, 21.666 / 2), 0.01, 0.0003);
});
await test('df=19 critical values 30.1435 → p≈0.05 and 36.1909 → p≈0.01', () => {
  close(S.gammaQ(9.5, 30.1435 / 2), 0.05, 0.0006);
  close(S.gammaQ(9.5, 36.1909 / 2), 0.01, 0.0003);
});
await test('chiSquareTest on perfectly flat counts gives statistic 0 and p=1', () => {
  const vals = [];
  for (let i = 0; i < 2000; i++) vals.push((i % 20 + 0.5) / 20);
  const r = S.chiSquareTest(vals, 20);
  close(r.statistic, 0, 1e-12);
  close(r.p, 1, 1e-9);
  eq(r.df, 19);
  eq(r.n, 2000);
});
await test('uniform floats pass chi-square (10 and 20 bins); biased [0,0.5) sequence fails with p < 0.001', () => {
  const rng = mulberry32(42);
  const uniform = [];
  for (let i = 0; i < 20000; i++) uniform.push(rng());
  const u10 = S.chiSquareTest(uniform, 10);
  const u20 = S.chiSquareTest(uniform, 20);
  ok(u10.p > 0.01, 'uniform chi10 p ' + u10.p);
  ok(u20.p > 0.01, 'uniform chi20 p ' + u20.p);
  const biased = uniform.map((x) => x / 2);
  const b20 = S.chiSquareTest(biased, 20);
  ok(b20.p < 0.001, 'biased p ' + b20.p);
  ok(b20.statistic > 1000, 'biased statistic ' + b20.statistic);
});

console.log('== Kolmogorov-Smirnov ==');
await test('KS passes uniform floats and rejects a biased distribution with p < 0.001', () => {
  const rng = mulberry32(7);
  const uniform = [];
  for (let i = 0; i < 10000; i++) uniform.push(rng());
  const u = S.ksTest(uniform);
  ok(u.p > 0.01, 'uniform KS p ' + u.p);
  ok(u.d < 0.03, 'uniform D ' + u.d);
  const biased = uniform.map((x) => Math.pow(x, 0.5)); // density skewed toward 1
  const b = S.ksTest(biased);
  ok(b.d > 0.2, 'biased D ' + b.d);
  ok(b.p < 0.001, 'biased KS p ' + b.p);
});

console.log('== Wald-Wolfowitz runs test ==');
await test('uniform sequence passes; two clustered blocks fail with p < 0.001', () => {
  const rng = mulberry32(99);
  const uniform = [];
  for (let i = 0; i < 20000; i++) uniform.push(rng());
  const u = S.runsTest(uniform);
  ok(u.p > 0.01, 'uniform runs p ' + u.p);
  ok(Math.abs(u.z) < 4, 'uniform runs z ' + u.z);
  const clustered = [];
  for (let i = 0; i < 5000; i++) clustered.push(0.2 + rng() * 0.1);
  for (let i = 0; i < 5000; i++) clustered.push(0.7 + rng() * 0.1);
  const c = S.runsTest(clustered);
  eq(c.runs, 2);
  ok(c.p < 0.001, 'clustered runs p ' + c.p);
  ok(c.z < -50, 'clustered runs z ' + c.z);
});
await test('alternating sequence fails the runs test (too many runs)', () => {
  const alt = [];
  for (let i = 0; i < 1000; i++) alt.push(i % 2 === 0 ? 0.1 : 0.9);
  const r = S.runsTest(alt);
  eq(r.runs, 1000);
  ok(r.p < 0.001, 'alternating p ' + r.p);
  ok(r.z > 10, 'alternating z ' + r.z);
});

console.log('== Lag-1 autocorrelation ==');
await test('uniform sequence has insignificant lag-1 autocorrelation; smooth trend fails', () => {
  const rng = mulberry32(123);
  const uniform = [];
  for (let i = 0; i < 20000; i++) uniform.push(rng());
  const u = S.autocorrTest(uniform);
  ok(u.p > 0.01, 'uniform autocorr p ' + u.p);
  ok(Math.abs(u.r) < 0.03, 'uniform r ' + u.r);
  const smooth = [];
  for (let i = 0; i < 2000; i++) smooth.push(0.5 + 0.4 * Math.sin(i * 0.01));
  const s = S.autocorrTest(smooth);
  ok(s.r > 0.95, 'smooth r ' + s.r);
  ok(s.p < 0.001, 'smooth p ' + s.p);
});
await test('t-distribution p via incomplete beta: t=2.228, df=10 → p ≈ 0.05', () => {
  const t = 2.228, df = 10;
  close(S.betai(df / 2, 0.5, df / (df + t * t)), 0.05, 0.001);
});

console.log('== Normal tail & two-tailed p ==');
await test('normalTwoTailedP(1.96) ≈ 0.05, (2.5758) ≈ 0.01, (0) = 1', () => {
  close(S.normalTwoTailedP(1.96), 0.05, 0.0005);
  close(S.normalTwoTailedP(2.5758), 0.01, 0.0003);
  close(S.normalTwoTailedP(0), 1, 1e-9);
  close(S.normalCdf(1.96), 0.975, 0.0005);
});

console.log('== RTP variance Z-score (audit layer) ==');
function diceBets(count, seedStr) {
  const seed = C.sha256Hex(seedStr);
  const hash = C.sha256Hex(seed);
  const p = { threshold: 49.5, over: true };
  const bets = [];
  for (let n = 1; n <= count; n++) {
    const fs = new E.FloatStream(C.hmacSha256Prepare(seed), 'client-z', n);
    const res = E.evalGame('dice', fs, p, 0.01);
    const amount = 1;
    bets.push({ id: 'z' + n, game: 'dice', serverSeed: seed, serverSeedHash: hash, clientSeed: 'client-z', nonce: n, amount, payout: E.round8(amount * res.multiplier), payoutMultiplier: res.multiplier, params: p, recorded: { roll: res.detail.roll } });
  }
  return bets;
}
await test('honest 5,000-bet dice sample: Z within ±4 and p > 0.001 → Normal variance', () => {
  const r = E.audit(diceBets(5000, 'rtp-honest'), { houseEdge: 0.01 });
  eq(r.summary.verified, 5000);
  ok(r.summary.zScore != null && Math.abs(r.summary.zScore) < 4, 'Z ' + r.summary.zScore);
  ok(r.summary.varianceP > 0.001, 'p ' + r.summary.varianceP);
  eq(r.summary.rtpVerdict, 'Normal variance');
  close(r.summary.expectedRtp, 0.99, 0.002);
});
await test('cherry-picked winning nonces (all verify) push Z far beyond normal → Statistical anomaly', () => {
  const seed = C.sha256Hex('rtp-cherry');
  const hash = C.sha256Hex(seed);
  const p = { threshold: 49.5, over: true };
  const bets = [];
  let nonce = 0;
  while (bets.length < 3000 && nonce < 100000) {
    nonce++;
    const fs = new E.FloatStream(C.hmacSha256Prepare(seed), 'client-cherry', nonce);
    const res = E.evalGame('dice', fs, p, 0.01);
    if (!res.detail.win) continue; // keep only winning rounds — every row still verifies
    bets.push({ id: 'c' + nonce, game: 'dice', serverSeed: seed, serverSeedHash: hash, clientSeed: 'client-cherry', nonce, amount: 1, payout: E.round8(res.multiplier), payoutMultiplier: res.multiplier, params: p, recorded: { roll: res.detail.roll } });
  }
  const r = E.audit(bets, { houseEdge: 0.01 });
  eq(r.summary.verified, 3000);
  eq(r.summary.mismatches, 0);
  ok(r.summary.zScore > 20, 'Z ' + r.summary.zScore);
  ok(r.summary.varianceP < 1e-6, 'p ' + r.summary.varianceP);
  eq(r.summary.rtpVerdict, 'Statistical anomaly');
});

summary('stats');
