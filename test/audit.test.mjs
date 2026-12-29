/* Audit layer: clean + anomaly samples, tamper detection, continuity,
 * dedupe, forensics and manual seed-pair range scanner. */
import { test, summary, ok, eq, close, throws } from './helpers.mjs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
require('../dist/archive.js');
const C = require('../dist/crypto.js');
require('../dist/parsers.js');
const E = require('../dist/engine.js');
const S = require('../dist/sample.js');

const SEED = 'cgb-demo-server-seed';
const CS = 'player-1';
const EDGE = 0.01;

function diceFor(nonce, seed, cs, params, amount) {
  const pre = C.hmacSha256Prepare(seed);
  const fs = new E.FloatStream(pre, cs, nonce);
  const res = E.evalGame('dice', fs, params, EDGE);
  const amt = amount == null ? 1 : amount;
  return {
    id: 'b-' + nonce, game: 'dice', serverSeed: seed, serverSeedHash: C.sha256Hex(seed),
    clientSeed: cs, nonce: nonce, amount: amt,
    payout: E.round8(amt * res.multiplier), payoutMultiplier: res.multiplier,
    params: params, recorded: { roll: res.detail.roll, threshold: params.threshold, over: params.over, win: res.detail.win },
    source: 'test'
  };
}
function clone(o) { return JSON.parse(JSON.stringify(o)); }
function miniBets() {
  const p = { threshold: 49.5, over: true };
  return [1, 2, 3, 4].map((n) => diceFor(n, SEED, CS, p, 1));
}
function textFiles(sample) {
  return sample.files.map((f) => {
    const b = Buffer.from(f.text, 'utf8');
    return { name: f.name, buffer: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) };
  });
}

console.log('== Clean mini audit ==');
await test('4 clean dice bets: 100% verified, pair committed, nonce 1–4 continuous', () => {
  const r = E.audit(miniBets(), { houseEdge: EDGE });
  eq(r.summary.totalBets, 4);
  eq(r.summary.verified, 4);
  eq(r.summary.mismatches, 0);
  eq(r.summary.verdict, 'verified');
  eq(r.pairs.length, 1);
  eq(r.pairs[0].commitment, 'verified');
  eq(r.pairs[0].verifiedPair, true);
  eq(r.pairs[0].nonce.min, 1); eq(r.pairs[0].nonce.max, 4);
  eq(r.pairs[0].nonce.missing, 0); eq(r.pairs[0].nonce.duplicates, 0);
  eq(r.stats.n, 4);
  eq(r.bets.every((b) => b.status === 'verified'), true);
});

console.log('== Tamper & anomaly detection ==');
await test('corrupted server-seed hash commitment flags the pair (seed_hash_mismatch) and does not verify it', () => {
  const bets = miniBets();
  const bad = diceFor(1, SEED, 'client-other', { threshold: 49.5, over: true }, 1);
  bad.serverSeedHash = 'f'.repeat(64);
  bets.push(bad);
  const r = E.audit(bets, { houseEdge: EDGE });
  eq(r.summary.verified, 4);
  eq(r.summary.anomalies.seedHash, 1);
  eq(r.summary.mismatches, 1);
  eq(r.bets[4].status, 'seed_hash_mismatch');
  eq(r.bets[4].flags, ['seed_hash_mismatch']);
  eq(r.summary.verdict, 'anomalies');
  const badPair = r.pairs.find((p) => p.clientSeed === 'client-other');
  eq(badPair.commitment, 'mismatch');
  eq(badPair.verifiedPair, false);
  eq(r.summary.seedPairsBroken, 1);
});
await test('altered roll flags outcome_mismatch only (payout audit skipped, no payout flag)', () => {
  const bets = miniBets();
  bets[0].recorded.roll = E.round2((bets[0].recorded.roll + 12.34) % 100);
  const r = E.audit(bets, { houseEdge: EDGE });
  eq(r.summary.verified, 3);
  eq(r.summary.anomalies.outcome, 1);
  eq(r.summary.anomalies.payout, 0);
  eq(r.bets[0].status, 'outcome_mismatch');
  eq(r.bets[0].flags, ['outcome_mismatch']);
  eq(r.bets[0].payoutDelta, 0);
});
await test('underpaid payout flags payout_mismatch with exact negative delta and shortfall', () => {
  const bets = miniBets();
  const expected = bets[1].payout; // nonce 2 roll 96.68 wins 1.96039604
  ok(expected > 0, 'nonce 2 should be a winning bet');
  bets[1].payout = E.round8(expected * 0.8);
  const r = E.audit(bets, { houseEdge: EDGE });
  eq(r.summary.verified, 3);
  eq(r.summary.anomalies.payout, 1);
  eq(r.summary.anomalies.outcome, 0);
  eq(r.bets[1].status, 'payout_mismatch');
  const delta = r.bets[1].payoutDelta;
  close(delta, bets[1].payout - expected, 1e-9);
  ok(delta < 0, 'underpayment delta is negative');
  close(r.summary.payoutDelta, delta, 1e-9);
  close(r.summary.shortfall, -delta, 1e-9);
  eq(r.summary.overpay, 0);
  eq(r.summary.payoutFlagged, 1);
});
await test('overpaid payout is flagged and added to overpay', () => {
  const bets = miniBets();
  const expected = bets[1].payout;
  bets[1].payout = E.round8(expected + 0.5);
  const r = E.audit(bets, { houseEdge: EDGE });
  eq(r.summary.anomalies.payout, 1);
  close(r.summary.overpay, 0.5, 1e-9);
  close(r.summary.shortfall, 0, 1e-12);
  close(r.summary.payoutDelta, 0.5, 1e-9);
});
await test('payout tolerance is 1e-6: +5e-7 passes, +2e-6 flags', () => {
  const b1 = miniBets();
  b1[1].payout = E.round8(b1[1].payout + 5e-7);
  eq(E.audit(b1, { houseEdge: EDGE }).summary.anomalies.payout, 0);
  const b2 = miniBets();
  b2[1].payout = E.round8(b2[1].payout + 2e-6);
  eq(E.audit(b2, { houseEdge: EDGE }).summary.anomalies.payout, 1);
});
await test('missing server seed → unrevealed status, excluded from verified, pair marked unchecked', () => {
  const bets = miniBets();
  const u = diceFor(9, SEED, CS, { threshold: 49.5, over: true }, 1);
  delete u.serverSeed;
  bets.push(u);
  const r = E.audit(bets, { houseEdge: EDGE });
  eq(r.summary.verified, 4);
  eq(r.summary.anomalies.unrevealed, 1);
  eq(r.bets[4].status, 'unrevealed');
  ok(r.bets[4].outcome == null, 'no computed outcome without a seed');
  eq(r.summary.verdict, 'partial');
  eq(r.pairs[0].unrevealed, 1);
  eq(r.pairs[0].verifiedPair, false);
});
await test('unsupported game counted exactly and never guessed', () => {
  const bets = miniBets();
  bets.push({ id: 'slot-1', game: 'Blackjack', serverSeed: SEED, serverSeedHash: C.sha256Hex(SEED), clientSeed: CS, nonce: 10, amount: 1, payout: 2, params: {}, recorded: {} });
  bets.push({ id: 'slot-2', game: 'Blackjack', serverSeed: SEED, serverSeedHash: C.sha256Hex(SEED), clientSeed: CS, nonce: 11, amount: 1, payout: 0, params: {}, recorded: {} });
  const r = E.audit(bets, { houseEdge: EDGE });
  eq(r.summary.anomalies.unsupported, 2);
  eq(r.summary.unsupportedGames.blackjack, 2);
  eq(r.summary.verified, 4);
  eq(r.bets[4].status, 'unsupported');
  eq(r.games.find((g) => g.game === 'blackjack').unsupported, 2);
});
await test('duplicate nonce inside one archive is surfaced, not silently dropped', () => {
  const bets = miniBets();
  const dup = clone(bets[2]);
  dup.id = 'b-3-dup';
  bets.push(dup);
  const r = E.audit(bets, { houseEdge: EDGE });
  eq(r.pairs[0].bets, 5);
  eq(r.pairs[0].nonce.distinct, 4);
  eq(r.pairs[0].nonce.duplicates, 1);
  eq(r.pairs[0].nonce.missing, 0);
  eq(r.summary.verified, 5);
});
await test('nonce gap is reported with exact interval (1,2,4 → gap 3..3)', () => {
  const p = { threshold: 49.5, over: true };
  const r = E.audit([1, 2, 4].map((n) => diceFor(n, SEED, CS, p, 1)), { houseEdge: EDGE });
  eq(r.pairs[0].nonce.min, 1); eq(r.pairs[0].nonce.max, 4);
  eq(r.pairs[0].nonce.distinct, 3);
  eq(r.pairs[0].nonce.missing, 1);
  eq(r.pairs[0].nonce.gapCount, 1);
  eq(r.pairs[0].nonce.gaps[0], { from: 3, to: 3, size: 1 });
});
await test('out-of-order replay is counted (nonce sequence 2,1)', () => {
  const p = { threshold: 49.5, over: true };
  const r = E.audit([diceFor(2, SEED, CS, p, 1), diceFor(1, SEED, CS, p, 1)], { houseEdge: EDGE });
  eq(r.pairs[0].nonce.outOfOrder, 1);
  eq(r.pairs[0].nonce.missing, 0);
});
await test('crash chain: continuous chain verifies, corrupted prevHash triggers chain break + outcome mismatch', () => {
  const salt = 'salt-vector';
  const chain = [C.sha256Hex('chain-secret-0')];
  for (let i = 1; i <= 4; i++) chain.push(C.sha256Hex(chain[i - 1]));
  function round(k) {
    const hash = chain[k], prev = chain[k - 1];
    const ev = E.evalCrash(hash, salt, EDGE, 'sha256');
    return {
      id: 'round-' + k, game: 'crash', amount: 1, payout: ev.crashPoint >= 2 ? 2 : 0,
      params: { hash, prevHash: prev, salt, cashout: 2, chainId: 'chain-test', mode: 'sha256' },
      recorded: { crashPoint: ev.crashPoint }, source: 'crash'
    };
  }
  const clean = [round(4), round(3), round(2), round(1)];
  const okRes = E.audit(clean, { houseEdge: EDGE });
  eq(okRes.summary.verified, 4);
  eq(okRes.summary.anomalies.chainBreak, 0);
  eq(okRes.chains.length, 1);
  eq(okRes.chains[0].chainOk, true);
  eq(okRes.chains[0].continuityBreaks, 0);

  const broken = clone(clean);
  broken[1].params.prevHash = '0'.repeat(64); // round 3 no longer hashes into round 4
  const badRes = E.audit(broken, { houseEdge: EDGE });
  eq(badRes.summary.anomalies.chainBreak, 1);
  eq(badRes.summary.anomalies.outcome, 1);
  eq(badRes.chains[0].chainOk, false);
  eq(badRes.chains[0].continuityBreaks, 1);
  eq(badRes.bets[1].status, 'outcome_mismatch');
  ok(badRes.bets[1].flags.includes('chain_break'));
});
await test('crash crash-point mismatch is flagged even when the chain is continuous', () => {
  const salt = 'salt-vector-2';
  const h0 = C.sha256Hex('s0'), h1 = C.sha256Hex(h0);
  const ev = E.evalCrash(h1, salt, EDGE, 'sha256');
  const r = E.audit([{
    id: 'c1', game: 'crash', amount: 1, payout: 0,
    params: { hash: h1, prevHash: h0, salt, cashout: 100, chainId: 'c2' },
    recorded: { crashPoint: E.round2(ev.crashPoint + 1) }, source: 'crash'
  }], { houseEdge: EDGE });
  eq(r.summary.anomalies.outcome, 1);
  eq(r.summary.anomalies.chainBreak, 0);
  eq(r.bets[0].status, 'outcome_mismatch');
});
await test('dedupe across files: same CSV uploaded twice imports once and skips the rest', async () => {
  const s = S.build('clean');
  const csv = s.files[1];
  const b = Buffer.from(csv.text, 'utf8');
  const file = { name: csv.name, buffer: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) };
  const out = await E.importFiles([file, { name: 'copy-' + csv.name, buffer: file.buffer.slice(0) }], null, {});
  eq(out.result.summary.totalBets, 200);
  eq(out.importSummary.duplicatesSkipped, 200);
  eq(out.result.summary.verified, 200);
  eq(out.result.summary.mismatches, 0);
});

console.log('== Full sample archives ==');
const cleanRes = await (async () => {
  const s = S.build('clean');
  const out = await E.importFiles(textFiles(s), null, {});
  return out;
})();
const anomalyRes = await (async () => {
  const s = S.build('anomaly');
  const out = await E.importFiles(textFiles(s), null, {});
  return out;
})();

await test('clean sample: 10,200 bets, 100% verified, 7/7 pairs, 1/1 chain, healthy RNG, normal RTP variance', () => {
  const r = cleanRes.result, s = r.summary;
  eq(s.totalBets, 10200);
  eq(s.verified, 10200);
  eq(s.verifiedPct, 1);
  eq(s.mismatches, 0);
  eq(s.verdict, 'verified');
  eq(s.anomalies, { outcome: 0, payout: 0, seedHash: 0, chainBreak: 0, unrevealed: 0, unsupported: 0 });
  eq(s.seedPairCount, 7);
  eq(s.seedPairsVerified, 7);
  eq(s.chainCount, 1);
  eq(s.chainsOk, 1);
  eq(r.games.find((g) => g.game === 'dice').count, 3200);
  eq(r.games.find((g) => g.game === 'limbo').count, 1500);
  eq(r.games.find((g) => g.game === 'plinko').count, 1500);
  eq(r.games.find((g) => g.game === 'mines').count, 1500);
  eq(r.games.find((g) => g.game === 'keno').count, 1300);
  eq(r.games.find((g) => g.game === 'wheel').count, 1000);
  eq(r.games.find((g) => g.game === 'crash').count, 200);
  ok(r.stats.chi20.p > 0.05, 'chi20 p healthy: ' + r.stats.chi20.p);
  ok(r.stats.chi10.p > 0.05, 'chi10 p healthy: ' + r.stats.chi10.p);
  ok(r.stats.ks.p > 0.05, 'KS p healthy: ' + r.stats.ks.p);
  ok(r.stats.runs.p > 0.05, 'runs p healthy: ' + r.stats.runs.p);
  ok(r.stats.autocorr.p > 0.05, 'autocorr p healthy: ' + r.stats.autocorr.p);
  ok(s.varianceP > 0.05, 'variance p healthy: ' + s.varianceP);
  eq(s.rtpVerdict, 'Normal variance');
  ok(Math.abs(s.actualRtp - s.expectedRtp) < 0.05, 'actual RTP close to theoretical');
  eq(r.importStats.duplicatesSkipped, 0);
  eq(r.importStats.unsupported, 0);
  ok(r.files.every((f) => f.sha256 && f.sha256.length === 64), 'every file has a sha256 digest');
});
await test('anomaly sample: 10,208 bets, 10,194 verified, 3 outcome + 2 payout + 1 seed-hash + 8 unrevealed, one nonce gap', () => {
  const r = anomalyRes.result, s = r.summary;
  eq(s.totalBets, 10208);
  eq(s.verified, 10194);
  eq(s.mismatches, 6);
  eq(s.anomalies.outcome, 3);
  eq(s.anomalies.payout, 2);
  eq(s.anomalies.seedHash, 1);
  eq(s.anomalies.unrevealed, 8);
  eq(s.anomalies.unsupported, 0);
  eq(s.anomalies.chainBreak, 0);
  eq(s.verdict, 'anomalies');
  eq(s.seedPairCount, 9);
  eq(s.seedPairsVerified, 2);
  eq(s.seedPairsBroken, 1);
  eq(s.seedPairsUnrevealed, 1);
  eq(s.chainsOk, 1);
  ok(s.payoutDelta < 0, 'net payout delta is a shortfall');
  close(s.shortfall, -s.payoutDelta, 1e-9);
  eq(s.overpay, 0);
  ok(s.varianceP > 0.05, 'RNG still within normal variance: ' + s.varianceP);
  const statuses = { verified: 0, outcome_mismatch: 0, payout_mismatch: 0, seed_hash_mismatch: 0, unrevealed: 0, unsupported: 0 };
  r.bets.forEach((b) => { statuses[b.status]++; });
  eq(statuses, { verified: 10194, outcome_mismatch: 3, payout_mismatch: 2, seed_hash_mismatch: 1, unrevealed: 8, unsupported: 0 });
  const dicePair = r.pairs.find((p) => p.bets === 2999);
  ok(dicePair, 'dice pair with 2999 bets exists');
  eq(dicePair.nonce.min, 1); eq(dicePair.nonce.max, 3000);
  eq(dicePair.nonce.missing, 1); eq(dicePair.nonce.gapCount, 1);
  eq(dicePair.nonce.gaps[0], { from: 1500, to: 1500, size: 1 });
  eq(dicePair.outcomeMismatches, 1);
  const broken = r.pairs.find((p) => p.commitment === 'mismatch');
  ok(broken && broken.bets === 1, 'one broken commitment pair with 1 bet');
  const unrevealed = r.pairs.find((p) => p.unrevealed === 8);
  ok(unrevealed && unrevealed.bets === 8 && unrevealed.commitment === 'unchecked');
  // tampered outcomes: dice#777, limbo#333, keno#111 ; payouts: plinko#250, mines#602
  const flaggedKeys = r.bets.filter((b) => b.status !== 'verified').map((b) => b.game + '#' + b.nonce + ':' + b.status).sort();
  ok(flaggedKeys.includes('dice#777:outcome_mismatch'));
  ok(flaggedKeys.includes('limbo#333:outcome_mismatch'));
  ok(flaggedKeys.includes('keno#111:outcome_mismatch'));
  ok(flaggedKeys.includes('plinko#250:payout_mismatch'));
  ok(flaggedKeys.some((k) => k.startsWith('mines#') && k.endsWith(':payout_mismatch')));
});

console.log('== Forensics ==');
await test('dice forensics: commitment, HMAC block, byte-to-float math, steps, expected vs recorded', () => {
  const r = E.audit(miniBets(), { houseEdge: EDGE });
  const row = r.bets[0], pair = r.pairs[0];
  const f = E.forensics(row, pair, { houseEdge: EDGE });
  eq(f.commitment.ok, true);
  eq(f.commitment.computed, C.sha256Hex(SEED));
  eq(f.hmacBlocks.length, 1);
  eq(f.hmacBlocks[0].message, CS + ':1:0');
  ok(f.hmacBlocks[0].hex.length === 64);
  eq(f.floats.length, 1);
  close(f.floats[0].value, 0.22044619848020375, 1e-15);
  ok(f.steps.length >= 4);
  eq(f.expected.outcomeLabel, '22.04');
  eq(f.recorded.outcomeLabel, '22.04');
  eq(f.status, 'verified');
});
await test('crash forensics includes hash chain check and HMAC hex', () => {
  const salt = 'salt-f';
  const h0 = C.sha256Hex('f0'), h1 = C.sha256Hex(h0);
  const ev = E.evalCrash(h1, salt, EDGE, 'sha256');
  const row = { i: 0, id: 'c', game: 'crash', nonce: null, amount: 1, payout: 0, status: 'verified', flags: [], payoutDelta: 0, params: { hash: h1, prevHash: h0, salt, cashout: 50, chainId: 'x' }, recordedOutcome: ev.crashPoint.toFixed(2), expectedMultiplier: 0, expectedPayout: 0, outcome: ev.crashPoint.toFixed(2) + 'x' };
  const f = E.forensics(row, null, { houseEdge: EDGE });
  eq(f.hashChain.prevOk, true);
  eq(f.hashChain.prevSha256, h1);
  eq(f.hashChain.hmacHex, ev.macHex);
  eq(f.expected.outcomeLabel, ev.crashPoint.toFixed(2) + 'x');
});
await test('unrevealed bet forensics returns an explanatory note instead of guessing', () => {
  const r = E.audit(miniBets(), { houseEdge: EDGE });
  const row = clone(r.bets[0]); row.status = 'unrevealed';
  const f = E.forensics(row, { serverSeed: '', serverSeedHash: row.serverSeedHash, clientSeed: CS }, {});
  ok(/not been revealed/i.test(f.note || ''));
  eq(f.hmacBlocks.length, 0);
});

console.log('== Manual seed-pair range scanner ==');
await test('dice scan 1..5000: commitment verified, 5000 floats, healthy tests, observed RTP ≈ 99%', () => {
  const res = E.scanRange({ serverSeed: 'cgb-demo-server-seed', serverSeedHash: C.sha256Hex('cgb-demo-server-seed'), clientSeed: 'player-1', startNonce: 1, endNonce: 5000, game: 'dice', params: { threshold: 49.5, over: true } });
  eq(res.ok, true);
  eq(res.count, 5000);
  eq(res.commitment, 'verified');
  eq(res.stats.n, 5000);
  eq(res.outcomes.distribution.length, 10);
  close(res.outcomes.theoreticalRtp, 0.99, 1e-9);
  ok(Math.abs(res.outcomes.observedRtp - 0.99) < 0.04, 'observed RTP ' + res.outcomes.observedRtp);
  ok(res.stats.chi20.p > 0.01, 'chi p ' + res.stats.chi20.p);
  ok(res.sample.length === 12 && res.sample[0].nonce === 1);
  ok(res.sample[0].outcome === '22.04', 'first dice outcome 22.04');
});
await test('mismatched serverSeedHash reports commitment mismatch', () => {
  const res = E.scanRange({ serverSeed: 'cgb-demo-server-seed', serverSeedHash: '0'.repeat(64), clientSeed: 'player-1', startNonce: 1, endNonce: 100, game: 'limbo', params: { targetMultiplier: 2 } });
  eq(res.commitment, 'mismatch');
});
await test('keno scan fills default picks and 11-bin hit distribution; plinko scan matches binomial buckets', () => {
  const k = E.scanRange({ serverSeed: 'seed-k', clientSeed: 'cs-k', startNonce: 1, endNonce: 1000, game: 'keno', params: { risk: 'medium' } });
  eq(k.outcomes.distribution.length, 11);
  eq(k.outcomes.distribution.reduce((a, d) => a + d.count, 0), 1000);
  const p = E.scanRange({ serverSeed: 'seed-p', clientSeed: 'cs-p', startNonce: 1, endNonce: 1000, game: 'plinko', params: { rows: 10, risk: 'high' } });
  eq(p.outcomes.distribution.length, 11);
  ok(p.outcomes.distChi && p.outcomes.distChi.df === 10);
});
await test('scanner limits: >100,000 nonces throws, inverted range throws, crash not supported in range mode', () => {
  throws(() => E.scanRange({ serverSeed: 's', clientSeed: 'c', startNonce: 1, endNonce: 100001, game: 'dice', params: { threshold: 50, over: true } }), 'limit');
  throws(() => E.scanRange({ serverSeed: 's', clientSeed: 'c', startNonce: 10, endNonce: 5, game: 'dice', params: {} }), 'inverted');
  throws(() => E.scanRange({ serverSeed: 's', clientSeed: 'c', startNonce: 1, endNonce: 5, game: 'crash', params: {} }), 'crash');
});

summary('audit');
