/* PFA Sample — deterministic, realistic Stake Originals + generic CSV + crash
 * hash-chain archives. Both modes are serialized to real JSON/CSV text and fed
 * through the real parsers; nothing is pre-verified or hard-coded.
 *
 * clean   : 10,000 Originals bets + 200 CSV dice bets + 200 crash rounds = 10,200
 * anomaly : same base archive with 1 broken seed commitment, 3 tampered
 *           outcomes, 2 underpaid payouts, 1 nonce gap and 1 unrevealed seed
 *           pair (8 bets) = 10,208 bets.
 */
(function (global) {
  'use strict';

  var C, E;
  function crypto() { return C || (C = global.PFA.Crypto); }
  function engine() { return E || (E = global.PFA.Engine); }

  var BASE_SEED = 0x5eedc0de; // tuned so the clean archive passes chi-square / runs / RTP

  function mulberry32(a) {
    return function () {
      a |= 0; a = (a + 0x6d2b79f5) | 0;
      var t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function hex(rng, bytes) {
    var s = '';
    for (var i = 0; i < bytes; i++) {
      var v = (rng() * 256) | 0;
      s += (v < 16 ? '0' : '') + v.toString(16);
    }
    return s;
  }
  function round2(x) { return Math.round(x * 100) / 100; }
  function round4(x) { return Math.round(x * 10000) / 10000; }
  function round8(x) { return Math.round(x * 1e8) / 1e8; }
  function randAmount(rng, min, max) { return round2(min + rng() * (max - min)); }
  function randInt(rng, min, max) { return min + Math.floor(rng() * (max - min + 1)); }
  function pick(rng, arr) { return arr[Math.floor(rng() * arr.length)]; }
  function iso(baseMs, offsetSec) { return new Date(baseMs + offsetSec * 1000).toISOString(); }

  function makePair(rng, label) {
    var seed = hex(rng, 32);
    return { seed: seed, hash: crypto().sha256Hex(seed), clientSeed: hex(rng, 16), label: label };
  }

  function stakeRow(pair, id, game, nonce, amount, payout, multiplier, state, createdAt) {
    return {
      id: id,
      game: game,
      amount: amount,
      payout: payout,
      payoutMultiplier: round4(multiplier || 0),
      nonce: nonce,
      clientSeed: pair.clientSeed,
      serverSeed: pair.seed,
      serverSeedHashed: pair.hash,
      createdAt: createdAt,
      data: {
        id: id,
        gameName: game,
        amount: amount,
        payout: payout,
        createdAt: createdAt,
        state: state
      }
    };
  }

  function build(mode, opts) {
    mode = mode === 'anomaly' ? 'anomaly' : 'clean';
    opts = opts || {};
    C = crypto(); E = engine();
    var rng = mulberry32(opts.seed != null ? opts.seed : BASE_SEED);
    var edge = 0.01;
    var baseMs = Date.UTC(2026, 11, 1, 0, 0, 0);
    var t = 0;
    function nextTime() { t += 31 + Math.floor(rng() * 25); return iso(baseMs, t); }

    var pairs = {
      dice: makePair(rng, 'dice'),
      limbo: makePair(rng, 'limbo'),
      plinko: makePair(rng, 'plinko'),
      mines: makePair(rng, 'mines'),
      keno: makePair(rng, 'keno'),
      wheel: makePair(rng, 'wheel'),
      csv: makePair(rng, 'csv-dice')
    };

    var rows = [];
    var seq = 0;
    function nextId() { seq++; return 'stk-' + String(seq).padStart(6, '0'); }
    function evalTo(game, pair, nonce, params) {
      var fs = new E.FloatStream(C.hmacSha256Prepare(pair.seed), pair.clientSeed, nonce);
      return E.evalGame(game, fs, params, edge);
    }

    /* ---------------------------- 1) Dice 3,000 (threshold 49.5, roll over) */
    (function () {
      var p = { threshold: 49.5, over: true };
      for (var n = 1; n <= 3000; n++) {
        var res = evalTo('dice', pairs.dice, n, p);
        var amount = randAmount(rng, 0.1, 2.5);
        var payout = round8(amount * res.multiplier);
        var id = 'stk-dice-' + n;
        rows.push({
          kind: 'dice', nonce: n,
          row: stakeRow(pairs.dice, id, 'dice', n, amount, payout, res.multiplier,
            { roll: res.detail.roll, threshold: p.threshold, over: true, win: res.detail.win }, nextTime())
        });
      }
    })();

    /* ---------------------------- 2) Limbo 1,500 (target 2.00x) */
    (function () {
      var p = { targetMultiplier: 2 };
      for (var n = 1; n <= 1500; n++) {
        var res = evalTo('limbo', pairs.limbo, n, p);
        var amount = randAmount(rng, 0.1, 2);
        var payout = round8(amount * res.multiplier);
        var id = 'stk-limbo-' + n;
        rows.push({
          kind: 'limbo', nonce: n,
          row: stakeRow(pairs.limbo, id, 'limbo', n, amount, payout, res.multiplier,
            { result: res.detail.result, targetMultiplier: 2, win: res.detail.win }, nextTime())
        });
      }
    })();

    /* ---------------------------- 3) Plinko 1,500 (rows 8-12, all risks) */
    (function () {
      for (var n = 1; n <= 1500; n++) {
        var p = { rows: pick(rng, [8, 9, 10, 11, 12]), risk: pick(rng, ['low', 'medium', 'high']) };
        var res = evalTo('plinko', pairs.plinko, n, p);
        var amount = randAmount(rng, 0.1, 1.5);
        var payout = round8(amount * res.multiplier);
        var id = 'stk-plinko-' + n;
        rows.push({
          kind: 'plinko', nonce: n,
          row: stakeRow(pairs.plinko, id, 'plinko', n, amount, payout, res.multiplier,
            { rows: p.rows, risk: p.risk, bucket: res.detail.bucket, path: res.detail.path, multiplier: res.multiplier }, nextTime())
        });
      }
    })();

    /* ---------------------------- 4) Mines 1,500 (1-5 mines, 1-8 gems) */
    (function () {
      for (var n = 1; n <= 1500; n++) {
        var mines = randInt(rng, 1, 5);
        var gems = randInt(rng, 1, Math.min(5, 25 - mines));
        // player picks `gems` tiles in a random reveal order
        var tileOrder = [];
        for (var ti = 0; ti < 25; ti++) tileOrder.push(ti);
        for (var ts = 24; ts > 0; ts--) {
          var tj = Math.floor(rng() * (ts + 1));
          var tt = tileOrder[ts]; tileOrder[ts] = tileOrder[tj]; tileOrder[tj] = tt;
        }
        var picks = tileOrder.slice(0, gems);
        var p = { mines: mines, gems: gems, picks: picks };
        var res = evalTo('mines', pairs.mines, n, p);
        var amount = randAmount(rng, 0.1, 1);
        var payout = round8(amount * res.multiplier);
        var id = 'stk-mines-' + n;
        rows.push({
          kind: 'mines', nonce: n,
          row: stakeRow(pairs.mines, id, 'mines', n, amount, payout, res.multiplier,
            {
              mines: mines, gems: gems, picks: picks,
              minePositions: res.detail.minePositions,
              gemsRevealed: res.detail.gemsRevealed,
              win: res.detail.win,
              multiplier: res.multiplier
            }, nextTime())
        });
      }
    })();

    /* ---------------------------- 5) Keno 1,300 (random risk, 10 picks) */
    (function () {
      var pool = [];
      for (var i = 1; i <= 40; i++) pool.push(i);
      var risks = ['classic', 'low', 'medium', 'high'];
      for (var n = 1; n <= 1300; n++) {
        // deterministic picks: shuffle a copy with rng
        var arr = pool.slice();
        for (var s = arr.length - 1; s > 0; s--) {
          var j = Math.floor(rng() * (s + 1));
          var tmp = arr[s]; arr[s] = arr[j]; arr[j] = tmp;
        }
        var picks = arr.slice(0, 10).sort(function (a, b) { return a - b; });
        var risk = risks[n % 4];
        var p = { risk: risk, picks: picks };
        var res = evalTo('keno', pairs.keno, n, p);
        var amount = randAmount(rng, 0.1, 0.8);
        var payout = round8(amount * res.multiplier);
        var id = 'stk-keno-' + n;
        rows.push({
          kind: 'keno', nonce: n,
          row: stakeRow(pairs.keno, id, 'keno', n, amount, payout, res.multiplier,
            { risk: risk, picks: picks, drawn: res.detail.drawn, hits: res.detail.hits, multiplier: res.multiplier }, nextTime())
        });
      }
    })();

    /* ---------------------------- 6) Wheel 1,000 (10-50 segments) */
    (function () {
      var segs = [10, 20, 30, 40, 50];
      var risks = ['low', 'medium', 'high'];
      for (var n = 1; n <= 1000; n++) {
        var p = { segments: segs[n % 5], risk: risks[n % 3] };
        var res = evalTo('wheel', pairs.wheel, n, p);
        var amount = randAmount(rng, 0.1, 2);
        var payout = round8(amount * res.multiplier);
        var id = 'stk-wheel-' + n;
        rows.push({
          kind: 'wheel', nonce: n,
          row: stakeRow(pairs.wheel, id, 'wheel', n, amount, payout, res.multiplier,
            { segments: p.segments, risk: p.risk, segment: res.detail.segment, multiplier: res.multiplier }, nextTime())
        });
      }
    })();

    /* ---------------------------- 7) Generic CSV — 200 dice bets (separate pair) */
    var csvHeaders = ['id', 'game', 'server_seed', 'server_seed_hash', 'client_seed', 'nonce', 'amount', 'payout', 'payout_multiplier', 'roll', 'threshold', 'over'];
    var csvRows = [];
    (function () {
      var p = { threshold: 50, over: true };
      for (var n = 1; n <= 200; n++) {
        var res = evalTo('dice', pairs.csv, n, p);
        var amount = randAmount(rng, 0.25, 3);
        var payout = round8(amount * res.multiplier);
        var id = 'rb-' + n;
        var rec = {
          id: id, game: 'dice', server_seed: pairs.csv.seed, server_seed_hash: pairs.csv.hash,
          client_seed: pairs.csv.clientSeed, nonce: n, amount: amount, payout: payout,
          payout_multiplier: round4(res.multiplier), roll: res.detail.roll,
          threshold: p.threshold, over: 'true'
        };
        rows.push({ kind: 'csv', nonce: n, csv: rec });
      }
    })();

    /* ---------------------------- 8) Crash hash chain (200 rounds) */
    var salt = hex(rng, 32);
    var chain = [hex(rng, 32)];
    for (var hi = 1; hi <= 200; hi++) chain.push(crypto().sha256Hex(chain[hi - 1]));
    var crashRounds = [];
    (function () {
      for (var k = 200; k >= 1; k--) {
        var hash = chain[k];
        var prevHash = chain[k - 1];
        var ev = E.evalCrash(hash, salt, edge, 'sha256');
        var cashout = pick(rng, [1.5, 1.8, 2, 2.5, 3]);
        var amount = randAmount(rng, 0.25, 2.5);
        var win = ev.crashPoint >= cashout;
        crashRounds.push({
          round: k, hash: hash, prevHash: prevHash,
          crashPoint: ev.crashPoint, cashout: cashout,
          amount: amount, payout: win ? round8(amount * cashout) : 0,
          createdAt: nextTime()
        });
      }
    })();

    /* ----------------------------------------------------- anomaly injection */
    var injections = null;
    if (mode === 'anomaly') {
      injections = { tamperedOutcomes: 0, underpaid: 0, brokenCommitment: 0, nonceGap: 0, unrevealedBets: 0 };

      // 1) broken server-seed hash commitment (1 dedicated bet)
      var badSeed = hex(rng, 32);
      var goodHash = crypto().sha256Hex(badSeed);
      var badHash = (goodHash[0] === 'a' ? 'b' : 'a') + goodHash.slice(1);
      var badPair = { seed: badSeed, hash: badHash, clientSeed: hex(rng, 16) };
      (function () {
        var p = { threshold: 50, over: true };
        var res = evalTo('dice', badPair, 1, p);
        var amount = 1.5;
        var payout = round8(amount * res.multiplier);
        rows.push({
          kind: 'broken', nonce: 1,
          row: stakeRow(badPair, 'stk-epoch-bad', 'dice', 1, amount, payout, res.multiplier,
            { roll: res.detail.roll, threshold: 50, over: true, win: res.detail.win }, nextTime())
        });
        injections.brokenCommitment = 1;
      })();

      // 2) unrevealed seed pair: 8 keno bets, serverSeed omitted (hash only)
      var hiddenSeed = hex(rng, 32);
      var hiddenHash = crypto().sha256Hex(hiddenSeed);
      var hiddenPair = { seed: hiddenSeed, hash: hiddenHash, clientSeed: hex(rng, 16) };
      (function () {
        var picks = [2, 5, 9, 14, 18, 22, 27, 31, 36, 40];
        var p = { risk: 'medium', picks: picks };
        for (var n = 1; n <= 8; n++) {
          var res = evalTo('keno', hiddenPair, n, p);
          var amount = 0.5;
          var payout = round8(amount * res.multiplier);
          var r = stakeRow(hiddenPair, 'stk-pending-' + n, 'keno', n, amount, payout, res.multiplier,
            { risk: 'medium', picks: picks, drawn: res.detail.drawn, hits: res.detail.hits, multiplier: res.multiplier }, nextTime());
          delete r.serverSeed;           // not rotated yet
          delete r.data.serverSeed;
          rows.push({ kind: 'unrevealed', nonce: n, row: r });
          injections.unrevealedBets++;
        }
      })();

      // 3) three tampered outcomes (recorded result altered, payout left as-is)
      function findRow(kind, nonce) {
        for (var i = 0; i < rows.length; i++) if (rows[i].kind === kind && rows[i].nonce === nonce) return rows[i].row;
        return null;
      }
      var r1 = findRow('dice', 777);
      if (r1) { r1.data.state.roll = round2((r1.data.state.roll + 17.31) % 100); injections.tamperedOutcomes++; }
      var r2 = findRow('limbo', 333);
      if (r2) { r2.data.state.result = round2(r2.data.state.result + 2.5); injections.tamperedOutcomes++; }
      var r3 = findRow('keno', 111);
      if (r3) {
        var dr = r3.data.state.drawn.slice();
        dr[0] = dr[0] === 40 ? 1 : dr[0] + 1;
        if (dr.indexOf(dr[0]) !== dr.lastIndexOf(dr[0])) dr[0] = dr[0] === 1 ? 40 : dr[0] - 2;
        r3.data.state.drawn = dr.sort(function (a, b) { return a - b; });
        injections.tamperedOutcomes++;
      }

      // 4) two underpaid payouts (verified rows, payout reduced)
      var r4 = findRow('plinko', 250);
      if (r4) { r4.payout = round8(r4.payout * 0.7); r4.data.payout = r4.payout; injections.underpaid++; }
      var r5 = null;
      for (var mn = 600; mn < 1500; mn++) {
        var cand = findRow('mines', mn);
        if (cand && cand.payout > 0.02) { r5 = cand; break; }
      }
      if (r5) { r5.payout = round8(r5.payout * 0.6); r5.data.payout = r5.payout; injections.underpaid++; }

      // 5) one nonce gap: drop dice nonce 1500 from the 1..3000 sequence
      rows = rows.filter(function (x) { return !(x.kind === 'dice' && x.nonce === 1500); });
      injections.nonceGap = 1;
    }

    /* ------------------------------------------------------------- serialize */
    var cleanBase = opts.seed == null ? BASE_SEED : opts.seed;
    void cleanBase;

    var stakeRows = [];
    for (var ri = 0; ri < rows.length; ri++) if (rows[ri].row) stakeRows.push(rows[ri].row);
    var stakeText = '[\n' + stakeRows.map(function (r) { return JSON.stringify(r); }).join(',\n') + '\n]';

    var csvLines = [csvHeaders.join(',')];
    for (var ci = 0; ci < rows.length; ci++) {
      var cr = rows[ci].csv;
      if (!cr) continue;
      csvLines.push(csvHeaders.map(function (h) {
        var v = cr[h];
        if (v == null) return '';
        var s = String(v);
        return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
      }).join(','));
    }
    var csvText = '\ufeff' + csvLines.join('\r\n') + '\r\n';

    var crashText = JSON.stringify({
      game: 'crash',
      protocol: 'generic-crash-chain-v1',
      salt: salt,
      houseEdge: edge,
      rounds: crashRounds
    }, null, 1);

    return {
      mode: mode,
      files: [
        { name: mode === 'anomaly' ? 'stake-originals-anomaly.json' : 'stake-originals.json', text: stakeText },
        { name: 'roobet-dice-export.csv', text: csvText },
        { name: 'crash-chain-200.json', text: crashText }
      ],
      meta: {
        mode: mode,
        originals: 10000,
        csvBets: 200,
        crashRounds: 200,
        injected: injections,
        pairs: 8,
        seed: opts.seed != null ? opts.seed : BASE_SEED
      }
    };
  }

  var api = { build: build, BASE_SEED: BASE_SEED };

  global.PFA = global.PFA || {};
  global.PFA.Sample = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : (typeof globalThis !== 'undefined' ? globalThis : this));
