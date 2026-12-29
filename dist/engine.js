/* PFA Engine — Stake cursor-v2 game math, 3-layer verification/statistics,
 * manual seed-pair range scanner, forensics tracing and import pipeline.
 * Works in the Web Worker, the page (forensics) and Node (tests).
 *
 * Protocol (Stake cursor-v2):
 *   bytes(cursor round r) = HMAC_SHA256(key = serverSeed, msg = `${clientSeed}:${nonce}:${r}`)
 *   float per 4 bytes      = b0/256 + b1/256^2 + b2/256^3 + b3/256^4
 *   r increments every 32 bytes (8 floats); floats continue across rounds.
 *
 * Legacy compatibility: provably-fair-audit 1.2.0 (PyPI) used
 *   digest = HMAC_SHA256(serverSeed, `${clientSeed}:${nonce}`), first 32/52 bits.
 * Those exact formulas live in PFA.Engine.legacy and are vector-tested.
 */
(function (global) {
  'use strict';

  var C = global.PFA.Crypto;
  var A = global.PFA.Archive;

  var VERSION = '1.0.0';
  var PROTOCOL = 'stake-cursor-v2';
  var DEFAULT_EDGE = 0.01;

  /* ----------------------------------------------------------------- tables */

  var PLINKO = {
    8: {
      low: [5.6, 2.1, 1.1, 1, 0.5, 1, 1.1, 2.1, 5.6],
      medium: [13, 3, 1.3, 0.7, 0.4, 0.7, 1.3, 3, 13],
      high: [29, 4, 1.5, 0.3, 0.2, 0.3, 1.5, 4, 29]
    },
    9: {
      low: [5.6, 2, 1.6, 1, 0.7, 0.7, 1, 1.6, 2, 5.6],
      medium: [18, 4, 1.7, 0.9, 0.5, 0.5, 0.9, 1.7, 4, 18],
      high: [43, 7, 2, 0.6, 0.2, 0.2, 0.6, 2, 7, 43]
    },
    10: {
      low: [8.9, 3, 1.4, 1.1, 1, 0.5, 1, 1.1, 1.4, 3, 8.9],
      medium: [22, 5, 2, 1.4, 0.6, 0.4, 0.6, 1.4, 2, 5, 22],
      high: [76, 10, 3, 0.9, 0.3, 0.2, 0.3, 0.9, 3, 10, 76]
    },
    11: {
      low: [8.4, 3, 1.9, 1.3, 1, 0.7, 0.7, 1, 1.3, 1.9, 3, 8.4],
      medium: [24, 6, 3, 1.8, 0.7, 0.5, 0.5, 0.7, 1.8, 3, 6, 24],
      high: [120, 14, 5.2, 1.4, 0.4, 0.2, 0.2, 0.4, 1.4, 5.2, 14, 120]
    },
    12: {
      low: [10, 3, 1.6, 1.4, 1.1, 1, 0.5, 1, 1.1, 1.4, 1.6, 3, 10],
      medium: [33, 11, 4, 2, 1.1, 0.6, 0.3, 0.6, 1.1, 2, 4, 11, 33],
      high: [170, 24, 8.1, 2, 0.7, 0.2, 0.2, 0.2, 0.7, 2, 8.1, 24, 170]
    },
    13: {
      low: [8.1, 4, 3, 1.9, 1.2, 0.9, 0.7, 0.7, 0.9, 1.2, 1.9, 3, 4, 8.1],
      medium: [43, 13, 6, 3, 1.3, 0.7, 0.4, 0.4, 0.7, 1.3, 3, 6, 13, 43],
      high: [260, 37, 11, 4, 1, 0.2, 0.2, 0.2, 0.2, 1, 4, 11, 37, 260]
    },
    14: {
      low: [7.1, 4, 1.9, 1.4, 1.3, 1.1, 1, 0.5, 1, 1.1, 1.3, 1.4, 1.9, 4, 7.1],
      medium: [58, 15, 7, 4, 1.9, 1, 0.5, 0.2, 0.5, 1, 1.9, 4, 7, 15, 58],
      high: [420, 56, 18, 5, 1.9, 0.3, 0.2, 0.2, 0.2, 0.3, 1.9, 5, 18, 56, 420]
    },
    15: {
      low: [15, 8, 3, 2, 1.5, 1.1, 1, 0.7, 0.7, 1, 1.1, 1.5, 2, 3, 8, 15],
      medium: [88, 18, 11, 5, 3, 1.3, 0.5, 0.3, 0.3, 0.5, 1.3, 3, 5, 11, 18, 88],
      high: [620, 83, 27, 8, 3, 0.5, 0.2, 0.2, 0.2, 0.2, 0.5, 3, 8, 27, 83, 620]
    },
    16: {
      low: [16, 9, 2, 1.4, 1.4, 1.2, 1.1, 1, 0.5, 1, 1.1, 1.2, 1.4, 1.4, 2, 9, 16],
      medium: [110, 41, 10, 5, 3, 1.5, 1, 0.5, 0.3, 0.5, 1, 1.5, 3, 5, 10, 41, 110],
      high: [1000, 130, 26, 9, 4, 2, 0.2, 0.2, 0.2, 0.2, 0.2, 2, 4, 9, 26, 130, 1000]
    }
  };

  /* Keno, 10 picks, Stake 10-spot tables. Index = hits (0..10). */
  var KENO = {
    classic: [0, 0, 0, 1.4, 2.25, 4.5, 8, 17, 50, 80, 100],
    low: [0, 0, 1.1, 1.2, 1.3, 1.8, 3.5, 13, 50, 250, 1000],
    medium: [0, 0, 0, 1.6, 2, 4, 7, 26, 100, 500, 1000],
    high: [0, 0, 0, 0, 3.5, 8, 13, 63, 500, 800, 1000]
  };

  /* Wheel: segment index -> multiplier. Segment i = floor(float * segments). */
  function repeat(a, n) { var o = []; for (var i = 0; i < n; i++) o = o.concat(a); return o; }
  function zeros(n, last) { var o = []; for (var i = 0; i < n; i++) o.push(0); if (last != null) o.push(last); return o; }
  var WHEEL = {
    10: {
      low: [1.5, 1.2, 1.2, 1.2, 0, 1.2, 1.2, 1.2, 1.2, 0],
      medium: [0, 1.9, 0, 1.5, 0, 2, 0, 1.5, 0, 3],
      high: zeros(9, 9.9)
    },
    20: {
      low: repeat([1.5, 1.2, 1.2, 1.2, 0, 1.2, 1.2, 1.2, 1.2, 0], 2),
      medium: [1.5, 0, 2, 0, 2, 0, 2, 0, 1.5, 0, 3, 0, 1.8, 0, 2, 0, 2, 0, 2, 0],
      high: zeros(19, 19.8)
    },
    30: {
      low: repeat([1.5, 1.2, 1.2, 1.2, 0, 1.2, 1.2, 1.2, 1.2, 0], 3),
      medium: [1.5, 0, 1.5, 0, 2, 0, 1.5, 0, 2, 0, 2, 0, 1.5, 0, 3, 0, 1.5, 0, 2, 0, 2, 0, 1.7, 0, 4, 0, 1.5, 0, 2, 0],
      high: zeros(29, 29.7)
    },
    40: {
      low: repeat([1.5, 1.2, 1.2, 1.2, 0, 1.2, 1.2, 1.2, 1.2, 0], 4),
      medium: [2, 0, 3, 0, 2, 0, 1.5, 0, 3, 0, 1.5, 0, 1.5, 0, 2, 0, 1.5, 0, 3, 0, 1.5, 0, 2, 0, 2, 0, 1.6, 0, 2, 0, 1.5, 0, 3, 0, 1.5, 0, 2, 0, 1.5, 0],
      high: zeros(39, 39.6)
    },
    50: {
      low: repeat([1.5, 1.2, 1.2, 1.2, 0, 1.2, 1.2, 1.2, 1.2, 0], 5),
      medium: [2, 0, 1.5, 0, 2, 0, 1.5, 0, 3, 0, 1.5, 0, 1.5, 0, 2, 0, 1.5, 0, 3, 0, 1.5, 0, 2, 0, 1.5, 0, 2, 0, 2, 0, 1.5, 0, 3, 0, 1.5, 0, 2, 0, 1.5, 0, 1.5, 0, 5, 0, 1.5, 0, 2, 0, 1.5, 0],
      high: zeros(49, 49.5)
    }
  };

  var GAME_NAMES = ['dice', 'limbo', 'plinko', 'mines', 'keno', 'wheel', 'crash', 'slide'];
  var GAME_LABELS = { dice: 'Dice', limbo: 'Limbo', plinko: 'Plinko', mines: 'Mines', keno: 'Keno', wheel: 'Wheel', crash: 'Crash', slide: 'Slide' };

  /* ------------------------------------------------------------------ math */

  function toNum(v) {
    if (v === null || v === undefined || v === '') return null;
    if (typeof v === 'number') return isFinite(v) ? v : null;
    var s = String(v).replace(/[^0-9eE+\-.]/g, '');
    if (s === '' || s === '-' || s === '.') return null;
    var n = Number(s);
    return isFinite(n) ? n : null;
  }
  function toInt(v) {
    var n = toNum(v);
    return n == null ? null : Math.round(n);
  }
  function boolFrom(v) {
    if (v === true || v === 1) return true;
    if (v === false || v === 0) return false;
    var s = String(v == null ? '' : v).trim().toLowerCase();
    return s === 'true' || s === '1' || s === 'over' || s === 'yes' || s === 'y';
  }
  function riskOf(v) {
    var s = String(v == null ? '' : v).trim().toLowerCase();
    if (s === 'low' || s === 'medium' || s === 'high' || s === 'classic') return s;
    if (s === 'mid' || s === 'normal') return 'medium';
    return 'medium';
  }
  function normGame(v) {
    var raw = String(v == null ? '' : v).trim();
    var s = raw.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (GAME_NAMES.indexOf(s) >= 0) return s;
    if (s.indexOf('dice') >= 0) return 'dice';
    if (s.indexOf('limbo') >= 0) return 'limbo';
    if (s.indexOf('plinko') >= 0) return 'plinko';
    if (s.indexOf('mine') >= 0) return 'mines';
    if (s.indexOf('keno') >= 0) return 'keno';
    if (s.indexOf('wheel') >= 0) return 'wheel';
    if (s.indexOf('crash') >= 0) return 'crash';
    if (s.indexOf('slide') >= 0) return 'slide';
    return raw.toLowerCase().slice(0, 40) || 'unknown';
  }
  function isSupported(game) { return GAME_NAMES.indexOf(game) >= 0; }
  function isCrashFamily(game) { return game === 'crash' || game === 'slide'; }

  function comb(n, k) {
    if (k < 0 || k > n) return 0;
    k = Math.min(k, n - k);
    var r = 1;
    for (var i = 0; i < k; i++) r = r * (n - i) / (i + 1);
    return r;
  }
  function round2(x) { return Math.round(x * 100) / 100; }
  function round8(x) { return Math.round(x * 1e8) / 1e8; }

  var INV256 = 1 / 256, INV256_2 = 1 / 65536, INV256_3 = 1 / 16777216, INV256_4 = 1 / 4294967296;
  function floatFromBytes(b, o) {
    return b[o] * INV256 + b[o + 1] * INV256_2 + b[o + 2] * INV256_3 + b[o + 3] * INV256_4;
  }

  /* --------------------------------------------------------- byte generator */

  function FloatStream(pre, clientSeed, nonce, trace) {
    this.pre = pre;
    this.prefix = String(clientSeed) + ':' + nonce + ':';
    this.round = -1;
    this.block = null;
    this.pos = 0; // float index within the current 32-byte block
    this.trace = trace || null;
    this.first = null;
  }
  FloatStream.prototype._load = function () {
    this.round++;
    var msg = this.prefix + this.round;
    var block = C.hmacSha256Prepared(this.pre, msg);
    this.block = block;
    this.pos = 0;
    if (this.trace) {
      this.trace.hmacBlocks.push({
        cursor: this.round,
        message: msg,
        hex: C.bytesToHex(block),
        bytes: Array.prototype.slice.call(block)
      });
    }
  };
  FloatStream.prototype.next = function () {
    if (this.pos >= 8 || !this.block) this._load();
    var b = this.block, o = this.pos * 4;
    var v = b[o] * INV256 + b[o + 1] * INV256_2 + b[o + 2] * INV256_3 + b[o + 3] * INV256_4;
    if (this.first === null) this.first = v;
    if (this.trace) {
      this.trace.floats.push({
        index: this.trace.floats.length,
        cursor: this.round,
        byteOffset: o,
        bytesHex: C.bytesToHex(b.subarray(o, o + 4)),
        bytes: [b[o], b[o + 1], b[o + 2], b[o + 3]],
        value: v
      });
    }
    this.pos++;
    return v;
  };

  /* ------------------------------------------------------------- game eval */

  /* Evaluates a game from a FloatStream. Returns
   * { outcomeKey, outcomeLabel, multiplier (null if params incomplete),
   *   payoutKnown, float (first float), detail }
   */
  function evalGame(game, fs, params, edge) {
    params = params || {};
    edge = edge == null ? DEFAULT_EDGE : edge;

    if (game === 'dice') {
      var f = fs.next();
      var roll = Math.floor(f * 10001) / 100;
      var threshold = toNum(params.threshold);
      var over = boolFrom(params.over);
      var win = null, mult = null, winChance = null;
      if (threshold != null) {
        winChance = over ? 100 - threshold : threshold;
        if (winChance > 0) {
          win = over ? roll > threshold : roll < threshold;
          mult = win ? (1 - edge) * 100 / winChance : 0;
        } else {
          win = false; mult = 0;
        }
      }
      return {
        outcomeKey: roll.toFixed(2),
        outcomeLabel: roll.toFixed(2),
        multiplier: mult,
        payoutKnown: mult != null,
        float: f,
        detail: { roll: roll, threshold: threshold, over: over, win: win, winChance: winChance, lattice: 10001 }
      };
    }

    if (game === 'limbo') {
      var f2 = fs.next();
      var fp = 1e8 / (f2 * 1e8) * (1 - edge);
      var result = Math.floor(fp * 100) / 100;
      if (!isFinite(result)) result = 1e9; // f === 0 (2^-32): display safety cap
      result = Math.max(1, result);
      var target = toNum(params.targetMultiplier != null ? params.targetMultiplier : (params.target != null ? params.target : params.cashout));
      var lwin = null, lmult = null;
      if (target != null && target >= 1) {
        lwin = result >= target;
        lmult = lwin ? target : 0;
      }
      return {
        outcomeKey: result.toFixed(2),
        outcomeLabel: result.toFixed(2) + 'x',
        multiplier: lmult,
        payoutKnown: lmult != null,
        float: f2,
        detail: { result: result, targetMultiplier: target, win: lwin }
      };
    }

    if (game === 'plinko') {
      var rows = toInt(params.rows);
      if (rows == null || rows < 8) rows = 8;
      if (rows > 16) rows = 16;
      var prisk = riskOf(params.risk);
      var rights = 0, path = '';
      for (var i = 0; i < rows; i++) {
        var pf = fs.next();
        if (pf < 0.5) { path += 'L'; } else { path += 'R'; rights++; }
      }
      var ptable = PLINKO[rows][prisk] || PLINKO[rows].medium;
      var pmult = ptable[rights];
      return {
        outcomeKey: String(rights),
        outcomeLabel: 'Bucket ' + rights + ' · ' + pmult + 'x',
        multiplier: pmult,
        payoutKnown: true,
        float: fs.first,
        detail: { rows: rows, risk: prisk, bucket: rights, table: ptable, path: path, floatsUsed: rows }
      };
    }

    if (game === 'mines') {
      var mines = toInt(params.mines);
      if (mines == null || mines < 1) mines = 1;
      if (mines > 24) mines = 24;
      var gems = toInt(params.gems);
      if (gems == null) gems = 0;
      if (gems < 0) gems = 0;
      if (gems > 25 - mines) gems = 25 - mines;
      var order = [];
      for (var t = 0; t < 25; t++) order.push(t);
      for (var s = 24; s > 0; s--) {
        var j = Math.floor(fs.next() * (s + 1));
        var tmp = order[s]; order[s] = order[j]; order[j] = tmp;
      }
      var minePos = order.slice(0, mines).sort(function (a, b) { return a - b; });
      var gemOrder = order.slice(mines);
      var mineSet = {};
      for (var mi = 0; mi < minePos.length; mi++) mineSet[minePos[mi]] = 1;
      var picks = null;
      if (Array.isArray(params.picks)) picks = params.picks.map(function (x) { return toInt(x); });
      else if (typeof params.picks === 'string') picks = params.picks.split(/[,\s]+/).map(function (x) { return toInt(x); }).filter(function (x) { return x != null; });
      var mmult = 0, lostAt = -1, win = null;
      if (picks && picks.length >= gems && gems > 0) {
        win = true;
        for (var pk = 0; pk < gems; pk++) {
          if (mineSet[picks[pk]]) { win = false; lostAt = pk; break; }
        }
        mmult = win ? round2((1 - edge) * comb(25, gems) / comb(25 - mines, gems)) : 0;
      } else {
        if (gems > 0) mmult = round2((1 - edge) * comb(25, gems) / comb(25 - mines, gems));
      }
      return {
        outcomeKey: minePos.join(','),
        outcomeLabel: minePos.join(' '),
        multiplier: mmult,
        payoutKnown: true,
        float: fs.first,
        detail: { mines: mines, gems: gems, minePositions: minePos, gemOrder: gemOrder, picks: picks ? picks.slice(0, gems) : null, gemsRevealed: lostAt >= 0 ? lostAt : (win === false ? 0 : gems), win: win, floatsUsed: 24 }
      };
    }

    if (game === 'keno') {
      var krisk = riskOf(params.risk);
      var pool = [];
      for (var k = 1; k <= 40; k++) pool.push(k);
      var drawn = [];
      for (var d = 0; d < 10; d++) {
        var jf = fs.next();
        var idx = Math.floor(jf * (40 - d));
        if (idx > 39 - d) idx = 39 - d;
        drawn.push(pool[idx]);
        pool[idx] = pool[39 - d];
      }
      var drawnSorted = drawn.slice().sort(function (a, b) { return a - b; });
      var picks = null;
      if (Array.isArray(params.picks)) {
        picks = params.picks.map(function (x) { return toInt(x); }).filter(function (x) { return x != null && x >= 1 && x <= 40; });
        var seenPick = {};
        picks = picks.filter(function (x) { if (seenPick[x]) return false; seenPick[x] = 1; return true; });
      } else if (typeof params.picks === 'string') {
        picks = params.picks.split(/[,\s]+/).map(function (x) { return toInt(x); }).filter(function (x) { return x != null && x >= 1 && x <= 40; });
      }
      var hits = null, kmult = null;
      if (picks && picks.length > 0) {
        var drawnSet = {};
        for (var di = 0; di < drawnSorted.length; di++) drawnSet[drawnSorted[di]] = 1;
        hits = 0;
        for (var pi = 0; pi < picks.length; pi++) if (drawnSet[picks[pi]]) hits++;
        var ktable = KENO[krisk] || KENO.medium;
        kmult = ktable[hits] != null ? ktable[hits] : 0;
      }
      return {
        outcomeKey: drawnSorted.join(','),
        outcomeLabel: drawnSorted.join(' '),
        multiplier: kmult,
        payoutKnown: kmult != null,
        float: fs.first,
        detail: { risk: krisk, picks: picks, drawn: drawnSorted, hits: hits, table: KENO[krisk] || KENO.medium, floatsUsed: 10 }
      };
    }

    if (game === 'wheel') {
      var wf = fs.next();
      var segments = toInt(params.segments);
      if (!WHEEL[segments]) segments = 10;
      var wrisk = riskOf(params.risk);
      var wtable = WHEEL[segments][wrisk] || WHEEL[segments].medium;
      var seg = Math.floor(wf * segments);
      if (seg >= segments) seg = segments - 1;
      if (seg < 0) seg = 0;
      var wmult = wtable[seg];
      return {
        outcomeKey: String(seg),
        outcomeLabel: 'Segment ' + seg + ' · ' + wmult + 'x',
        multiplier: wmult,
        payoutKnown: true,
        float: wf,
        detail: { segments: segments, risk: wrisk, segment: seg, table: wtable }
      };
    }

    throw new Error('Unsupported game: ' + game);
  }

  /* Crash / Slide: salted HMAC crash point from a chain hash. */
  function evalCrash(hash, salt, edge, mode) {
    edge = edge == null ? DEFAULT_EDGE : edge;
    mode = mode || 'sha256';
    hash = String(hash || '').trim();
    salt = String(salt == null ? '' : salt);
    var u, macHex;
    if (mode === 'bcgame') {
      var mac = C.hmacSha512(salt, hash);
      macHex = C.bytesToHex(mac);
      var h52 = 0;
      for (var i = 0; i < 13; i++) h52 = h52 * 16 + parseInt(macHex[i], 16);
      u = h52 / 4503599627370496; // 2^52
    } else {
      var mac2 = C.hmacSha256(salt, hash);
      macHex = C.bytesToHex(mac2);
      u = floatFromBytes(mac2, 0);
    }
    var cp = Math.floor((1 - edge) / (1 - u) * 100) / 100;
    if (!isFinite(cp)) cp = 1e9;
    cp = Math.max(1, cp);
    return { crashPoint: cp, u: u, macHex: macHex, mode: mode, salt: salt, hash: hash };
  }

  /* ------------------------------------------------------ payout game moments
   * Exact mean & variance of the payout multiplier for one bet's params.
   * Returns { mean, variance } or null when params are incomplete. */
  function gameMoments(game, params, edge) {
    params = params || {};
    edge = edge == null ? DEFAULT_EDGE : edge;
    if (game === 'dice') {
      var threshold = toNum(params.threshold);
      if (threshold == null) return null;
      var over = boolFrom(params.over);
      var wc = over ? 100 - threshold : threshold;
      if (wc <= 0) return null;
      var p = wc / 100;
      var m = (1 - edge) / p;
      return { mean: p * m, variance: p * m * m - p * m * p * m };
    }
    if (game === 'limbo') {
      var t = toNum(params.targetMultiplier != null ? params.targetMultiplier : (params.target != null ? params.target : params.cashout));
      if (t == null || t < 1) return null;
      var lp = Math.min(1, (1 - edge) / t);
      return { mean: lp * t, variance: lp * t * t - lp * t * lp * t };
    }
    if (game === 'plinko') {
      var rows = toInt(params.rows); if (rows == null || rows < 8) rows = 8; if (rows > 16) rows = 16;
      var risk = riskOf(params.risk);
      var tb = PLINKO[rows][risk] || PLINKO[rows].medium;
      var n = Math.pow(2, rows), mean = 0, sq = 0;
      for (var k = 0; k < tb.length; k++) {
        var pk = comb(rows, k) / n;
        mean += pk * tb[k]; sq += pk * tb[k] * tb[k];
      }
      return { mean: mean, variance: sq - mean * mean };
    }
    if (game === 'mines') {
      var mines = toInt(params.mines); if (mines == null || mines < 1) mines = 1; if (mines > 24) mines = 24;
      var gems = toInt(params.gems == null ? 0 : params.gems);
      if (gems < 0) gems = 0; if (gems > 25 - mines) gems = 25 - mines;
      if (gems === 0) return { mean: 0, variance: 0 };
      var mp = comb(25 - mines, gems) / comb(25, gems);
      var mm = round2((1 - edge) / mp);
      return { mean: mp * mm, variance: mp * mm * mm - mp * mm * mp * mm };
    }
    if (game === 'keno') {
      var krisk = riskOf(params.risk);
      var kt = KENO[krisk] || KENO.medium;
      var picks = Array.isArray(params.picks) ? params.picks.length : 10;
      if (picks < 1 || picks > 10) picks = 10;
      var total = comb(40, 10), kmean = 0, ksq = 0;
      for (var h = 0; h <= 10; h++) {
        var ph = comb(picks, h) * comb(40 - picks, 10 - h) / total;
        var mv = kt[h] != null ? kt[h] : 0;
        kmean += ph * mv; ksq += ph * mv * mv;
      }
      return { mean: kmean, variance: ksq - kmean * kmean };
    }
    if (game === 'wheel') {
      var segments = toInt(params.segments); if (!WHEEL[segments]) segments = 10;
      var wrisk = riskOf(params.risk);
      var wt = WHEEL[segments][wrisk] || WHEEL[segments].medium;
      var wm = 0, wsq = 0;
      for (var i = 0; i < wt.length; i++) { wm += wt[i]; wsq += wt[i] * wt[i]; }
      wm /= wt.length; wsq /= wt.length;
      return { mean: wm, variance: wsq - wm * wm };
    }
    if (game === 'crash' || game === 'slide') {
      var cT = toNum(params.cashout != null ? params.cashout : (params.target != null ? params.target : params.targetMultiplier));
      if (cT == null || cT < 1) return null;
      var cp = Math.min(1, (1 - edge) / cT);
      return { mean: cp * cT, variance: cp * cT * cT - cp * cT * cp * cT };
    }
    return null;
  }

  /* ----------------------------------------------------------- stats library */

  function erfc(x) {
    // Numerical Recipes erfcc, fractional error < 1.2e-7
    var z = Math.abs(x);
    var t = 1 / (1 + 0.5 * z);
    var r = t * Math.exp(-z * z - 1.26551223 + t * (1.00002368 + t * (0.37409196 + t * (0.09678418 +
      t * (-0.18628806 + t * (0.27886807 + t * (-1.13520398 + t * (1.48851587 +
      t * (-0.82215223 + t * 0.17087277)))))))));
    return x >= 0 ? r : 2 - r;
  }
  function normalCdf(x) { return 0.5 * erfc(-x / Math.SQRT2); }
  function normalTwoTailedP(z) { return Math.max(0, Math.min(1, erfc(Math.abs(z) / Math.SQRT2))); }

  function gammaln(x) {
    var cof = [76.18009172947146, -86.50532032941677, 24.01409824083091,
      -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
    var y = x, tmp = x + 5.5;
    tmp -= (x + 0.5) * Math.log(tmp);
    var ser = 1.000000000190015;
    for (var j = 0; j < 6; j++) ser += cof[j] / ++y;
    return -tmp + Math.log(2.5066282746310005 * ser / x);
  }
  /* Regularized upper incomplete gamma Q(a, x) */
  function gammaQ(a, x) {
    if (x <= 0) return 1;
    if (x < a + 1) {
      // series for P(a,x)
      var ap = a, sum = 1 / a, del = sum;
      for (var n = 1; n <= 500; n++) {
        ap += 1; del *= x / ap; sum += del;
        if (Math.abs(del) < Math.abs(sum) * 1e-14) break;
      }
      var p = sum * Math.exp(-x + a * Math.log(x) - gammaln(a));
      return Math.max(0, Math.min(1, 1 - p));
    }
    // Lentz continued fraction for Q(a,x)
    var b = x + 1 - a, c = 1e300, d = 1 / b, h = d;
    for (var i = 1; i <= 500; i++) {
      var an = -i * (i - a);
      b += 2;
      d = an * d + b; if (Math.abs(d) < 1e-300) d = 1e-300;
      c = b + an / c; if (Math.abs(c) < 1e-300) c = 1e-300;
      d = 1 / d;
      var del2 = d * c;
      h *= del2;
      if (Math.abs(del2 - 1) < 1e-14) break;
    }
    return Math.max(0, Math.min(1, Math.exp(-x + a * Math.log(x) - gammaln(a)) * h));
  }

  function betai(a, b, x) {
    if (x <= 0) return 0;
    if (x >= 1) return 1;
    var bt = Math.exp(gammaln(a + b) - gammaln(a) - gammaln(b) + a * Math.log(x) + b * Math.log(1 - x));
    function betacf(a2, b2, x2) {
      var MAXIT = 300, EPS = 3e-14, FPMIN = 1e-300;
      var qab = a2 + b2, qap = a2 + 1, qam = a2 - 1;
      var c = 1, d = 1 - qab * x2 / qap;
      if (Math.abs(d) < FPMIN) d = FPMIN;
      d = 1 / d; var h = d;
      for (var m = 1; m <= MAXIT; m++) {
        var m2 = 2 * m;
        var aa = m * (b2 - m) * x2 / ((qam + m2) * (a2 + m2));
        d = 1 + aa * d; if (Math.abs(d) < FPMIN) d = FPMIN;
        c = 1 + aa / c; if (Math.abs(c) < FPMIN) c = FPMIN;
        d = 1 / d; h *= d * c;
        aa = -(a2 + m) * (qab + m) * x2 / ((a2 + m2) * (qap + m2));
        d = 1 + aa * d; if (Math.abs(d) < FPMIN) d = FPMIN;
        c = 1 + aa / c; if (Math.abs(c) < FPMIN) c = FPMIN;
        d = 1 / d; var del = d * c; h *= del;
        if (Math.abs(del - 1) < EPS) break;
      }
      return h;
    }
    if (x < (a + 1) / (a + b + 2)) return bt * betacf(a, b, x) / a;
    return 1 - bt * betacf(b, a, 1 - x) / b;
  }

  function chiSquareTest(floats, bins) {
    bins = bins || 20;
    var counts = new Array(bins);
    for (var i = 0; i < bins; i++) counts[i] = 0;
    var n = 0;
    for (var k = 0; k < floats.length; k++) {
      var f = floats[k];
      if (f == null || !isFinite(f)) continue;
      var b = Math.floor(f * bins);
      if (b < 0) b = 0; if (b >= bins) b = bins - 1;
      counts[b]++; n++;
    }
    var expected = n / bins;
    var stat = 0;
    if (expected > 0) {
      for (var j = 0; j < bins; j++) {
        var diff = counts[j] - expected;
        stat += diff * diff / expected;
      }
    }
    var df = bins - 1;
    var p = n > 0 ? gammaQ(df / 2, stat / 2) : 1;
    return { bins: bins, n: n, counts: counts, expected: expected, statistic: stat, df: df, p: p };
  }

  function ksTest(floats) {
    var arr = [];
    for (var i = 0; i < floats.length; i++) {
      var f = floats[i];
      if (f != null && isFinite(f)) arr.push(Math.min(Math.max(f, 0), 1));
    }
    arr.sort(function (a, b) { return a - b; });
    var n = arr.length;
    if (n < 2) return { n: n, d: 0, p: 1 };
    var dPlus = 0, dMinus = 0;
    for (var j = 0; j < n; j++) {
      var dp = (j + 1) / n - arr[j];
      var dm = arr[j] - j / n;
      if (dp > dPlus) dPlus = dp;
      if (dm > dMinus) dMinus = dm;
    }
    var d = Math.max(dPlus, dMinus);
    var lambda = (Math.sqrt(n) + 0.12 + 0.11 / Math.sqrt(n)) * d;
    var sum = 0;
    for (var k = 1; k <= 100; k++) {
      var term = Math.exp(-2 * k * k * lambda * lambda);
      sum += (k % 2 === 1 ? 1 : -1) * term;
      if (term < 1e-14) break;
    }
    var p = Math.max(0, Math.min(1, 2 * sum));
    return { n: n, d: d, p: p, lambda: lambda };
  }

  function runsTest(floats) {
    var n1 = 0, n2 = 0, runs = 0, prev = null, eq = 0;
    for (var i = 0; i < floats.length; i++) {
      var f = floats[i];
      if (f == null || !isFinite(f)) continue;
      if (f === 0.5) { eq++; continue; }
      var above = f > 0.5;
      if (above) n1++; else n2++;
      if (prev === null || above !== prev) runs++;
      prev = above;
    }
    var n = n1 + n2;
    if (n1 < 1 || n2 < 1 || n < 2) return { n: n, n1: n1, n2: n2, runs: runs, z: 0, p: 1, note: 'insufficient above/below samples' };
    var mean = 2 * n1 * n2 / n + 1;
    var variance = 2 * n1 * n2 * (2 * n1 * n2 - n) / (n * n * (n - 1));
    var z = variance > 0 ? (runs - mean) / Math.sqrt(variance) : 0;
    return { n: n, n1: n1, n2: n2, runs: runs, mean: mean, z: z, p: normalTwoTailedP(z), excluded: eq };
  }

  function autocorrTest(floats) {
    var xs = [];
    for (var i = 0; i < floats.length; i++) {
      var f = floats[i];
      if (f != null && isFinite(f)) xs.push(f);
    }
    var n = xs.length;
    if (n < 4) return { n: n, r: 0, t: 0, p: 1 };
    var mean = 0;
    for (var j = 0; j < n; j++) mean += xs[j];
    mean /= n;
    var num = 0, den = 0;
    for (var k = 0; k < n; k++) {
      var d = xs[k] - mean;
      den += d * d;
      if (k > 0) num += d * (xs[k - 1] - mean);
    }
    var r = den > 0 ? num / den : 0;
    var df = n - 2;
    var t, p;
    if (Math.abs(r) >= 1) { t = r > 0 ? Infinity : -Infinity; p = 0; }
    else {
      t = r * Math.sqrt(df / (1 - r * r));
      p = betai(df / 2, 0.5, df / (df + t * t));
    }
    return { n: n, r: r, t: t, df: df, p: Math.max(0, Math.min(1, p)) };
  }

  function describeFloats(floats) {
    var xs = [];
    for (var i = 0; i < floats.length; i++) {
      var f = floats[i];
      if (f != null && isFinite(f)) xs.push(f);
    }
    var n = xs.length;
    if (!n) return { n: 0, mean: null, sd: null, min: null, max: null };
    var mean = 0, min = Infinity, max = -Infinity;
    for (var j = 0; j < n; j++) { mean += xs[j]; if (xs[j] < min) min = xs[j]; if (xs[j] > max) max = xs[j]; }
    mean /= n;
    var ss = 0;
    for (var k = 0; k < n; k++) { var d = xs[k] - mean; ss += d * d; }
    return { n: n, mean: mean, sd: n > 1 ? Math.sqrt(ss / (n - 1)) : 0, min: min, max: max };
  }

  function histogram(floats, bins) {
    bins = bins || 20;
    var counts = new Array(bins);
    for (var i = 0; i < bins; i++) counts[i] = 0;
    var n = 0;
    for (var k = 0; k < floats.length; k++) {
      var f = floats[k];
      if (f == null || !isFinite(f)) continue;
      var b = Math.floor(f * bins);
      if (b < 0) b = 0; if (b >= bins) b = bins - 1;
      counts[b]++; n++;
    }
    return { bins: bins, counts: counts, n: n, expected: n / bins };
  }

  function runStatSuite(floats) {
    var desc = describeFloats(floats);
    var chi10 = chiSquareTest(floats, 10);
    var chi20 = chiSquareTest(floats, 20);
    var ks = ksTest(floats);
    var runs = runsTest(floats);
    var ac = autocorrTest(floats);
    var hist = histogram(floats, 20);
    return {
      n: desc.n, mean: desc.mean, sd: desc.sd, min: desc.min, max: desc.max,
      chi10: chi10, chi20: chi20, ks: ks, runs: runs, autocorr: ac, hist: hist
    };
  }

  /* --------------------------------------------------------------- audit */

  function hashKeyOf(bet) {
    if (bet.serverSeedHash) return String(bet.serverSeedHash).trim().toLowerCase();
    if (bet.serverSeed) return C.sha256Hex(String(bet.serverSeed));
    return 'nohash';
  }

  function recordedOutcomeKey(game, recorded, params) {
    if (!recorded) return null;
    var r = recorded;
    if (game === 'dice') {
      var roll = toNum(r.roll != null ? r.roll : r.result);
      return roll == null ? null : roll.toFixed(2);
    }
    if (game === 'limbo') {
      var v = toNum(r.result != null ? r.result : r.multiplier);
      return v == null ? null : v.toFixed(2);
    }
    if (game === 'plinko') {
      var b = r.bucket != null ? r.bucket : r.slot;
      if (b == null && Array.isArray(r.path)) {
        var c = 0;
        for (var i = 0; i < r.path.length; i++) if (r.path[i] === 'R' || r.path[i] === 1 || r.path[i] === 'right') c++;
        return String(c);
      }
      var bn = toInt(b);
      return bn == null ? null : String(bn);
    }
    if (game === 'mines') {
      var mp = r.minePositions;
      if (mp == null && Array.isArray(r.mines)) mp = r.mines;
      if (mp == null && params && Array.isArray(params.minePositions)) mp = params.minePositions;
      if (!Array.isArray(mp)) return null;
      return mp.map(function (x) { return toInt(x); }).filter(function (x) { return x != null; }).sort(function (a, b) { return a - b; }).join(',');
    }
    if (game === 'keno') {
      var dr = r.drawn != null ? r.drawn : (r.result != null ? r.result : r.numbers);
      if (!Array.isArray(dr)) return null;
      return dr.map(function (x) { return toInt(x); }).filter(function (x) { return x != null; }).sort(function (a, b) { return a - b; }).join(',');
    }
    if (game === 'wheel') {
      var sg = toInt(r.segment != null ? r.segment : r.index);
      return sg == null ? null : String(sg);
    }
    if (game === 'crash' || game === 'slide') {
      var cp = toNum(r.crashPoint != null ? r.crashPoint : (r.crash != null ? r.crash : r.result));
      return cp == null ? null : round2(cp).toFixed(2);
    }
    return null;
  }

  function recordedOutcomeLabel(game, key) {
    if (key == null) return null;
    if (game === 'plinko') return 'Bucket ' + key;
    if (game === 'wheel') return 'Segment ' + key;
    if (game === 'keno') return key.replace(/,/g, ' ');
    if (game === 'mines') return key.replace(/,/g, ' ');
    if (game === 'limbo' || game === 'crash' || game === 'slide') return key + 'x';
    return key;
  }

  function emptyAgg() {
    return { count: 0, verified: 0, outcome_mismatch: 0, payout_mismatch: 0, seed_hash_mismatch: 0, unrevealed: 0, unsupported: 0, wagered: 0, returned: 0, expected: 0, payoutDelta: 0 };
  }

  function audit(bets, opts) {
    opts = opts || {};
    var edge = opts.houseEdge != null ? opts.houseEdge : DEFAULT_EDGE;
    var t0 = Date.now();
    var pairsMap = new Map();
    var chainsMap = new Map();
    var gameAgg = {};
    var rows = [];
    var floats = [];
    var counts = { outcome: 0, payout: 0, seedHash: 0, unrevealed: 0, unsupported: 0, chainBreak: 0 };
    var totals = { wagered: 0, returned: 0, expected: 0, payoutDelta: 0, shortfall: 0, overpay: 0, payoutFlagged: 0 };
    var expTotal = 0, varTotal = 0, rtpN = 0;
    var unsupportedGames = {};

    function getPair(bet) {
      var hk = hashKeyOf(bet);
      var cs = bet.clientSeed == null ? '' : String(bet.clientSeed);
      var key = hk + '|' + cs;
      var p = pairsMap.get(key);
      if (!p) {
        p = {
          key: key, serverSeedHash: bet.serverSeedHash ? String(bet.serverSeedHash).trim() : '',
          serverSeed: bet.serverSeed ? String(bet.serverSeed) : '',
          clientSeed: cs, conflict: false,
          commitment: 'unchecked', commitmentComputed: '',
          bets: 0, verified: 0, outcomeMismatches: 0, payoutMismatches: 0, seedHashMismatches: 0, unrevealed: 0,
          nonceList: [], nonces: null
        };
        pairsMap.set(key, p);
      }
      if (bet.serverSeed) {
        var ss = String(bet.serverSeed);
        if (!p.serverSeed) p.serverSeed = ss;
        else if (p.serverSeed !== ss) p.conflict = true;
      }
      return p;
    }

    function getChain(id, salt, mode) {
      var ch = chainsMap.get(id);
      if (!ch) {
        ch = { id: id, salt: salt || '', mode: mode || 'sha256', rounds: 0, lastHash: null, continuityBreaks: 0, brokenRounds: [], outcomeMismatches: 0, payoutMismatches: 0, chainOk: true };
        chainsMap.set(id, ch);
      }
      return ch;
    }

    for (var i = 0; i < bets.length; i++) {
      var bet = bets[i];
      var game = normGame(bet.game);
      var params = bet.params || {};
      var row = {
        i: i,
        id: bet.id != null && bet.id !== '' ? String(bet.id) : ('row-' + (i + 1)),
        game: game,
        nonce: bet.nonce == null ? null : toInt(bet.nonce),
        amount: toNum(bet.amount),
        payout: toNum(bet.payout),
        payoutMultiplier: toNum(bet.payoutMultiplier),
        expectedPayout: null,
        expectedMultiplier: null,
        mu: null, vm: null,
        status: 'verified',
        flags: [],
        pairKey: null,
        chainId: null,
        clientSeed: bet.clientSeed == null ? '' : String(bet.clientSeed),
        serverSeedHash: bet.serverSeedHash ? String(bet.serverSeedHash).trim() : '',
        recordedOutcome: null,
        outcome: null,
        expectedOutcomeKey: null,
        float: null,
        payoutDelta: 0,
        duplicateNonce: false,
        supported: true,
        params: params,
        source: bet.source || ''
      };
      var agg = gameAgg[game] || (gameAgg[game] = emptyAgg());
      agg.count++;

      if (!isSupported(game)) {
        row.status = 'unsupported';
        row.flags.push('unsupported_game');
        row.supported = false;
        counts.unsupported++;
        agg.unsupported++;
        unsupportedGames[game] = (unsupportedGames[game] || 0) + 1;
        rows.push(row);
        continue;
      }

      var expected = null, f0 = null;
      var payoutChecked = false, outcomeChecked = false;

      if (isCrashFamily(game)) {
        var hash = params.hash != null ? String(params.hash) : (bet.hash != null ? String(bet.hash) : '');
        var salt = params.salt != null ? String(params.salt) : (bet.salt != null ? String(bet.salt) : '');
        var mode = params.mode || 'sha256';
        var chainId = params.chainId || bet.chainId || ('salt:' + salt);
        var chain = getChain(chainId, salt, mode);
        row.chainId = chainId;
        chain.rounds++;
        try {
          expected = evalCrash(hash, salt, edge, mode);
          f0 = expected.u;
          row.float = f0;
          row.expectedOutcomeKey = expected.crashPoint.toFixed(2);
          row.outcome = expected.crashPoint.toFixed(2) + 'x';
          // chain continuity: sha256(hash) === prevHash (explicit) or previous published hash
          var prevExpected = params.prevHash != null && params.prevHash !== '' ? String(params.prevHash).toLowerCase() : (chain.lastHash ? chain.lastHash : null);
          if (hash && prevExpected) {
            // reverse chain: the older hash (prev) hashes INTO this round's hash
            var chainOk = C.sha256Hex(prevExpected) === String(hash).toLowerCase();
            if (!chainOk) {
              chain.continuityBreaks++;
              chain.brokenRounds.push(i);
              chain.chainOk = false;
              row.flags.push('outcome_mismatch');
              row.flags.push('chain_break');
              row.status = 'outcome_mismatch';
              counts.chainBreak++;
            }
          }
          chain.lastHash = hash ? hash.toLowerCase() : chain.lastHash;
          // recorded crash point
          var rk = recordedOutcomeKey(game, bet.recorded, params);
          row.recordedOutcome = recordedOutcomeLabel(game, rk);
          if (rk != null) {
            outcomeChecked = true;
            if (rk !== row.expectedOutcomeKey) {
              row.status = 'outcome_mismatch';
              row.flags.push('outcome_mismatch');
            }
          }
          // cashout payout
          var moments = gameMoments(game, params, edge);
          if (moments) { row.mu = moments.mean; row.vm = moments.variance; }
          if (row.status !== 'outcome_mismatch' && row.status !== 'seed_hash_mismatch') {
            var cT = toNum(params.cashout != null ? params.cashout : params.target);
            if (cT != null) {
              var cMult = expected.crashPoint >= cT ? cT : 0;
              row.expectedMultiplier = cMult;
              if (row.amount != null) row.expectedPayout = round8(row.amount * cMult);
              if (row.expectedPayout != null && row.payout != null) {
                payoutChecked = true;
                row.payoutDelta = round8(row.payout - row.expectedPayout);
                if (Math.abs(row.payoutDelta) > 1e-6) {
                  row.status = 'payout_mismatch';
                  row.flags.push('payout_mismatch');
                }
              }
            }
          }
        } catch (e) {
          row.status = 'outcome_mismatch';
          row.flags.push('eval_error');
        }
        // finalize crash row
        if (row.status === 'verified' && !outcomeChecked && !row.flags.length) {
          // no recorded crash point: leave verified but note in flags? keep clean
        }
      } else {
        var pair = getPair(bet);
        row.pairKey = pair.key;
        pair.bets++;
        if (row.nonce != null) pair.nonceList.push(row.nonce);
        row.recordedOutcome = recordedOutcomeLabel(game, recordedOutcomeKey(game, bet.recorded, params));

        // commitment
        if (pair.serverSeed && pair.serverSeedHash) {
          if (!pair.commitmentComputed) pair.commitmentComputed = C.sha256Hex(pair.serverSeed);
          pair.commitment = (pair.commitmentComputed === pair.serverSeedHash.toLowerCase()) ? 'verified' : 'mismatch';
        } else if (pair.serverSeed && !pair.serverSeedHash) {
          pair.commitment = 'unchecked';
          pair.commitmentComputed = C.sha256Hex(pair.serverSeed);
        } else {
          pair.commitment = 'unchecked';
        }

        if (!bet.serverSeed) {
          row.status = 'unrevealed';
          row.flags.push('unrevealed');
        } else if (pair.commitment === 'mismatch' || pair.conflict) {
          row.status = 'seed_hash_mismatch';
          row.flags.push('seed_hash_mismatch');
        }

        if (bet.serverSeed && bet.clientSeed != null && row.nonce != null) {
          var pre = C.hmacSha256Prepare(String(bet.serverSeed));
          var fs = new FloatStream(pre, String(bet.clientSeed), row.nonce);
          try {
            expected = evalGame(game, fs, params, edge);
          } catch (e2) {
            expected = null;
          }
          if (expected) {
            f0 = expected.float != null ? expected.float : fs.first;
            row.float = f0;
            row.expectedOutcomeKey = expected.outcomeKey;
            row.outcome = expected.outcomeLabel;
            row.expectedMultiplier = expected.multiplier;
            if (expected.multiplier != null && row.amount != null) {
              row.expectedPayout = round8(row.amount * expected.multiplier);
            }
            // outcome check (only if we have something recorded to compare)
            if (row.status === 'verified') {
              var rk2 = recordedOutcomeKey(game, bet.recorded, params);
              if (rk2 != null && rk2 !== expected.outcomeKey) {
                row.status = 'outcome_mismatch';
                row.flags.push('outcome_mismatch');
              } else if (rk2 != null) {
                outcomeChecked = true;
              }
              // Layer 2: payout audit only for outcome-verified bets
              if (row.status === 'verified' && row.expectedPayout != null && row.payout != null) {
                payoutChecked = true;
                row.payoutDelta = round8(row.payout - row.expectedPayout);
                if (Math.abs(row.payoutDelta) > 1e-6) {
                  row.status = 'payout_mismatch';
                  row.flags.push('payout_mismatch');
                }
              }
            }
            var mom = gameMoments(game, params, edge);
            if (mom) { row.mu = mom.mean; row.vm = mom.variance; }
          }
        }
      }

      // ------- aggregate by status -------
      if (row.status === 'verified') {
        agg.verified++;
        counts._verified = (counts._verified || 0) + 1;
        if (row.amount != null) {
          totals.wagered += row.amount;
          agg.wagered += row.amount;
          if (row.payout != null) {
            totals.returned += row.payout;
            agg.returned += row.payout;
          }
          if (row.mu != null) {
            expTotal += row.amount * row.mu;
            totals.expected += row.amount * row.mu;
            agg.expected += row.amount * row.mu;
            varTotal += row.amount * row.amount * (row.vm || 0);
            rtpN++;
          }
        }
      } else {
        if (row.status === 'outcome_mismatch') { agg.outcome_mismatch++; if (row.flags.indexOf('outcome_mismatch') >= 0) counts.outcome++; }
        if (row.status === 'payout_mismatch') {
          agg.payout_mismatch++;
          counts.payout++;
          totals.payoutFlagged++;
          var dlt = row.payoutDelta || 0;
          totals.payoutDelta += dlt;
          if (dlt < 0) totals.shortfall += -dlt; else totals.overpay += dlt;
          agg.payoutDelta += dlt;
        }
        if (row.status === 'seed_hash_mismatch') { agg.seed_hash_mismatch++; counts.seedHash++; }
        if (row.status === 'unrevealed') { agg.unrevealed++; counts.unrevealed++; }
        if (row.status === 'unsupported') { /* counted above */ }
        if (row.amount != null) agg.wagered += 0;
      }
      // pair-level counters
      if (row.pairKey && pairsMap.has(row.pairKey)) {
        var p2 = pairsMap.get(row.pairKey);
        if (row.status === 'verified') p2.verified++;
        if (row.flags.indexOf('outcome_mismatch') >= 0 || row.flags.indexOf('chain_break') >= 0) p2.outcomeMismatches++;
        if (row.flags.indexOf('payout_mismatch') >= 0) p2.payoutMismatches++;
        if (row.flags.indexOf('seed_hash_mismatch') >= 0) p2.seedHashMismatches++;
        if (row.status === 'unrevealed') p2.unrevealed++;
      }
      if (row.status === 'unrevealed' || row.status === 'unsupported') {
        // unrevealed pair counters handled above (bet.serverSeed absent still has pairKey)
      }
      if (f0 != null) floats.push(f0);
      rows.push(row);
    }

    /* ---- finalize pairs: nonce continuity & commitment ---- */
    var pairs = [];
    pairsMap.forEach(function (p) {
      // recompute commitment robustly (a later row may have revealed the seed)
      if (p.serverSeed && p.serverSeedHash) {
        p.commitmentComputed = C.sha256Hex(p.serverSeed);
        p.commitment = p.commitmentComputed === p.serverSeedHash.toLowerCase() ? 'verified' : 'mismatch';
      }
      var nonce = { min: null, max: null, distinct: 0, duplicates: 0, missing: 0, gapCount: 0, gaps: [], outOfOrder: 0, count: p.nonceList.length };
      if (p.nonceList.length) {
        var list = p.nonceList;
        var sorted = list.slice().sort(function (a, b) { return a - b; });
        var uniq = [];
        var dupCount = 0, desc = 0;
        for (var i = 0; i < sorted.length; i++) {
          if (i > 0 && sorted[i] === sorted[i - 1]) dupCount++;
          else uniq.push(sorted[i]);
        }
        for (var j = 1; j < list.length; j++) if (list[j] < list[j - 1]) desc++;
        nonce.min = uniq[0]; nonce.max = uniq[uniq.length - 1];
        nonce.distinct = uniq.length; nonce.duplicates = dupCount;
        nonce.missing = (nonce.max - nonce.min + 1) - uniq.length;
        nonce.outOfOrder = desc;
        var gaps = [];
        for (var k = 1; k < uniq.length; k++) {
          if (uniq[k] - uniq[k - 1] > 1) {
            gaps.push({ from: uniq[k - 1] + 1, to: uniq[k] - 1, size: uniq[k] - uniq[k - 1] - 1 });
          }
        }
        nonce.gapCount = gaps.length;
        nonce.gaps = gaps.slice(0, 20);
        p.nonce = nonce;
      } else {
        p.nonce = nonce;
      }
      p.verifiedPair = p.commitment === 'verified' && p.outcomeMismatches === 0 && p.payoutMismatches === 0 && p.seedHashMismatches === 0 && p.unrevealed === 0 && !p.conflict;
      p.kind = 'seedpair';
      delete p.nonceList;
      pairs.push(p);
    });
    pairs.sort(function (a, b) {
      return (a.serverSeedHash || '~').localeCompare(b.serverSeedHash || '~') || a.clientSeed.localeCompare(b.clientSeed);
    });

    var chains = [];
    chainsMap.forEach(function (c) { delete c.lastHash; c.kind = 'chain'; chains.push(c); });
    chains.sort(function (a, b) { return a.id.localeCompare(b.id); });

    /* ---- stats ---- */
    var stats = runStatSuite(floats);

    /* ---- RTP & variance Z-score (verified bets) ---- */
    var actualRtp = totals.wagered > 0 ? totals.returned / totals.wagered : null;
    var expectedRtp = totals.wagered > 0 ? expTotal / totals.wagered : null;
    var sd = varTotal > 0 ? Math.sqrt(varTotal) : 0;
    var zScore = sd > 0 ? (totals.returned - expTotal) / sd : null;
    var varianceP = zScore == null ? null : normalTwoTailedP(zScore);
    var rtpVerdict = varianceP == null ? 'n/a' : (varianceP >= 0.01 ? 'Normal variance' : 'Statistical anomaly');

    var totalBets = rows.length;
    var mismatches = counts.outcome + counts.payout + counts.seedHash;
    var verdict = mismatches > 0 ? 'anomalies' : ((counts.unrevealed > 0 || counts.unsupported > 0) ? 'partial' : 'verified');

    var verifiedPairs = 0, unrevealedPairs = 0, brokenPairs = 0;
    for (var pi2 = 0; pi2 < pairs.length; pi2++) {
      if (pairs[pi2].verifiedPair) verifiedPairs++;
      if (pairs[pi2].commitment === 'mismatch' || pairs[pi2].conflict) brokenPairs++;
      if (pairs[pi2].unrevealed > 0) unrevealedPairs++;
    }

    var games = [];
    Object.keys(gameAgg).forEach(function (g) {
      var a = gameAgg[g];
      games.push({
        game: g, label: GAME_LABELS[g] || g,
        count: a.count, verified: a.verified,
        outcomeMismatch: a.outcome_mismatch, payoutMismatch: a.payout_mismatch,
        seedHashMismatch: a.seed_hash_mismatch, unrevealed: a.unrevealed, unsupported: a.unsupported,
        wagered: a.wagered, returned: a.returned, expected: a.expected,
        rtp: a.wagered > 0 ? a.returned / a.wagered : null,
        expectedRtp: a.wagered > 0 ? a.expected / a.wagered : null,
        delta: a.returned - a.expected,
        payoutDelta: a.payoutDelta
      });
    });
    games.sort(function (a, b) { return b.count - a.count; });

    var summary = {
      totalBets: totalBets,
      verified: counts._verified || 0,
      verifiedPct: totalBets ? (counts._verified || 0) / totalBets : 0,
      mismatches: mismatches,
      anomalies: {
        outcome: counts.outcome,
        payout: counts.payout,
        seedHash: counts.seedHash,
        chainBreak: counts.chainBreak,
        unrevealed: counts.unrevealed,
        unsupported: counts.unsupported
      },
      seedPairCount: pairs.length,
      seedPairsVerified: verifiedPairs,
      seedPairsBroken: brokenPairs,
      seedPairsUnrevealed: unrevealedPairs,
      chainCount: chains.length,
      chainsOk: chains.filter(function (c) { return c.chainOk; }).length,
      wagered: totals.wagered,
      returned: totals.returned,
      expectedReturn: expTotal,
      net: totals.returned - totals.wagered,
      actualRtp: actualRtp,
      expectedRtp: expectedRtp,
      payoutDelta: totals.payoutDelta,
      shortfall: totals.shortfall,
      overpay: totals.overpay,
      payoutFlagged: totals.payoutFlagged,
      zScore: zScore,
      varianceP: varianceP,
      rtpVerdict: rtpVerdict,
      stdDev: sd,
      verdict: verdict,
      unsupportedGames: unsupportedGames
    };

    return {
      version: VERSION,
      protocol: PROTOCOL,
      houseEdge: edge,
      generatedAt: new Date().toISOString(),
      elapsedMs: Date.now() - t0,
      summary: summary,
      stats: stats,
      hist: stats.hist,
      pairs: pairs,
      chains: chains,
      games: games,
      bets: rows
    };
  }

  /* ------------------------------------------------------------- import */

  function dedupeKey(bet, hashKey) {
    if (isCrashFamily(normGame(bet.game)) && bet.params && bet.params.hash) return 'crash|' + String(bet.params.hash).toLowerCase();
    if (bet.nonce != null && (bet.serverSeedHash || bet.serverSeed || bet.clientSeed)) {
      return 'sp|' + hashKey + '|' + String(bet.clientSeed == null ? '' : bet.clientSeed) + '|' + toInt(bet.nonce);
    }
    if (bet.id != null && bet.id !== '') return 'id|' + String(bet.id);
    return null;
  }

  async function importFiles(files, mapping, options) {
    options = options || {};
    var P = global.PFA.Parsers;
    if (!P) throw new Error('Parsers not loaded');
    var t0 = Date.now();
    var edge = toNum(options.houseEdge);
    if (edge == null) edge = DEFAULT_EDGE;

    var norm = [];
    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      norm.push({ name: f.name || ('file' + (i + 1)), bytes: f.buffer || f.bytes || f });
    }
    var expanded = await A.expandFiles(norm);
    var fileInfos = [];
    var allBets = [];
    var mappingRequest = null;
    var skipped = expanded.skipped.slice();

    for (var k = 0; k < expanded.files.length; k++) {
      var ef = expanded.files[k];
      var bytes = ef.bytes instanceof Uint8Array ? ef.bytes : new Uint8Array(ef.bytes);
      var sha = C.sha256Hex(bytes);
      var text = P.decodeText(bytes);
      var parsed;
      try {
        parsed = P.parseText(ef.name, text, mapping);
      } catch (e) {
        parsed = { format: 'error', bets: [], rows: 0, error: String(e && e.message || e), skippedRows: 0 };
      }
      var info = {
        name: ef.name, bytes: bytes.length, sha256: sha, format: parsed.format,
        bets: parsed.bets ? parsed.bets.length : 0, skippedRows: parsed.skippedRows || 0,
        error: parsed.error || null, note: parsed.note || null
      };
      if (parsed.needsMapping) {
        if (!mappingRequest) {
          mappingRequest = {
            file: ef.name, columns: parsed.columns || [], sampleRows: parsed.sampleRows || [],
            rowCount: parsed.rows || 0, format: parsed.format
          };
        }
        info.note = 'unrecognized columns — mapping required';
      }
      fileInfos.push(info);
      if (parsed.bets && parsed.bets.length) {
        for (var b = 0; b < parsed.bets.length; b++) {
          var bet = parsed.bets[b];
          bet._file = k;
          allBets.push(bet);
        }
      }
      if (options.onProgress && (k % 5 === 0)) options.onProgress({ stage: 'parse', done: k + 1, total: expanded.files.length });
    }
    for (var s = 0; s < skipped.length; s++) {
      fileInfos.push({ name: skipped[s].name, bytes: 0, sha256: '', format: 'skipped', bets: 0, skippedRows: 0, error: skipped[s].reason, note: 'not read' });
    }

    if (mappingRequest && !mapping) {
      return {
        needsMapping: mappingRequest,
        partial: { files: fileInfos, parsedBets: allBets.length }
      };
    }

    /* strict dedupe across files (same-file repeats are kept so duplicate nonces surface) */
    var seen = new Map();
    var deduped = [];
    var duplicates = 0;
    for (var x = 0; x < allBets.length; x++) {
      var bb = allBets[x];
      var hk = hashKeyOf(bb);
      var key = dedupeKey(bb, hk);
      if (key != null) {
        if (seen.has(key) && seen.get(key) !== bb._file) { duplicates++; continue; }
        if (!seen.has(key)) seen.set(key, bb._file);
      }
      deduped.push(bb);
    }

    if (options.onProgress) options.onProgress({ stage: 'audit', done: 0, total: 1 });
    var result = audit(deduped, { houseEdge: edge, mappingUsed: !!mapping });
    result.elapsedMs = Date.now() - t0;
    result.files = fileInfos;
    result.importStats = {
      filesRead: expanded.files.length,
      filesSkipped: skipped.length,
      parsedRows: fileInfos.reduce(function (a, f) { return a + f.bets + (f.skippedRows || 0); }, 0),
      parsedBets: allBets.length,
      importedBets: deduped.length,
      duplicatesSkipped: duplicates,
      seedPairs: result.pairs.length,
      unrevealed: result.summary.anomalies.unrevealed,
      unsupported: result.summary.anomalies.unsupported,
      unsupportedGames: result.summary.unsupportedGames,
      mappingUsed: !!mapping
    };
    return { result: result, importSummary: result.importStats };
  }

  /* ------------------------------------------------------------- scanner */

  function scanRange(req) {
    req = req || {};
    var t0 = Date.now();
    var edge = toNum(req.houseEdge);
    if (edge == null) edge = DEFAULT_EDGE;
    var game = normGame(req.game);
    if (!isSupported(game) || isCrashFamily(game)) throw new Error('Range scanner supports Dice, Limbo, Plinko, Mines, Keno and Wheel');
    var start = toInt(req.startNonce), end = toInt(req.endNonce);
    if (start == null || end == null) throw new Error('startNonce and endNonce are required');
    if (start < 0) throw new Error('startNonce must be >= 0');
    if (end < start) throw new Error('endNonce must be >= startNonce');
    var count = end - start + 1;
    if (count > 100000) throw new Error('Range is limited to 100,000 nonces per scan');
    var serverSeed = String(req.serverSeed == null ? '' : req.serverSeed);
    var clientSeed = String(req.clientSeed == null ? '' : req.clientSeed);
    if (!serverSeed) throw new Error('serverSeed is required');

    var params = req.params || {};
    if (game === 'keno' && !params.picks) {
      params = Object.assign({}, params, { picks: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] });
    }
    var commitment = 'unchecked', computedHash = C.sha256Hex(serverSeed);
    if (req.serverSeedHash) {
      commitment = computedHash === String(req.serverSeedHash).trim().toLowerCase() ? 'verified' : 'mismatch';
    }

    var pre = C.hmacSha256Prepare(serverSeed);
    var floats = new Float64Array(count);
    var dist = new Map();
    var mults = [], sample = [];
    var distOrder = [];
    var distExpected = null;

    // prepare expected distribution
    if (game === 'plinko') {
      var rows = toInt(params.rows); if (rows == null || rows < 8) rows = 8; if (rows > 16) rows = 16;
      for (var pb = 0; pb <= rows; pb++) { distOrder.push(String(pb)); dist.set(String(pb), 0); }
      distExpected = []; for (var pb2 = 0; pb2 <= rows; pb2++) distExpected.push(comb(rows, pb2) / Math.pow(2, rows));
    } else if (game === 'mines') {
      for (var mt = 0; mt < 25; mt++) { distOrder.push(String(mt)); dist.set(String(mt), 0); }
      var mc = toInt(params.mines); if (mc == null || mc < 1) mc = 1; if (mc > 24) mc = 24;
      distExpected = []; for (var mt2 = 0; mt2 < 25; mt2++) distExpected.push(mc / 25);
    } else if (game === 'keno') {
      for (var kh = 0; kh <= 10; kh++) { distOrder.push(String(kh)); dist.set(String(kh), 0); }
      var kp = params.picks.length;
      distExpected = [];
      for (var kh2 = 0; kh2 <= 10; kh2++) distExpected.push(comb(kp, kh2) * comb(40 - kp, 10 - kh2) / comb(40, 10));
    } else if (game === 'wheel') {
      var segs = toInt(params.segments); if (!WHEEL[segs]) segs = 10;
      for (var ws = 0; ws < segs; ws++) { distOrder.push(String(ws)); dist.set(String(ws), 0); }
      distExpected = []; for (var ws2 = 0; ws2 < segs; ws2++) distExpected.push(1 / segs);
    } else if (game === 'dice') {
      for (var db = 0; db < 10; db++) { distOrder.push(String(db)); dist.set(String(db), 0); }
      distExpected = []; for (var db2 = 0; db2 < 10; db2++) distExpected.push(0.1);
    } else if (game === 'limbo') {
      var bands = ['<1.5', '1.5-2', '2-5', '5-10', '10-100', '100+'];
      distOrder = bands; for (var lb = 0; lb < bands.length; lb++) dist.set(bands[lb], 0);
      distExpected = [1 - (1 - edge) / 1.5, (1 - edge) / 1.5 - (1 - edge) / 2, (1 - edge) / 2 - (1 - edge) / 5, (1 - edge) / 5 - (1 - edge) / 10, (1 - edge) / 10 - (1 - edge) / 100, (1 - edge) / 100];
    }

    for (var n = 0; n < count; n++) {
      var nonce = start + n;
      var fs = new FloatStream(pre, clientSeed, nonce);
      var res = evalGame(game, fs, params, edge);
      // recover first float for stats: dice/limbo/wheel return it; plinko/mines/keno do not
      var f0 = res.float != null ? res.float : fs.first;
      if (f0 == null) f0 = firstFloatOf(pre, clientSeed, nonce);
      floats[n] = f0;
      var label;
      if (game === 'dice') label = String(Math.min(9, Math.floor(res.detail.roll / 10)));
      else if (game === 'limbo') {
        var r = res.detail.result;
        label = r < 1.5 ? '<1.5' : r < 2 ? '1.5-2' : r < 5 ? '2-5' : r < 10 ? '5-10' : r < 100 ? '10-100' : '100+';
      } else if (game === 'plinko') label = String(res.detail.bucket);
      else if (game === 'mines') {
        for (var mm = 0; mm < res.detail.minePositions.length; mm++) {
          var keyL = String(res.detail.minePositions[mm]);
          dist.set(keyL, (dist.get(keyL) || 0) + 1);
        }
        label = null;
      } else if (game === 'keno') label = String(res.detail.hits == null ? 0 : res.detail.hits);
      else if (game === 'wheel') label = String(res.detail.segment);
      if (label != null) dist.set(label, (dist.get(label) || 0) + 1);
      if (res.multiplier != null) mults.push(res.multiplier);
      if (n < 12) sample.push({ nonce: nonce, float: f0, outcome: res.outcomeLabel, multiplier: res.multiplier });
    }

    var distribution = [];
    for (var di = 0; di < distOrder.length; di++) {
      var dl = distOrder[di];
      var c = dist.get(dl) || 0;
      distribution.push({ label: dl, count: c, pct: count ? c / count : 0, expectedPct: distExpected ? distExpected[di] : null });
    }
    // distribution chi-square goodness of fit (when theoretical probabilities exist)
    var distChi = null;
    if (distExpected) {
      var stat = 0;
      for (var ci = 0; ci < distOrder.length; ci++) {
        var e = count * distExpected[ci];
        if (e > 0) { var df2 = (dist.get(distOrder[ci]) || 0) - e; stat += df2 * df2 / e; }
      }
      var df = distOrder.length - 1;
      distChi = { statistic: stat, df: df, p: gammaQ(df / 2, stat / 2) };
    }
    var stats = runStatSuite(Array.prototype.slice.call(floats));
    var moments = gameMoments(game, params, edge);
    var meanMult = mults.length ? mults.reduce(function (a, b) { return a + b; }, 0) / mults.length : null;

    return {
      ok: true,
      game: game,
      label: GAME_LABELS[game],
      params: params,
      houseEdge: edge,
      serverSeedHash: computedHash,
      commitment: commitment,
      commitmentComputed: computedHash,
      startNonce: start,
      endNonce: end,
      count: count,
      stats: stats,
      hist: stats.hist,
      outcomes: {
        game: game,
        distribution: distribution,
        distChi: distChi,
        theoreticalRtp: moments ? moments.mean : null,
        observedRtp: meanMult,
        meanMultiplier: meanMult,
        note: moments ? null : 'Add payout params (threshold/over, target, rows/risk, mines/gems) to compute RTP.'
      },
      sample: sample,
      elapsedMs: Date.now() - t0
    };
  }

  /* first 4-byte float for a bet (used by scanner for games that consume several floats) */
  function firstFloatOf(pre, clientSeed, nonce) {
    var block = C.hmacSha256Prepared(pre, String(clientSeed) + ':' + nonce + ':0');
    return floatFromBytes(block, 0);
  }

  /* ------------------------------------------------------------ forensics */

  function forensics(row, pair, opts) {
    opts = opts || {};
    var edge = opts.houseEdge != null ? opts.houseEdge : DEFAULT_EDGE;
    var game = normGame(row.game);
    var params = row.params || {};
    var out = {
      game: game, label: GAME_LABELS[game] || game, params: params,
      inputs: {
        serverSeed: pair && pair.serverSeed ? pair.serverSeed : null,
        serverSeedHash: pair && pair.serverSeedHash ? pair.serverSeedHash : (row.serverSeedHash || null),
        clientSeed: pair ? pair.clientSeed : row.clientSeed,
        nonce: row.nonce,
        amount: row.amount,
        recordedPayout: row.payout,
        recordedMultiplier: row.payoutMultiplier
      },
      commitment: null, hmacBlocks: [], floats: [], steps: [],
      expected: { outcomeLabel: row.outcome, multiplier: row.expectedMultiplier, payout: row.expectedPayout },
      recorded: { outcomeLabel: row.recordedOutcome, payout: row.payout },
      status: row.status, flags: row.flags, payoutDelta: row.payoutDelta,
      hashChain: null
    };
    if (isCrashFamily(game)) {
      if (!params.hash) {
        out.note = 'No chain hash on this crash row.';
        return out;
      }
      var hash = String(params.hash || '');
      var salt = String(params.salt || '');
      var prev = params.prevHash != null ? String(params.prevHash) : '';
      var ev = evalCrash(hash, salt, edge, params.mode || 'sha256');
      out.hashChain = {
        hash: hash, salt: salt, prevHash: prev,
        sha256: C.sha256Hex(hash),
        prevSha256: prev ? C.sha256Hex(prev) : null,
        prevOk: prev ? C.sha256Hex(prev) === hash.toLowerCase() : null,
        hmacHex: ev.macHex, u: ev.u
      };
      out.floats.push({ index: 0, cursor: 0, bytesHex: ev.macHex.slice(0, 8), bytes: [parseInt(ev.macHex.slice(0, 2), 16), parseInt(ev.macHex.slice(2, 4), 16), parseInt(ev.macHex.slice(4, 6), 16), parseInt(ev.macHex.slice(6, 8), 16)], value: ev.u });
      out.steps.push('chain: SHA-256(prevHash) ' + (prev ? (C.sha256Hex(prev) === hash.toLowerCase() ? '= hash ✓' : '≠ hash ✗') : '(no prevHash on row)'));
      out.steps.push('u = first 4 bytes of HMAC-' + (params.mode === 'bcgame' ? 'SHA512(52-bit)' : 'SHA256') + '(salt, hash) → ' + ev.u.toFixed(10));
      out.steps.push('crash = max(1.00, floor(((1 − edge) / (1 − u)) × 100) / 100) = ' + ev.crashPoint.toFixed(2));
      out.expected.outcomeLabel = ev.crashPoint.toFixed(2) + 'x';
      out.expected.multiplier = ev.crashPoint;
      if (out.inputs.amount != null && params.cashout != null) {
        var cm = ev.crashPoint >= params.cashout ? params.cashout : 0;
        out.expected.multiplier = cm;
        out.expected.payout = round8(out.inputs.amount * cm);
        out.steps.push('cashout ' + params.cashout + 'x ' + (cm ? '≤ crash → wins' : '> crash → bust') + ' → expected payout ' + out.expected.payout);
      }
      return out;
    }
    if (!pair || !pair.serverSeed) {
      out.note = 'Server seed has not been revealed for this seed pair — the outcome cannot be recomputed.';
      return out;
    }
    var seed = String(pair.serverSeed);
    var computed = C.sha256Hex(seed);
    out.commitment = {
      recorded: out.inputs.serverSeedHash,
      computed: computed,
      ok: out.inputs.serverSeedHash ? computed === String(out.inputs.serverSeedHash).toLowerCase() : null
    };

    var trace = { hmacBlocks: [], floats: [] };
    var pre = C.hmacSha256Prepare(seed);
    var fs = new FloatStream(pre, String(pair.clientSeed == null ? '' : pair.clientSeed), row.nonce, trace);
    var res = evalGame(game, fs, params, edge);
    out.hmacBlocks = trace.hmacBlocks;
    out.floats = trace.floats;
    out.expected.outcomeLabel = res.outcomeLabel;
    out.expected.multiplier = res.multiplier;
    if (res.multiplier != null && out.inputs.amount != null) out.expected.payout = round8(out.inputs.amount * res.multiplier);
    out.detail = res.detail;

    out.steps.push('bytes = HMAC-SHA256(key = serverSeed, msg = "' + (pair.clientSeed == null ? '' : pair.clientSeed) + ':' + row.nonce + ':' + (trace.hmacBlocks.length > 1 ? '0…' + (trace.hmacBlocks.length - 1) : '0') + '")');
    out.steps.push('float = b0/256 + b1/256² + b2/256³ + b3/256⁴ → ' + (trace.floats[0] ? trace.floats[0].value.toFixed(10) : 'n/a'));
    if (game === 'dice') {
      out.steps.push('roll = floor(float × 10001) / 100 = ' + res.detail.roll.toFixed(2));
      if (res.detail.threshold != null) {
        out.steps.push((res.detail.over ? 'roll > ' : 'roll < ') + res.detail.threshold + ' → ' + (res.detail.win ? 'WIN' : 'LOSS') + ' (win chance ' + res.detail.winChance + '%)');
        out.steps.push('multiplier = ' + (res.detail.win ? '(1 − edge) × 100 / winChance = ' + (res.multiplier || 0).toFixed(6) : '0 (loss)'));
      }
    } else if (game === 'limbo') {
      out.steps.push('result = max(1.00, floor((1e8 / (float × 1e8)) × (1 − edge) × 100) / 100) = ' + res.detail.result.toFixed(2) + 'x');
      if (res.detail.targetMultiplier != null) out.steps.push('target ' + res.detail.targetMultiplier + 'x → ' + (res.detail.win ? 'WIN' : 'LOSS'));
    } else if (game === 'plinko') {
      out.steps.push('rows=' + res.detail.rows + ' risk=' + res.detail.risk + ' path=' + res.detail.path + ' → bucket ' + res.detail.bucket + ' pays ' + res.multiplier + 'x');
    } else if (game === 'mines') {
      out.steps.push('Fisher-Yates shuffle (24 floats) → mines at tiles [' + res.detail.minePositions.join(', ') + ']');
      out.steps.push('picks [' + (res.detail.picks || []).join(', ') + '] for ' + res.detail.gems + ' gems → ' + (res.detail.win === false ? 'hit a mine → 0x' : 'all safe → round2((1 − edge) × C(25, ' + res.detail.gems + ') / C(' + (25 - res.detail.mines) + ', ' + res.detail.gems + ')) = ' + res.multiplier + 'x'));
    } else if (game === 'keno') {
      out.steps.push('Fisher-Yates 10 draws from 1..40 (2 HMAC rounds) → drawn [' + res.detail.drawn.join(', ') + ']');
      out.steps.push('picks [' + (res.detail.picks || []).join(', ') + '] → ' + res.detail.hits + ' hits → ' + res.multiplier + 'x (' + res.detail.risk + ')');
    } else if (game === 'wheel') {
      out.steps.push('segment = floor(float × ' + res.detail.segments + ') = ' + res.detail.segment + ' → ' + res.multiplier + 'x (' + res.detail.risk + ')');
    }
    return out;
  }

  /* ------------------------------------------- legacy provably-fair-audit 1.2.0 */

  var legacy = {
    digestHex: function (serverSeed, clientSeed, nonce) {
      return C.hmacSha256Hex(String(serverSeed), String(clientSeed) + ':' + nonce);
    },
    diceRoll: function (digest) {
      return round2((parseInt(digest.slice(0, 8), 16) % 10001) / 100);
    },
    crashPoint: function (digest, edge) {
      edge = edge == null ? DEFAULT_EDGE : edge;
      var h = 0, s = digest.slice(0, 13);
      for (var i = 0; i < 13; i++) h = h * 16 + parseInt(s[i], 16);
      var u = h / 4503599627370496;
      if (u >= 1) return 1;
      return round2(Math.max(1, (1 - edge) / (1 - u)));
    },
    limboMultiplier: function (digest, edge) {
      edge = edge == null ? DEFAULT_EDGE : edge;
      var u = parseInt(digest.slice(0, 8), 16) / 4294967296;
      return round2(Math.max(1, (1 - edge) / (1 - u)));
    }
  };

  var api = {
    VERSION: VERSION,
    PROTOCOL: PROTOCOL,
    DEFAULT_EDGE: DEFAULT_EDGE,
    GAME_NAMES: GAME_NAMES,
    GAME_LABELS: GAME_LABELS,
    TABLES: { PLINKO: PLINKO, KENO: KENO, WHEEL: WHEEL },
    normGame: normGame,
    isSupported: isSupported,
    isCrashFamily: isCrashFamily,
    riskOf: riskOf,
    toNum: toNum,
    toInt: toInt,
    boolFrom: boolFrom,
    round2: round2,
    round8: round8,
    comb: comb,
    floatFromBytes: floatFromBytes,
    FloatStream: FloatStream,
    evalGame: evalGame,
    evalCrash: evalCrash,
    gameMoments: gameMoments,
    audit: audit,
    importFiles: importFiles,
    scanRange: scanRange,
    forensics: forensics,
    recordedOutcomeKey: recordedOutcomeKey,
    recordedOutcomeLabel: recordedOutcomeLabel,
    legacy: legacy,
    stats: {
      erfc: erfc, normalCdf: normalCdf, normalTwoTailedP: normalTwoTailedP,
      gammaQ: gammaQ, betai: betai, chiSquareTest: chiSquareTest, ksTest: ksTest,
      runsTest: runsTest, autocorrTest: autocorrTest, describeFloats: describeFloats,
      histogram: histogram, runStatSuite: runStatSuite
    }
  };

  global.PFA = global.PFA || {};
  global.PFA.Engine = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : (typeof globalThis !== 'undefined' ? globalThis : this));
