/* PFA Parsers — native auto-detect for Stake Originals bet archives,
 * BC.Game-style crash hash chains, generic CSV/JSON/JSONL exports and
 * interactive column mapping for anything else.
 *
 * Every parser returns normalized "bets":
 * { id, game, serverSeed, serverSeedHash, clientSeed, nonce, amount, payout,
 *   payoutMultiplier, params, recorded, createdAt, source }
 */
(function (global) {
  'use strict';

  var E = null; // late-bound Engine (loaded after this file)
  function eng() { return E || (E = global.PFA.Engine); }
  function num(v) { return eng().toNum(v); }
  function int(v) { return eng().toInt(v); }

  /* --------------------------------------------------------------- decode */

  function decodeText(bytes) {
    if (typeof bytes === 'string') return stripBOM(bytes);
    var u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    // UTF-16 BOMs (rare, but tolerant)
    if (u8.length >= 2 && u8[0] === 0xff && u8[1] === 0xfe) {
      return stripBOM(new TextDecoder('utf-16le').decode(u8.subarray(2)));
    }
    if (u8.length >= 2 && u8[0] === 0xfe && u8[1] === 0xff) {
      return stripBOM(new TextDecoder('utf-16be').decode(u8.subarray(2)));
    }
    var text;
    try { text = new TextDecoder('utf-8', { fatal: false }).decode(u8); }
    catch (e) {
      text = '';
      for (var i = 0; i < u8.length; i++) text += String.fromCharCode(u8[i]);
    }
    return stripBOM(text);
  }
  function stripBOM(s) { return s && s.charCodeAt(0) === 0xfeff ? s.slice(1) : s; }

  /* ----------------------------------------------------------------- CSV */

  function sniffDelimiter(text) {
    var line = text.slice(0, text.indexOf('\n') >= 0 ? text.indexOf('\n') : Math.min(text.length, 4000));
    var counts = { ',': 0, ';': 0, '\t': 0, '|': 0 };
    var inQ = false;
    for (var i = 0; i < line.length; i++) {
      var ch = line[i];
      if (ch === '"') inQ = !inQ;
      else if (!inQ && counts[ch] != null) counts[ch]++;
    }
    var best = ',', n = 0;
    Object.keys(counts).forEach(function (d) { if (counts[d] > n) { n = counts[d]; best = d; } });
    return best;
  }

  function parseCSV(text, delim) {
    delim = delim || sniffDelimiter(text);
    var rows = [];
    var row = [], cell = '', inQ = false;
    for (var i = 0; i < text.length; i++) {
      var ch = text[i];
      if (inQ) {
        if (ch === '"') {
          if (text[i + 1] === '"') { cell += '"'; i++; }
          else inQ = false;
        } else cell += ch;
      } else if (ch === '"') {
        inQ = true;
      } else if (ch === delim) {
        row.push(cell); cell = '';
      } else if (ch === '\n' || ch === '\r') {
        if (ch === '\r' && text[i + 1] === '\n') i++;
        row.push(cell); cell = '';
        if (row.length > 1 || row[0] !== '') rows.push(row);
        row = [];
      } else {
        cell += ch;
      }
    }
    if (cell !== '' || row.length) { row.push(cell); if (row.length > 1 || row[0] !== '') rows.push(row); }
    if (!rows.length) return { columns: [], rows: [], delimiter: delim };
    var rawHeader = rows.shift();
    var header = [], seen = {};
    for (var h = 0; h < rawHeader.length; h++) {
      var name = String(rawHeader[h]).trim().toLowerCase().replace(/^\ufeff/, '').replace(/[\s\-./]+/g, '_').replace(/[^a-z0-9_]/g, '');
      if (!name) name = 'col_' + (h + 1);
      if (seen[name]) { seen[name]++; name = name + '_' + seen[name]; } else seen[name] = 1;
      header.push(name);
    }
    var objs = [];
    for (var r = 0; r < rows.length; r++) {
      var cells = rows[r];
      if (!cells.length || (cells.length === 1 && cells[0] === '')) continue;
      var o = {};
      for (var c = 0; c < header.length; c++) o[header[c]] = c < cells.length ? cells[c] : '';
      objs.push(o);
    }
    return { columns: header, rows: objs, delimiter: delim };
  }

  /* ------------------------------------------------------- field helpers */

  function normKey(k) { return String(k).toLowerCase().replace(/[^a-z0-9]/g, ''); }

  function indexView(view) {
    var idx = {};
    for (var k in view) if (Object.prototype.hasOwnProperty.call(view, k)) {
      var nk = normKey(k);
      if (idx[nk] == null || view[k] !== '' && view[k] != null) idx[nk] = view[k];
    }
    return idx;
  }
  function pickAlias(idx, aliases) {
    for (var i = 0; i < aliases.length; i++) {
      var v = idx[aliases[i]];
      if (v !== null && v !== undefined && v !== '') return v;
    }
    return null;
  }

  var ALIAS = {
    serverSeed: ['serverseed', 'serverseedvalue', 'seed'],
    serverSeedHash: ['serverseedhashed', 'serverseedhash', 'serverseedhashedvalue', 'serverhash', 'committedseedhash', 'hash'],
    clientSeed: ['clientseed', 'clientseedvalue', 'userseed'],
    nonce: ['nonce', 'betnonce', 'roundnonce', 'noncevalue'],
    game: ['game', 'gamename', 'gametype', 'gameoriginal', 'kind', 'type'],
    amount: ['amount', 'betamount', 'wager', 'stake', 'bet'],
    payout: ['payout', 'winamount', 'returned', 'win', 'cashat'],
    payoutMultiplier: ['payoutmultiplier', 'multiplier', 'odds', 'payoutx'],
    id: ['id', 'betid', 'roundid', 'handid', 'uuid'],
    createdAt: ['createdat', 'created', 'timestamp', 'time', 'date', 'datetime'],
    state: ['state', 'result', 'outcome', 'data', 'gameState'.toLowerCase()],
    hash: ['hash', 'roundhash', 'gamehash', 'serverhash'],
    prevHash: ['prevhash', 'previoushash', 'hashprev'],
    salt: ['salt', 'gamesalt'],
    crashPoint: ['crashpoint', 'crash', 'crashmultiplier', 'result']
  };

  function parseBool(v) {
    if (v === true || v === 1) return true;
    if (v === false || v === 0) return false;
    var s = String(v == null ? '' : v).trim().toLowerCase();
    return s === 'true' || s === '1' || s === 'over' || s === 'yes' || s === 'y' || s === 'win';
  }

  /* state object from row (Stake: row.data.state; generic: state/result/outcome) */
  function extractState(view, raw, mapping) {
    var st = view.state;
    if (mapping && mapping.state) {
      var mv = raw[mapping.state];
      if (mv !== undefined) st = mv;
    }
    if (typeof st === 'string') {
      var t = st.trim();
      if (t.charAt(0) === '{' || t.charAt(0) === '[') {
        try { st = JSON.parse(t); } catch (e) { st = null; }
      } else {
        st = null;
      }
    }
    if (st && typeof st === 'object' && !Array.isArray(st)) return st;
    return {};
  }

  function arrOfNums(v) {
    if (Array.isArray(v)) return v.map(function (x) { return int(x); }).filter(function (x) { return x != null; });
    if (typeof v === 'string' && v.trim()) {
      var t = v.trim();
      if (t.charAt(0) === '[') { try { return arrOfNums(JSON.parse(t)); } catch (e) {} }
      if (t.indexOf(',') >= 0 || t.indexOf(' ') >= 0) {
        return t.split(/[,\s]+/).map(function (x) { return int(x); }).filter(function (x) { return x != null; });
      }
    }
    return null;
  }

  /* Build params + recorded for a game from state + flat row fallback. */
  function deriveGameFields(game, state, idx, rawView) {
    var P = {}, R = {};
    function sv(camel, snake) {
      if (state[camel] != null && state[camel] !== '') return state[camel];
      if (snake && state[snake] != null && state[snake] !== '') return state[snake];
      var v = idx[normKey(camel)]; if (v != null && v !== '') return v;
      if (snake) { v = idx[normKey(snake)]; if (v != null && v !== '') return v; }
      return null;
    }

    if (game === 'dice') {
      P.threshold = num(sv('threshold', 'target'));
      P.over = parseBool(sv('over', 'roll_over') != null ? sv('over', 'roll_over') : sv('direction', null));
      if (state.direction != null && String(state.direction).toLowerCase() === 'under') P.over = false;
      var recRoll = num(sv('roll', null));
      if (recRoll == null) recRoll = num(state.result);
      R.roll = recRoll;
    } else if (game === 'limbo') {
      P.targetMultiplier = num(sv('targetMultiplier', 'target_multiplier'));
      if (P.targetMultiplier == null) P.targetMultiplier = num(sv('target', null));
      if (P.targetMultiplier == null) P.targetMultiplier = num(sv('cashout', null));
      var rr = num(state.result != null ? state.result : state.outcome);
      if (rr == null) rr = num(state.multiplier);
      if (rr == null) rr = num(idx['result']);
      R.result = rr;
    } else if (game === 'plinko') {
      P.rows = int(sv('rows', null));
      P.risk = sv('risk', null) || 'medium';
      if (state.path != null) R.path = state.path;
      if (state.bucket != null) R.bucket = int(state.bucket);
      else if (state.slot != null) R.bucket = int(state.slot);
      else if (idx['bucket'] != null) R.bucket = int(idx['bucket']);
      else if (idx['slot'] != null) R.bucket = int(idx['slot']);
      if (R.bucket == null && Array.isArray(state.path)) {
        var c = 0;
        for (var i = 0; i < state.path.length; i++) if (state.path[i] === 'R' || state.path[i] === 1 || state.path[i] === 'right') c++;
        R.bucket = c;
      }
      R.multiplier = num(sv('multiplier', 'payout_multiplier'));
    } else if (game === 'mines') {
      var mv = state.mines != null ? state.mines : idx['mines'];
      var mp = state.minePositions != null ? state.minePositions : (state.mine_positions != null ? state.mine_positions : idx['minepositions']);
      if (mp == null) mp = idx['mine_positions'];
      if (Array.isArray(mv) && mp == null) mp = mv;
      var mpNums = arrOfNums(mp != null ? mp : (typeof mv === 'string' && /[,\s\[]/.test(mv) ? mv : null));
      if (mpNums) {
        P.minePositions = mpNums;
        P.mines = mpNums.length;
        if (state.minesCount != null) P.mines = int(state.minesCount);
        if (state.mines_count != null) P.mines = int(state.mines_count);
      } else {
        P.mines = typeof mv === 'number' || (typeof mv === 'string' && /^\d+$/.test(mv.trim())) ? int(mv) : int(state.minesCount != null ? state.minesCount : state.mines_count);
        if (P.mines != null) P.mines = Math.max(1, Math.min(24, P.mines));
      }
      P.gems = int(state.gems != null ? state.gems : (state.gemsRevealed != null ? state.gemsRevealed : (state.gems_revealed != null ? state.gems_revealed : idx['gems'])));
      if (P.gems == null) P.gems = int(idx['gemsrevealed']);
      var mpicks = state.picks != null ? state.picks : idx['picks'];
      var mpicksN = arrOfNums(mpicks);
      if (mpicksN) P.picks = mpicksN;
      R.minePositions = mpNums || null;
      R.gemsRevealed = P.gems;
      R.multiplier = num(sv('multiplier', 'payout_multiplier'));
    } else if (game === 'keno') {
      P.risk = sv('risk', null) || 'medium';
      var picks = state.picks != null ? state.picks : (state.numbers != null ? state.numbers : (state.selected != null ? state.selected : idx['picks']));
      var pk = arrOfNums(picks);
      if (pk) P.picks = pk;
      var dr = state.drawn != null ? state.drawn : (state.drawnNumbers != null ? state.drawnNumbers : (state.drawn_numbers != null ? state.drawn_numbers : state.result));
      if (dr == null) dr = idx['drawn'];
      if (dr == null) dr = idx['drawnnumbers'];
      var drN = arrOfNums(dr);
      if (drN) R.drawn = drN;
      R.hits = int(state.hits != null ? state.hits : idx['hits']);
      R.multiplier = num(sv('multiplier', 'payout_multiplier'));
    } else if (game === 'wheel') {
      P.segments = int(sv('segments', null));
      P.risk = sv('risk', null) || 'medium';
      var seg = state.segment != null ? state.segment : (state.index != null ? state.index : (state.slot != null ? state.slot : idx['segment']));
      if (seg == null) seg = idx['segment'];
      R.segment = int(seg);
      R.multiplier = num(sv('multiplier', 'payout_multiplier'));
    } else if (game === 'crash' || game === 'slide') {
      P.hash = sv('hash', null);
      P.prevHash = sv('prevHash', 'prev_hash');
      P.salt = sv('salt', null);
      P.cashout = num(sv('cashout', 'target_multiplier'));
      if (P.cashout == null) P.cashout = num(sv('target', null));
      P.mode = sv('mode', null) || 'sha256';
      var cp = num(state.crashPoint != null ? state.crashPoint : state.crash);
      if (cp == null) cp = num(idx['crashpoint']);
      if (cp == null) cp = num(state.result);
      R.crashPoint = cp;
    }
    return { params: P, recorded: R };
  }

  /* Normalize one row. mapping = {role: columnName} (CSV header or JSON key). */
  function normalizeRow(raw, mapping, fileLabel, rowIndex) {
    if (!raw || typeof raw !== 'object') return null;
    var data = (raw.data && typeof raw.data === 'object' && !Array.isArray(raw.data)) ? raw.data : {};
    var view = {};
    var k;
    for (k in data) if (Object.prototype.hasOwnProperty.call(data, k)) view[k] = data[k];
    for (k in raw) if (Object.prototype.hasOwnProperty.call(raw, k) && k !== 'data') view[k] = raw[k];
    if (typeof view.state === 'string') {
      var t = view.state.trim();
      if (t.charAt(0) === '{') { try { view.stateObj = JSON.parse(t); view.state = view.stateObj; } catch (e) {} }
    }
    var idx = indexView(view);

    function get(role) {
      if (mapping && mapping[role]) {
        var v = raw[mapping[role]];
        if (v === undefined && data) v = data[mapping[role]];
        if (v !== undefined) return v;
      }
      return pickAlias(idx, ALIAS[role] || []);
    }

    var gameRaw = get('game');
    if (gameRaw == null) gameRaw = (mapping && mapping.game) ? raw[mapping.game] : null;
    var game = eng().normGame(gameRaw);
    if (!game || game === 'unknown') return null;

    var state = extractState(view, raw, mapping);
    // Flat CSV columns become fallback state values through idx inside deriveGameFields
    var derived = deriveGameFields(game, state, idx, view);

    var bet = {
      id: get('id') != null ? String(get('id')) : (fileLabel + '-' + (rowIndex + 1)),
      game: game,
      serverSeed: get('serverSeed') != null ? String(get('serverSeed')) : '',
      serverSeedHash: get('serverSeedHash') != null ? String(get('serverSeedHash')).trim() : '',
      clientSeed: get('clientSeed') != null ? String(get('clientSeed')) : '',
      nonce: get('nonce') != null ? int(get('nonce')) : null,
      amount: num(get('amount')),
      payout: num(get('payout')),
      payoutMultiplier: num(get('payoutMultiplier')),
      params: derived.params,
      recorded: derived.recorded,
      source: 'generic',
      createdAt: get('createdAt') != null ? String(get('createdAt')) : null,
      raw: undefined
    };
    if ((game === 'crash' || game === 'slide') && bet.params.hash) {
      bet.source = 'crash';
      if (!bet.params.chainId) bet.params.chainId = 'salt:' + (bet.params.salt || '');
      if (!bet.params.prevHash) bet.params.prevHash = '';
    }
    return bet;
  }

  /* --------------------------------------------------------- crash chains */

  function parseCrashRows(rows, rootMeta, fileLabel) {
    rootMeta = rootMeta || {};
    var saltDefault = rootMeta.salt != null ? String(rootMeta.salt) : '';
    var modeDefault = rootMeta.mode || 'sha256';
    var bets = [], skipped = 0;
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      if (!r || typeof r !== 'object') { skipped++; continue; }
      var st = (r.state && typeof r.state === 'object') ? r.state : ((r.data && r.data.state) ? r.data.state : {});
      var hash = r.hash != null ? r.hash : (r.serverHash != null ? r.serverHash : (r.roundHash != null ? r.roundHash : st.hash));
      if (hash == null || hash === '') { skipped++; continue; }
      var cpRaw = r.crashPoint != null ? r.crashPoint : (r.crash_point != null ? r.crash_point : (r.crash != null ? r.crash : (st.crashPoint != null ? st.crashPoint : st.crash)));
      var cp = num(cpRaw);
      var cashRaw = r.cashout != null ? r.cashout : (r.cash_out != null ? r.cash_out : (r.target != null ? r.target : (st.cashout != null ? st.cashout : st.target)));
      var cashout = num(cashRaw);
      var amount = num(r.amount != null ? r.amount : (r.bet != null ? r.bet : st.amount));
      var payout = num(r.payout != null ? r.payout : st.payout);
      var prevHash = r.prevHash != null ? r.prevHash : (r.prev_hash != null ? r.prev_hash : (st.prevHash != null ? st.prevHash : st.prev_hash));
      if (prevHash === '') prevHash = null;
      var salt = r.salt != null ? r.salt : (st.salt != null ? st.salt : saltDefault);
      var roundNo = r.round != null ? r.round : (r.nonce != null ? r.nonce : null);
      if (cp == null && cashout == null && payout == null) { skipped++; continue; }
      bets.push({
        id: r.id != null ? String(r.id) : (fileLabel + '-r' + (roundNo != null ? roundNo : (i + 1))),
        game: 'crash',
        serverSeed: '', serverSeedHash: '', clientSeed: '', nonce: null,
        amount: amount, payout: payout,
        payoutMultiplier: num(r.payoutMultiplier != null ? r.payoutMultiplier : r.multiplier),
        params: {
          hash: String(hash),
          prevHash: prevHash != null ? String(prevHash) : '',
          salt: String(salt == null ? '' : salt),
          cashout: cashout,
          chainId: String(r.chainId != null ? r.chainId : (rootMeta.chainId != null ? rootMeta.chainId : ('salt:' + (salt || '')))),
          mode: r.mode || modeDefault
        },
        recorded: { crashPoint: cp },
        source: 'crash',
        createdAt: r.createdAt || r.created_at || r.time || null
      });
    }
    return { format: rootMeta.format || 'crash-chain', bets: bets, rows: rows.length, skippedRows: skipped };
  }

  /* --------------------------------------------------------- JSON shapes */

  function findRows(obj) {
    // returns {rows, rootMeta}
    if (Array.isArray(obj)) return { rows: obj, rootMeta: {} };
    if (!obj || typeof obj !== 'object') return { rows: [], rootMeta: {} };
    var keys = ['rounds', 'list', 'bets', 'results', 'items', 'history', 'roundsList', 'data'];
    for (var i = 0; i < keys.length; i++) {
      var v = obj[keys[i]];
      if (Array.isArray(v)) return { rows: v, rootMeta: obj };
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        var sub = ['rounds', 'list', 'bets', 'results', 'items', 'history'];
        for (var j = 0; j < sub.length; j++) {
          if (Array.isArray(v[sub[j]])) {
            var meta = {};
            for (var mk in obj) if (mk !== keys[i]) meta[mk] = obj[mk];
            for (var mk2 in v) if (mk2 !== sub[j]) meta[mk2] = v[mk2];
            return { rows: v[sub[j]], rootMeta: meta };
          }
        }
        return { rows: [obj], rootMeta: obj };
      }
    }
    if (obj.hash != null && (obj.hash.length || obj.crashPoint != null)) return { rows: [obj], rootMeta: obj };
    if (obj.game != null || obj.serverSeed != null || obj.clientSeed != null || obj.state != null || obj.data != null) return { rows: [obj], rootMeta: obj };
    return { rows: [], rootMeta: obj };
  }

  function fmtFor(base, kind) {
    if (base === 'jsonl') return 'jsonl';
    return kind + '-' + (base === 'csv' ? 'csv' : 'json');
  }

  function classifyRows(rows, rootMeta, mapping, fileLabel, baseFormat) {
    rows = rows.filter(function (r) { return r && typeof r === 'object' && !Array.isArray(r); });
    if (!rows.length) return { format: baseFormat, bets: [], rows: 0, skippedRows: 0 };

    var first = rows[0];
    var hasStakeShape = rows.some(function (r) {
      return r.serverSeed != null || r.serverSeedHashed != null || r.serverSeedHash != null || r.clientSeed != null || r.nonce != null || (r.data && typeof r.data === 'object');
    });
    var crashShape = rows.some(function (r) {
      var hasHash = r.hash != null || r.roundHash != null || (r.data && r.data.hash != null);
      var hasCrash = r.crashPoint != null || r.crash != null || r.cashout != null || r.prevHash != null || r.prev_hash != null;
      var g = eng().normGame(r.game != null ? r.game : (r.gameName != null ? r.gameName : (r.data && r.data.gameName)));
      return hasHash && (hasCrash || g === 'crash' || g === 'slide' || String(rootMeta.game || '').toLowerCase().indexOf('crash') === 0 || rootMeta.salt != null);
    });

    if (mapping) {
      var mapped = [], skip = 0;
      for (var m = 0; m < rows.length; m++) {
        if ((rows[m].game != null || (mapping.game && rows[m][mapping.game] != null) || mapping.hash) &&
            (mapping.hash || rows[m].hash != null)) {
          // crash mapping path
        }
        var b = normalizeRow(rows[m], mapping, fileLabel, m);
        if (b) mapped.push(b); else skip++;
      }
      return { format: 'mapped-' + baseFormat, bets: mapped, rows: rows.length, skippedRows: skip };
    }

    if (crashShape && !hasStakeShape) {
      var cr = parseCrashRows(rows, rootMeta, fileLabel);
      cr.format = baseFormat === 'csv' ? 'crash-chain-csv' : 'crash-chain-json';
      return cr;
    }
    if (hasStakeShape) {
      var out = [], skipped = 0;
      for (var i = 0; i < rows.length; i++) {
        var bet = normalizeRow(rows[i], null, fileLabel, i);
        if (bet) { bet.source = (rows[i].data != null || rows[i].serverSeedHashed != null) ? 'stake' : bet.source; out.push(bet); } else skipped++;
      }
      return { format: fmtFor(baseFormat, 'stake'), bets: out, rows: rows.length, skippedRows: skipped };
    }
    // generic alias detection
    var aliasHit = rows.some(function (r) {
      var idx = indexView(r);
      return pickAlias(idx, ALIAS.game) != null && (pickAlias(idx, ALIAS.nonce) != null || pickAlias(idx, ALIAS.serverSeed) != null || pickAlias(idx, ALIAS.serverSeedHash) != null);
    });
    if (aliasHit) {
      var gout = [], gskip = 0;
      for (var g = 0; g < rows.length; g++) {
        var gb = normalizeRow(rows[g], null, fileLabel, g);
        if (gb) gout.push(gb); else gskip++;
      }
      return { format: fmtFor(baseFormat, 'generic'), bets: gout, rows: rows.length, skippedRows: gskip };
    }
    // unrecognized: ask for mapping
    var colSet = {}, cols = [];
    for (var r2 = 0; r2 < Math.min(rows.length, 50); r2++) {
      for (var key in rows[r2]) if (Object.prototype.hasOwnProperty.call(rows[r2], key) && !colSet[key]) { colSet[key] = 1; cols.push(key); }
    }
    var samples = [];
    for (var s = 0; s < Math.min(rows.length, 3); s++) {
      var sample = {};
      for (var c = 0; c < cols.length; c++) {
        var val = rows[s][cols[c]];
        sample[cols[c]] = typeof val === 'object' && val !== null ? JSON.stringify(val).slice(0, 160) : String(val == null ? '' : val).slice(0, 160);
      }
      samples.push(sample);
    }
    return {
      format: baseFormat, needsMapping: true, columns: cols, sampleRows: samples,
      rows: rows.length, bets: [], skippedRows: 0
    };
  }

  function parseJsonDoc(obj, fileLabel, mapping) {
    var found = findRows(obj);
    return classifyRows(found.rows, found.rootMeta, mapping, fileLabel, 'json');
  }

  function parseJsonl(text, fileLabel, mapping) {
    var lines = text.split(/\r?\n/);
    var rows = [], skipped = 0;
    for (var i = 0; i < lines.length; i++) {
      var t = lines[i].trim();
      if (!t) continue;
      if (t.charAt(0) === '[' || t.charAt(0) === '{') {
        try {
          var o = JSON.parse(t);
          if (Array.isArray(o)) { for (var j = 0; j < o.length; j++) rows.push(o[j]); }
          else rows.push(o);
        } catch (e) { skipped++; }
      } else skipped++;
    }
    var res = classifyRows(rows, {}, mapping, fileLabel, 'jsonl');
    res.skippedRows = (res.skippedRows || 0) + skipped;
    return res;
  }

  /* ------------------------------------------------------------- dispatch */

  function parseText(name, text, mapping) {
    text = stripBOM(text == null ? '' : String(text));
    var trimmed = text.trim();
    var ext = (/\.([a-z0-9]+)$/i.exec(name || '') || [])[1];
    ext = ext ? ext.toLowerCase() : '';
    if (!trimmed) return { format: 'empty', bets: [], rows: 0, skippedRows: 0 };

    var first = trimmed.charAt(0);
    if (first === '{' || first === '[') {
      var obj = null, jsonErr = null;
      try { obj = JSON.parse(trimmed); } catch (e) { jsonErr = e; }
      if (obj !== null) return parseJsonDoc(obj, name || 'file', mapping);
      // NDJSON / JSONL: one object per line
      var res = parseJsonl(trimmed, name || 'file', mapping);
      if (res.bets.length || res.needsMapping || res.rows > 0) return res;
      return { format: 'error', bets: [], rows: 0, skippedRows: 0, error: 'Invalid JSON: ' + (jsonErr && jsonErr.message) };
    }

    // delimited text
    var csv = parseCSV(text);
    if (!csv.columns.length) return { format: 'csv', bets: [], rows: 0, skippedRows: 0 };
    var out = classifyRows(csv.rows, {}, mapping, name || 'file', 'csv');
    out.columns = csv.columns;
    // if CSV looks like a raw crash chain (hash/crash columns) it was handled above
    return out;
  }

  var api = {
    decodeText: decodeText,
    parseCSV: parseCSV,
    parseText: parseText,
    normalizeRow: normalizeRow,
    parseCrashRows: parseCrashRows,
    sniffDelimiter: sniffDelimiter
  };

  global.PFA = global.PFA || {};
  global.PFA.Parsers = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : (typeof globalThis !== 'undefined' ? globalThis : this));
