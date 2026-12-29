/* PFA App — UI orchestration for the Provably Fair Archive Auditor.
 * Zero network access: all file reads, crypto, parsing, charts, exports and
 * IndexedDB persistence happen inside this tab. */
(function () {
  'use strict';

  var E = window.PFA.Engine;
  var C = window.PFA.Crypto;
  var S = window.PFA.Sample;

  function $(id) { return document.getElementById(id); }

  /* ----------------------------------------------------------- formatting */
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function fmtInt(n) {
    if (n == null || !isFinite(n)) return '—';
    return Math.round(n).toLocaleString('en-US');
  }
  function fmtAmt(x) {
    if (x == null || !isFinite(x)) return '—';
    var a = Math.abs(x);
    var dp = a >= 1000 ? 2 : (a >= 1 ? 3 : 5);
    return (x < 0 ? '-' : '') + a.toLocaleString('en-US', { minimumFractionDigits: dp, maximumFractionDigits: dp });
  }
  function fmtPct(x, dp) {
    if (x == null || !isFinite(x)) return '—';
    return (x * 100).toFixed(dp == null ? 2 : dp) + '%';
  }
  function fmtP(p) {
    if (p == null || !isFinite(p)) return '—';
    if (p < 1e-6) return '< 0.000001';
    if (p < 0.001) return p.toExponential(2);
    return p.toFixed(4);
  }
  function fmtNum(x, dp) {
    if (x == null || !isFinite(x)) return '—';
    return Number(x).toFixed(dp == null ? 3 : dp);
  }
  function shortHash(h, n) {
    var s = String(h == null ? '' : h);
    var k = n || 10;
    return s.length > k ? s.slice(0, k) + '…' : s;
  }
  function signed(x) {
    if (x == null || !isFinite(x)) return '—';
    return (x > 0 ? '+' : '') + fmtAmt(x);
  }
  function nowIso() { return new Date().toISOString(); }

  /* --------------------------------------------------------------- state */
  var state = {
    result: null,
    importSummary: null,
    rawFiles: null,
    mapping: null,
    mapReq: null,
    filter: 'all',
    gameFilter: '',
    pairFilter: '',
    search: '',
    ledgerLimit: 100,
    theme: 'dark',
    idbEnabled: true,
    scanResult: null,
    busy: false
  };

  /* -------------------------------------------------------------- worker */
  var worker = null, seq = 0, pending = {};
  function getWorker() {
    if (!worker) {
      worker = new Worker('worker.js');
      worker.onmessage = onWorkerMessage;
      worker.onerror = function (e) {
        setBusy(false);
        toast('Worker error: ' + (e && e.message ? e.message : 'failed to load'), true);
      };
    }
    return worker;
  }
  function onWorkerMessage(ev) {
    var m = ev.data || {};
    if (m.type === 'progress') {
      if (m.progress && m.progress.stage === 'parse') setBusyText('Parsing archive ' + m.progress.done + ' / ' + m.progress.total + '…');
      else setBusyText('Auditing bets locally…');
      return;
    }
    var p = pending[m.id];
    if (!p) return;
    delete pending[m.id];
    if (m.ok) p.resolve(m.result);
    else p.reject(new Error(m.error || 'Worker task failed'));
  }
  function workerCall(msg) {
    return new Promise(function (resolve, reject) {
      var id = ++seq;
      pending[id] = { resolve: resolve, reject: reject };
      msg.id = id;
      getWorker().postMessage(msg);
    });
  }

  /* --------------------------------------------------------- busy & toast */
  function setBusy(on, text) {
    state.busy = !!on;
    var el = $('pfa-busy');
    if (el) el.hidden = !on;
    if (text) setBusyText(text);
  }
  function setBusyText(t) {
    var el = $('pfa-busyText');
    if (el) el.textContent = t;
  }
  var toastTimer = null;
  function toast(msg, bad) {
    var el = $('pfa-toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.toggle('is-bad', !!bad);
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.hidden = true; }, 4200);
  }

  /* ------------------------------------------------------ network counter */
  function updateNet() {
    var s = window.__pfaNet || { calls: 0, bytes: 0 };
    var b = $('pfa-netBytes'), c = $('pfa-netCalls');
    if (b) b.textContent = fmtInt(s.bytes);
    if (c) c.textContent = fmtInt(s.calls);
  }

  /* --------------------------------------------------------- IndexedDB */
  var IDB_NAME = 'pfa-auditor-v1', IDB_STORE = 'state', IDB_KEY = 'last';
  function idbOpen() {
    return new Promise(function (resolve, reject) {
      if (!('indexedDB' in window)) { reject(new Error('IndexedDB unavailable')); return; }
      var req;
      try { req = indexedDB.open(IDB_NAME, 1); } catch (e) { reject(e); return; }
      req.onupgradeneeded = function () {
        var db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) db.createObjectStore(IDB_STORE);
      };
      req.onsuccess = function () {
        var db = req.result;
        db.onversionchange = function () { try { db.close(); } catch (e) {} };
        resolve(db);
      };
      req.onerror = function () { reject(req.error || new Error('IndexedDB open failed')); };
      req.onblocked = function () { reject(new Error('IndexedDB blocked')); };
    });
  }
  function idbReset() {
    return new Promise(function (resolve) {
      try {
        var r = indexedDB.deleteDatabase(IDB_NAME);
        r.onsuccess = function () { resolve(); };
        r.onerror = function () { resolve(); };
        r.onblocked = function () { resolve(); };
      } catch (e) { resolve(); }
    });
  }
  function idbRun(mode, fn) {
    return idbOpen().then(function (db) {
      return new Promise(function (resolve, reject) {
        var req;
        try {
          var tx = db.transaction(IDB_STORE, mode);
          req = fn(tx.objectStore(IDB_STORE));
          tx.oncomplete = function () { try { db.close(); } catch (e) {} resolve(req ? req.result : undefined); };
          tx.onerror = function () { try { db.close(); } catch (e) {} reject(tx.error || new Error('IndexedDB transaction error')); };
          tx.onabort = function () { try { db.close(); } catch (e) {} reject(tx.error || new Error('IndexedDB transaction aborted')); };
        } catch (e) {
          try { db.close(); } catch (x) {}
          reject(e);
        }
      });
    });
  }
  function idbHeal(mode, fn) {
    return idbRun(mode, fn).catch(function () {
      return idbReset().then(function () { return idbRun(mode, fn); });
    });
  }
  function setIdbStatus(text) {
    var el = $('pfa-idbStatus');
    if (el) el.textContent = text || '';
  }
  function saveAudit() {
    if (!state.idbEnabled) { setIdbStatus('Auto-save is off.'); return; }
    if (!state.result) return;
    if (state.result.bets.length > 25000) {
      setIdbStatus('Too large to auto-save (' + fmtInt(state.result.bets.length) + ' bets > 25,000 limit). Export the certificate or CSV instead.');
      return;
    }
    var rec = {
      savedAt: Date.now(),
      version: state.result.version,
      result: state.result,
      importSummary: state.importSummary
    };
    idbHeal('readwrite', function (store) { return store.put(rec, IDB_KEY); }).then(function () {
      setIdbStatus('Saved locally in this browser · ' + new Date(rec.savedAt).toLocaleTimeString() + ' (IndexedDB, 0 bytes uploaded)');
    }).catch(function (err) {
      setIdbStatus('Auto-save skipped: ' + (err && err.message ? err.message : 'storage error'));
    });
  }
  function restoreAudit() {
    if (!state.idbEnabled) return;
    idbHeal('readonly', function (store) { return store.get(IDB_KEY); }).then(function (rec) {
      if (rec && rec.result && rec.result.version === E.VERSION && !state.result) {
        state.result = rec.result;
        state.importSummary = rec.importSummary || null;
        renderAll();
        setIdbStatus('Restored the last audit from this browser (' + new Date(rec.savedAt).toLocaleString() + '). Nothing was re-uploaded.');
        toast('Restored last local audit');
      }
    }).catch(function () { /* first visit or storage unavailable */ });
  }

  /* ------------------------------------------------------------- tabs */
  function selectTab(which) {
    var audit = which !== 'scan';
    $('pfa-tabAudit').classList.toggle('is-active', audit);
    $('pfa-tabScan').classList.toggle('is-active', !audit);
    $('pfa-tabAudit').setAttribute('aria-selected', audit ? 'true' : 'false');
    $('pfa-tabScan').setAttribute('aria-selected', audit ? 'false' : 'true');
    $('pfa-auditPanel').hidden = !audit;
    $('pfa-scanPanel').hidden = audit;
    if (!audit && !$('pfa-scanParams').children.length) renderScanParams();
  }

  /* ------------------------------------------------------------ samples */
  function loadSample(mode) {
    setBusy(true, 'Generating the ' + (mode === 'anomaly' ? 'anomaly' : 'clean') + ' sample archive locally…');
    setTimeout(function () {
      try {
        var s = S.build(mode);
        var enc = new TextEncoder();
        var files = s.files.map(function (f) {
          var u = enc.encode(f.text);
          return { name: f.name, buffer: u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) };
        });
        state.rawFiles = files;
        state.mapping = null;
        state.mapReq = null;
        runImport(files, null);
      } catch (err) {
        setBusy(false);
        toast('Sample generation failed: ' + err.message, true);
      }
    }, 40);
  }

  /* -------------------------------------------------------------- import */
  function runImport(files, mapping) {
    setBusy(true, mapping ? 'Re-auditing with your column mapping…' : 'Parsing & recomputing every bet locally…');
    workerCall({
      type: 'import',
      files: files.map(function (f) { return { name: f.name, buffer: f.buffer }; }),
      mapping: mapping || null
    }).then(function (res) {
      setBusy(false);
      if (res && res.needsMapping) {
        openMapModal(res.needsMapping);
        return;
      }
      if (!res || !res.result) { toast('No bets found in the dropped files.', true); return; }
      state.mapping = mapping || null;
      state.result = res.result;
      state.importSummary = res.importSummary;
      state.filter = 'all';
      state.gameFilter = '';
      state.pairFilter = '';
      state.search = '';
      state.ledgerLimit = 100;
      $('pfa-ledgerSearch').value = '';
      setActivePill('all');
      renderAll();
      saveAudit();
      var s = res.result.summary;
      toast('Audited ' + fmtInt(s.totalBets) + ' bets · ' + fmtInt(s.verified) + ' verified · ' + fmtInt(s.mismatches) + ' mismatches');
    }).catch(function (err) {
      setBusy(false);
      setBusyText('');
      toast('Import failed: ' + (err && err.message ? err.message : 'unknown error'), true);
    });
  }

  function handleFiles(fileList) {
    var arr = Array.prototype.slice.call(fileList || []);
    if (!arr.length) return;
    setBusy(true, 'Reading ' + arr.length + ' file' + (arr.length > 1 ? 's' : '') + ' locally…');
    Promise.all(arr.map(function (f) {
      return f.arrayBuffer().then(function (buf) { return { name: f.name, buffer: buf }; });
    })).then(function (files) {
      state.rawFiles = files;
      state.mapping = null;
      state.mapReq = null;
      runImport(files, null);
    }).catch(function (err) {
      setBusy(false);
      toast('Could not read file: ' + err.message, true);
    });
  }

  /* --------------------------------------------------------- render: all */
  function renderAll() {
    updateNet();
    if (!state.result) {
      renderEmpty();
      return;
    }
    var r = state.result;
    renderImportSummary();
    renderVerdict(r);
    renderKpis(r);
    renderCharts(r);
    renderStats(r);
    renderGames(r);
    renderPairs(r);
    renderChains(r);
    populateFilters(r);
    renderLedger();
    buildPrintSheet();
  }

  function renderEmpty() {
    var v = $('pfa-verdict');
    v.setAttribute('data-state', 'empty');
    $('pfa-verdictIcon').textContent = '◇';
    $('pfa-verdictTitle').textContent = 'No archive audited yet';
    $('pfa-verdictDetail').textContent = 'Load the clean 10,200-bet sample or drop your own archive. Nothing leaves this tab.';
    $('pfa-verdictMeta').textContent = '';
    $('pfa-importSummary').classList.remove('has-data');
    $('pfa-importSummary').innerHTML = '';
    ['pfa-kpiVerified', 'pfa-kpiMismatch', 'pfa-kpiPairs', 'pfa-kpiRtp', 'pfa-kpiChi', 'pfa-kpiRuns', 'pfa-kpiDelta', 'pfa-kpiVariance'].forEach(function (id) {
      var el = $(id); if (el) el.textContent = '—';
      var p = el && el.parentNode; if (p) p.classList.remove('is-good', 'is-bad', 'is-warn');
    });
    $('pfa-chartHist').innerHTML = '<div class="pfa-empty-svg">Load an archive to chart the float distribution</div>';
    $('pfa-chartEquity').innerHTML = '<div class="pfa-empty-svg">Load an archive to chart the cumulative profit curve</div>';
    $('pfa-chartGames').innerHTML = '<div class="pfa-empty-svg">Load an archive to see the per-game breakdown</div>';
    $('pfa-gamesBody').innerHTML = '<tr><td colspan="9" class="pfa-empty">No archive loaded.</td></tr>';
    $('pfa-pairsBody').innerHTML = '<tr><td colspan="9" class="pfa-empty">No seed pairs yet.</td></tr>';
    $('pfa-chainsWrap').hidden = true;
    $('pfa-ledgerBody').innerHTML = '<tr><td colspan="8" class="pfa-empty">No bets loaded.</td></tr>';
    $('pfa-ledgerCount').textContent = '0 bets';
    $('pfa-ledgerMore').hidden = true;
    $('pfa-printSheet').innerHTML = '';
    ['pfa-statChi', 'pfa-statChi20', 'pfa-statKS', 'pfa-statRuns', 'pfa-statAc', 'pfa-statRtp'].forEach(function (id) {
      var el = $(id); if (el) { el.querySelector('b').textContent = '—'; el.querySelector('.pfa-stat-v').textContent = '—'; }
    });
  }

  function renderImportSummary() {
    var r = state.result, im = r.importStats || {}, el = $('pfa-importSummary');
    var files = r.files || [];
    var html = '<div class="pfa-import-grid">' +
      '<span><b>' + fmtInt(im.parsedBets || 0) + '</b> bets parsed</span>' +
      '<span><b>' + fmtInt(im.importedBets || 0) + '</b> imported</span>' +
      '<span><b>' + fmtInt(im.duplicatesSkipped || 0) + '</b> duplicates skipped</span>' +
      '<span><b>' + fmtInt(r.pairs.length) + '</b> seed pairs</span>' +
      '<span><b>' + fmtInt(im.unrevealed || 0) + '</b> awaiting seed reveal</span>' +
      '<span><b>' + fmtInt(im.unsupported || 0) + '</b> unsupported' + (im.unsupportedGames && Object.keys(im.unsupportedGames).length ? ' (' + Object.keys(im.unsupportedGames).map(function (g) { return esc(g) + ': ' + im.unsupportedGames[g]; }).join(', ') + ')' : '') + '</span>' +
      (im.mappingUsed ? '<span><b>Custom mapping</b> applied</span>' : '') +
      '</div>';
    html += '<div class="pfa-file-chips">';
    files.forEach(function (f) {
      var bad = f.format === 'skipped' || f.format === 'error';
      var label = esc(f.name) + ' · ' + (bad ? esc(f.error || 'skipped') : esc(f.format) + ' · ' + fmtInt(f.bets) + ' bets' + (f.sha256 ? ' · sha256 ' + shortHash(f.sha256, 12) : ''));
      html += '<span class="pfa-file-chip' + (bad ? ' is-error' : '') + '"' + (f.sha256 ? ' title="SHA-256 ' + esc(f.sha256) + '"' : '') + '>' + label + '</span>';
    });
    html += '</div>';
    el.innerHTML = html;
    el.classList.add('has-data');
  }

  function renderVerdict(r) {
    var s = r.summary, v = $('pfa-verdict');
    v.setAttribute('data-state', s.verdict);
    var title, icon, detail;
    if (s.verdict === 'verified') {
      icon = '✓';
      title = 'CRYPTOGRAPHICALLY VERIFIED';
      detail = fmtInt(s.verified) + ' of ' + fmtInt(s.totalBets) + ' bets recomputed from revealed seeds · 0 outcome, payout or seed-hash discrepancies · ' + s.seedPairsVerified + '/' + s.seedPairCount + ' seed pairs committed' + (s.chainCount ? ' · ' + s.chainsOk + '/' + s.chainCount + ' crash chains continuous' : '') + '.';
    } else if (s.verdict === 'partial') {
      icon = '◐';
      title = 'PARTIAL — UNREVEALED SEEDS';
      detail = fmtInt(s.verified) + ' of ' + fmtInt(s.totalBets) + ' bets verified · ' + fmtInt(s.anomalies.unrevealed) + ' awaiting server-seed reveal' + (s.anomalies.unsupported ? ' · ' + fmtInt(s.anomalies.unsupported) + ' unsupported game bets' : '') + ' · 0 cryptographic mismatches.';
    } else {
      icon = '!';
      title = 'ANOMALIES DETECTED';
      detail = fmtInt(s.mismatches) + ' discrepancies across ' + fmtInt(s.totalBets) + ' bets · ' + s.anomalies.outcome + ' outcome mismatch' + (s.anomalies.outcome === 1 ? '' : 'es') + ' · ' + s.anomalies.payout + ' payout mismatch' + (s.anomalies.payout === 1 ? '' : 'es') + ' · ' + s.anomalies.seedHash + ' seed-hash failure' + (s.anomalies.seedHash === 1 ? '' : 's') + (s.anomalies.unrevealed ? ' · ' + s.anomalies.unrevealed + ' unrevealed' : '') + '.';
    }
    $('pfa-verdictIcon').textContent = icon;
    $('pfa-verdictTitle').textContent = title;
    $('pfa-verdictDetail').textContent = detail;
    $('pfa-verdictMeta').innerHTML = 'mapping <b>' + esc(r.protocol) + '</b><br>audited in ' + fmtInt(r.elapsedMs) + ' ms · ' + r.generatedAt.replace('T', ' ').slice(0, 19) + ' UTC';
  }

  function setKpi(id, value, sub, cls) {
    var el = $(id);
    if (!el) return;
    el.textContent = value;
    var subEl = $(id + 'Sub');
    if (subEl && sub != null) subEl.innerHTML = sub;
    var card = el.parentNode;
    if (card) {
      card.classList.remove('is-good', 'is-bad', 'is-warn');
      if (cls) card.classList.add(cls);
    }
  }

  function renderKpis(r) {
    var s = r.summary, st = r.stats;
    setKpi('pfa-kpiVerified', fmtPct(s.verifiedPct, 2), fmtInt(s.verified) + ' of ' + fmtInt(s.totalBets) + ' bets', s.verifiedPct === 1 ? 'is-good' : '');
    setKpi('pfa-kpiMismatch', fmtInt(s.mismatches),
      'outcome ' + s.anomalies.outcome + ' · payout ' + s.anomalies.payout + ' · seed hash ' + s.anomalies.seedHash,
      s.mismatches > 0 ? 'is-bad' : 'is-good');
    setKpi('pfa-kpiPairs', s.seedPairsVerified + ' / ' + s.seedPairCount,
      s.chainsOk + '/' + s.chainCount + ' crash chain' + (s.chainCount === 1 ? '' : 's') + ' continuous · ' + s.seedPairsUnrevealed + ' unrevealed',
      s.seedPairsVerified === s.seedPairCount && s.chainsOk === s.chainCount && s.seedPairCount > 0 ? 'is-good' : (s.seedPairsBroken > 0 ? 'is-bad' : 'is-warn'));
    setKpi('pfa-kpiRtp', fmtPct(s.actualRtp, 2) + ' vs ' + fmtPct(s.expectedRtp, 2),
      'net ' + signed(s.net) + ' on ' + fmtAmt(s.wagered) + ' wagered', s.net < 0 ? '' : 'is-good');
    setKpi('pfa-kpiChi', 'p = ' + fmtP(st.chi20.p), 'χ² ' + fmtNum(st.chi20.statistic, 2) + ' · df ' + st.chi20.df + ' · n ' + fmtInt(st.n), st.chi20.p < 0.01 ? 'is-bad' : (st.chi20.p < 0.05 ? 'is-warn' : 'is-good'));
    setKpi('pfa-kpiRuns', 'p = ' + fmtP(st.runs.p), 'z ' + fmtNum(st.runs.z, 2) + ' · ' + fmtInt(st.runs.runs) + ' runs', st.runs.p < 0.01 ? 'is-bad' : (st.runs.p < 0.05 ? 'is-warn' : 'is-good'));
    setKpi('pfa-kpiDelta', signed(s.payoutDelta), 'shortfall ' + fmtAmt(s.shortfall) + ' · overpay ' + fmtAmt(s.overpay) + ' · ' + s.payoutFlagged + ' bets', s.payoutDelta < 0 ? 'is-bad' : (s.payoutDelta > 0 ? 'is-warn' : 'is-good'));
    setKpi('pfa-kpiVariance', s.rtpVerdict, 'Z ' + fmtNum(s.zScore, 2) + ' · p ' + fmtP(s.varianceP), s.rtpVerdict === 'Normal variance' ? 'is-good' : 'is-bad');
  }

  /* ------------------------------------------------------------- SVG charts */
  function svgHistogram(hist, label) {
    if (!hist || !hist.n) return '<div class="pfa-empty-svg">No floats to chart yet</div>';
    var W = 640, H = 230, padL = 44, padR = 12, padT = 16, padB = 32;
    var bins = hist.bins, counts = hist.counts;
    var maxC = hist.expected || 1;
    for (var i = 0; i < counts.length; i++) if (counts[i] > maxC) maxC = counts[i];
    maxC = maxC * 1.15 || 1;
    var plotW = W - padL - padR, plotH = H - padT - padB;
    function y(v) { return padT + plotH - (v / maxC) * plotH; }
    var bw = plotW / bins;
    var out = '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + esc(label || 'Uniform float distribution histogram') + '" style="font-family:inherit">';
    // grid + y labels
    for (var g = 0; g <= 3; g++) {
      var gv = maxC * g / 3, gy = y(gv);
      out += '<line x1="' + padL + '" y1="' + gy.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + gy.toFixed(1) + '" style="stroke:var(--pfa-grid);stroke-width:1"/>';
      out += '<text x="' + (padL - 6) + '" y="' + (gy + 3.5).toFixed(1) + '" text-anchor="end" style="fill:var(--pfa-dim);font-size:10px">' + fmtInt(gv) + '</text>';
    }
    // bars
    for (var b = 0; b < bins; b++) {
      var x = padL + b * bw + 1.2, w = Math.max(1, bw - 2.4);
      var hgt = Math.max(0, (counts[b] / maxC) * plotH);
      var by = padT + plotH - hgt;
      var lo = (b / bins).toFixed(2), hi = ((b + 1) / bins).toFixed(2);
      var tip = 'Bin ' + lo + '–' + hi + ': ' + fmtInt(counts[b]) + ' floats (expected ' + fmtNum(hist.expected, 1) + ')';
      out += '<rect x="' + x.toFixed(2) + '" y="' + by.toFixed(2) + '" width="' + w.toFixed(2) + '" height="' + hgt.toFixed(2) + '" rx="1.5" data-tip="' + esc(tip) + '" style="fill:var(--pfa-accent);opacity:0.82;cursor:crosshair"/>';
    }
    // expected line
    var ey = y(hist.expected);
    out += '<line x1="' + padL + '" y1="' + ey.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + ey.toFixed(1) + '" data-tip="Expected count per bin: ' + fmtNum(hist.expected, 1) + '" style="stroke:var(--pfa-warn);stroke-width:1.8;stroke-dasharray:5 4"/>';
    // baseline + x labels
    out += '<line x1="' + padL + '" y1="' + (padT + plotH) + '" x2="' + (W - padR) + '" y2="' + (padT + plotH) + '" style="stroke:var(--pfa-border-2);stroke-width:1"/>';
    for (var t = 0; t <= 4; t++) {
      var xv = padL + plotW * t / 4;
      out += '<text x="' + xv.toFixed(1) + '" y="' + (H - 10) + '" text-anchor="middle" style="fill:var(--pfa-dim);font-size:10px">' + (t / 4).toFixed(2) + '</text>';
    }
    out += '<text x="' + (padL + plotW / 2) + '" y="' + (H - 1) + '" text-anchor="middle" style="fill:var(--pfa-dim);font-size:10px">float value</text>';
    out += '</svg>';
    return out;
  }

  function equitySamples(r) {
    var rows = r.bets, n = rows.length;
    var step = Math.max(1, Math.ceil(n / 160));
    var cumA = 0, cumE = 0, cumV = 0;
    var samples = [{ i: 0, a: 0, e: 0, sd: 0 }];
    for (var i = 0; i < n; i++) {
      var b = rows[i];
      if (b.status !== 'verified' || b.amount == null) continue;
      cumA += (b.payout || 0) - b.amount;
      cumE += b.amount * ((b.mu == null ? 0 : b.mu) - 1);
      cumV += b.amount * b.amount * (b.vm || 0);
      if ((i + 1) % step === 0 || i === n - 1) samples.push({ i: i + 1, a: cumA, e: cumE, sd: Math.sqrt(cumV) });
      else if (samples.length && i + 1 !== n - 1) {
        // keep the last sample updated only every step; nothing to do
      }
    }
    // always keep the true final point (last row may be a skipped/flagged bet)
    var last = samples[samples.length - 1];
    if (last && last.i !== n) samples.push({ i: n, a: cumA, e: cumE, sd: Math.sqrt(cumV) });
    return samples;
  }

  function svgEquity(r) {
    var s = equitySamples(r);
    if (s.length < 2) return '<div class="pfa-empty-svg">Not enough verified bets to chart the profit curve</div>';
    var W = 640, H = 230, padL = 56, padR = 14, padT = 14, padB = 30;
    var minY = 0, maxY = 0;
    for (var i = 0; i < s.length; i++) {
      var p = s[i];
      minY = Math.min(minY, p.a, p.e - 2 * p.sd);
      maxY = Math.max(maxY, p.a, p.e + 2 * p.sd);
    }
    if (maxY === minY) maxY = minY + 1;
    var padY = (maxY - minY) * 0.08;
    minY -= padY; maxY += padY;
    var plotW = W - padL - padR, plotH = H - padT - padB;
    function x(i) { return padL + (i / r.bets.length) * plotW; }
    function y(v) { return padT + plotH - ((v - minY) / (maxY - minY)) * plotH; }
    var out = '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Cumulative actual profit versus expected profit with two sigma band" style="font-family:inherit">';
    for (var g = 0; g <= 3; g++) {
      var gv = minY + (maxY - minY) * g / 3, gy = y(gv);
      out += '<line x1="' + padL + '" y1="' + gy.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + gy.toFixed(1) + '" style="stroke:var(--pfa-grid);stroke-width:1"/>';
      out += '<text x="' + (padL - 6) + '" y="' + (gy + 3.5).toFixed(1) + '" text-anchor="end" style="fill:var(--pfa-dim);font-size:10px">' + signed(gv) + '</text>';
    }
    // zero line
    out += '<line x1="' + padL + '" y1="' + y(0).toFixed(1) + '" x2="' + (W - padR) + '" y2="' + y(0).toFixed(1) + '" style="stroke:var(--pfa-border-2);stroke-width:1"/>';
    // band polygon
    var up = [], down = [];
    for (var a = 0; a < s.length; a++) {
      up.push(x(s[a].i).toFixed(1) + ',' + y(s[a].e + 2 * s[a].sd).toFixed(1));
      down.push(x(s[a].i).toFixed(1) + ',' + y(s[a].e - 2 * s[a].sd).toFixed(1));
    }
    out += '<polygon points="' + up.join(' ') + ' ' + down.reverse().join(' ') + '" style="fill:var(--pfa-blue);opacity:0.14"/>';
    // expected line
    var ep = [], ap = [];
    for (var b = 0; b < s.length; b++) {
      ep.push(x(s[b].i).toFixed(1) + ',' + y(s[b].e).toFixed(1));
      ap.push(x(s[b].i).toFixed(1) + ',' + y(s[b].a).toFixed(1));
    }
    out += '<polyline points="' + ep.join(' ') + '" fill="none" data-tip="Expected profit = Σ amount × (theoretical RTP − 1)" style="stroke:var(--pfa-blue);stroke-width:1.7;stroke-dasharray:5 4"/>';
    out += '<polyline points="' + ap.join(' ') + '" fill="none" style="stroke:var(--pfa-accent);stroke-width:2"/>';
    // hover points (every ~8th sample)
    var every = Math.max(1, Math.floor(s.length / 18));
    for (var d = 0; d < s.length; d += every) {
      var pt = s[d];
      var tip = 'After ' + fmtInt(pt.i) + ' bets · actual ' + signed(pt.a) + ' · expected ' + signed(pt.e) + ' · ±2σ ' + fmtAmt(2 * pt.sd);
      out += '<circle cx="' + x(pt.i).toFixed(1) + '" cy="' + y(pt.a).toFixed(1) + '" r="3.4" data-tip="' + esc(tip) + '" style="fill:var(--pfa-accent);stroke:var(--pfa-bg);stroke-width:1.4;cursor:crosshair"/>';
    }
    out += '<text x="' + padL + '" y="' + (H - 9) + '" style="fill:var(--pfa-dim);font-size:10px">0</text>';
    out += '<text x="' + (W - padR) + '" y="' + (H - 9) + '" text-anchor="end" style="fill:var(--pfa-dim);font-size:10px">' + fmtInt(r.bets.length) + ' bets</text>';
    out += '<text x="' + (padL + plotW / 2) + '" y="' + (H - 1) + '" text-anchor="middle" style="fill:var(--pfa-dim);font-size:10px">bet sequence</text>';
    out += '</svg>';
    return out;
  }

  function svgGames(r) {
    var games = r.games || [];
    if (!games.length) return '<div class="pfa-empty-svg">No games to chart yet</div>';
    var maxC = 1;
    games.forEach(function (g) { if (g.count > maxC) maxC = g.count; });
    var rowH = 26, W = 640, padL = 90, padR = 90, padT = 8;
    var H = padT * 2 + games.length * rowH;
    var out = '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Per game bet counts" style="font-family:inherit">';
    games.forEach(function (g, idx) {
      var y0 = padT + idx * rowH;
      var flagged = g.count - g.verified;
      var w = Math.max(2, ((W - padL - padR) * g.count) / maxC);
      var tip = (GAME_LABEL(g.game)) + ': ' + fmtInt(g.count) + ' bets · ' + fmtInt(g.verified) + ' verified · ' + flagged + ' flagged · RTP ' + (g.rtp == null ? 'n/a' : fmtPct(g.rtp, 2)) + ' vs ' + (g.expectedRtp == null ? 'n/a' : fmtPct(g.expectedRtp, 2));
      out += '<text x="' + (padL - 8) + '" y="' + (y0 + rowH / 2 + 3.5).toFixed(1) + '" text-anchor="end" style="fill:var(--pfa-muted);font-size:11px;font-weight:700">' + esc(GAME_LABEL(g.game)) + '</text>';
      out += '<rect x="' + padL + '" y="' + (y0 + 6) + '" width="' + (W - padL - padR) + '" height="' + (rowH - 12) + '" rx="4" style="fill:var(--pfa-card-2)"/>';
      out += '<rect x="' + padL + '" y="' + (y0 + 6) + '" width="' + w.toFixed(1) + '" height="' + (rowH - 12) + '" rx="4" data-tip="' + esc(tip) + '" style="fill:' + (flagged > 0 ? 'var(--pfa-bad)' : 'var(--pfa-accent)') + ';opacity:0.86;cursor:crosshair"/>';
      out += '<text x="' + (W - 8) + '" y="' + (y0 + rowH / 2 + 3.5).toFixed(1) + '" text-anchor="end" style="fill:var(--pfa-muted);font-size:11px">' + fmtInt(g.count) + ' · ' + fmtInt(g.verified) + ' ✓</text>';
    });
    out += '</svg>';
    return out;
  }
  function GAME_LABEL(g) {
    return E.GAME_LABELS[g] || g;
  }

  function renderCharts(r) {
    $('pfa-chartHist').innerHTML = svgHistogram(r.hist, 'Uniform distribution of first floats across 20 bins');
    $('pfa-chartEquity').innerHTML = svgEquity(r);
    $('pfa-chartGames').innerHTML = svgGames(r);
  }

  function renderStats(r) {
    var st = r.stats;
    function set(id, bTxt, vTxt) {
      var el = $(id); if (!el) return;
      el.querySelector('b').textContent = bTxt;
      el.querySelector('.pfa-stat-v').textContent = vTxt;
    }
    set('pfa-statChi', 'χ² = ' + fmtNum(st.chi10.statistic, 2) + ' · df ' + st.chi10.df + ' · p = ' + fmtP(st.chi10.p),
      '10 equal bins · expected ' + fmtNum(st.chi10.expected, 1) + ' per bin · n ' + fmtInt(st.n));
    set('pfa-statChi20', 'χ² = ' + fmtNum(st.chi20.statistic, 2) + ' · df ' + st.chi20.df + ' · p = ' + fmtP(st.chi20.p),
      '20 equal bins · expected ' + fmtNum(st.chi20.expected, 1) + ' per bin · n ' + fmtInt(st.n));
    set('pfa-statKS', 'D = ' + fmtNum(st.ks.d, 4) + ' · p = ' + fmtP(st.ks.p),
      'mean ' + fmtNum(st.mean, 4) + ' · sd ' + fmtNum(st.sd, 4) + ' · min ' + fmtNum(st.min, 4) + ' · max ' + fmtNum(st.max, 4));
    set('pfa-statRuns', 'z = ' + fmtNum(st.runs.z, 2) + ' · p = ' + fmtP(st.runs.p),
      fmtInt(st.runs.runs) + ' runs across ' + fmtInt(st.runs.n1) + ' above / ' + fmtInt(st.runs.n2) + ' below 0.5');
    set('pfa-statAc', 'r = ' + fmtNum(st.autocorr.r, 4) + ' · p = ' + fmtP(st.autocorr.p),
      't = ' + fmtNum(st.autocorr.t, 3) + ' · df ' + st.autocorr.df + ' · lag 1');
    set('pfa-statRtp', 'Z = ' + fmtNum(r.summary.zScore, 2) + ' · p = ' + fmtP(r.summary.varianceP),
      r.summary.rtpVerdict + ' · σ ' + fmtAmt(r.summary.stdDev) + ' · expected ' + fmtAmt(r.summary.expectedReturn) + ' vs returned ' + fmtAmt(r.summary.returned));
  }

  function renderGames(r) {
    var body = $('pfa-gamesBody');
    if (!r.games.length) { body.innerHTML = '<tr><td colspan="9" class="pfa-empty">No games found.</td></tr>'; return; }
    body.innerHTML = r.games.map(function (g) {
      var flagged = g.count - g.verified;
      var title = 'outcome ' + g.outcomeMismatch + ' · payout ' + g.payoutMismatch + ' · seed hash ' + g.seedHashMismatch + ' · unrevealed ' + g.unrevealed + ' · unsupported ' + g.unsupported;
      return '<tr>' +
        '<td><b>' + esc(GAME_LABEL(g.game)) + '</b></td>' +
        '<td class="pfa-num">' + fmtInt(g.count) + '</td>' +
        '<td class="pfa-num">' + fmtInt(g.verified) + '</td>' +
        '<td class="pfa-num"' + (flagged ? ' style="color:var(--pfa-bad)" title="' + esc(title) + '"' : '') + '>' + fmtInt(flagged) + '</td>' +
        '<td class="pfa-num">' + fmtAmt(g.wagered) + '</td>' +
        '<td class="pfa-num">' + fmtAmt(g.returned) + '</td>' +
        '<td class="pfa-num">' + (g.rtp == null ? '—' : fmtPct(g.rtp, 2)) + '</td>' +
        '<td class="pfa-num">' + (g.expectedRtp == null ? '—' : fmtPct(g.expectedRtp, 2)) + '</td>' +
        '<td class="pfa-num" style="color:' + (g.delta < 0 ? 'var(--pfa-bad)' : g.delta > 0 ? 'var(--pfa-accent)' : 'inherit') + '">' + signed(g.delta) + '</td>' +
        '</tr>';
    }).join('');
  }

  function commitmentBadge(c) {
    if (c === 'verified') return '<span class="pfa-badge pfa-badge-ok">verified</span>';
    if (c === 'mismatch') return '<span class="pfa-badge pfa-badge-bad">mismatch</span>';
    return '<span class="pfa-badge pfa-badge-warn">unchecked</span>';
  }

  function renderPairs(r) {
    var body = $('pfa-pairsBody');
    if (!r.pairs.length) { body.innerHTML = '<tr><td colspan="9" class="pfa-empty">No seed pairs found in this archive.</td></tr>'; return; }
    body.innerHTML = r.pairs.map(function (p) {
      var gaps = p.nonce.gapCount
        ? '<span style="color:var(--pfa-warn)" title="' + esc(p.nonce.gaps.map(function (g) { return g.from === g.to ? String(g.from) : g.from + '–' + g.to; }).join(', ')) + '">' + p.nonce.gapCount + ' gap' + (p.nonce.gapCount === 1 ? '' : 's') + ' · ' + fmtInt(p.nonce.missing) + ' missing</span>'
        : (p.nonce.distinct ? '<span class="pfa-muted">none</span>' : '—');
      var mism = p.outcomeMismatches + p.payoutMismatches + p.seedHashMismatches;
      var status = p.verifiedPair ? '<span class="pfa-badge pfa-badge-ok">Verified pair</span>'
        : (p.commitment === 'mismatch' || p.conflict) ? '<span class="pfa-badge pfa-badge-bad">Commitment failed</span>'
          : (p.unrevealed > 0 && p.bets === p.unrevealed) ? '<span class="pfa-badge pfa-badge-warn">Unrevealed</span>'
            : '<span class="pfa-badge pfa-badge-bad">Flagged</span>';
      return '<tr>' +
        '<td><span class="pfa-hash" title="' + esc(p.serverSeedHash) + '">' + esc(shortHash(p.serverSeedHash || '—', 14)) + '</span></td>' +
        '<td><span class="pfa-hash" title="' + esc(p.clientSeed) + '">' + esc(shortHash(p.clientSeed || '—', 12)) + '</span></td>' +
        '<td>' + commitmentBadge(p.commitment) + '</td>' +
        '<td class="pfa-num">' + (p.nonce.min == null ? '—' : fmtInt(p.nonce.min) + '–' + fmtInt(p.nonce.max)) + '</td>' +
        '<td class="pfa-num">' + fmtInt(p.bets) + '</td>' +
        '<td>' + gaps + '</td>' +
        '<td class="pfa-num"' + (p.nonce.duplicates ? ' style="color:var(--pfa-bad)"' : '') + '>' + fmtInt(p.nonce.duplicates) + (p.nonce.outOfOrder ? ' · ' + p.nonce.outOfOrder + ' out of order' : '') + '</td>' +
        '<td class="pfa-num"' + (mism ? ' style="color:var(--pfa-bad)"' : '') + ' title="outcome ' + p.outcomeMismatches + ' · payout ' + p.payoutMismatches + ' · seed hash ' + p.seedHashMismatches + '">' + fmtInt(mism) + '</td>' +
        '<td>' + status + '</td>' +
        '</tr>';
    }).join('');
  }

  function renderChains(r) {
    var wrap = $('pfa-chainsWrap'), body = $('pfa-chainsBody');
    if (!r.chains.length) { wrap.hidden = true; return; }
    wrap.hidden = false;
    body.innerHTML = r.chains.map(function (c) {
      return '<tr>' +
        '<td><span class="pfa-hash" title="' + esc(c.id) + '">' + esc(shortHash(c.id, 18)) + '</span></td>' +
        '<td><span class="pfa-hash" title="' + esc(c.salt) + '">' + esc(shortHash(c.salt || '—', 14)) + '</span></td>' +
        '<td class="pfa-num">' + fmtInt(c.rounds) + '</td>' +
        '<td>' + (c.continuityBreaks === 0 ? '<span class="pfa-badge pfa-badge-ok">' + fmtInt(c.rounds) + ' / ' + fmtInt(c.rounds) + ' continuous</span>' : '<span class="pfa-badge pfa-badge-bad">' + c.continuityBreaks + ' break' + (c.continuityBreaks === 1 ? '' : 's') + '</span>') + '</td>' +
        '<td class="pfa-num"' + (c.outcomeMismatches ? ' style="color:var(--pfa-bad)"' : '') + '>' + fmtInt(c.outcomeMismatches) + '</td>' +
        '<td class="pfa-num"' + (c.payoutMismatches ? ' style="color:var(--pfa-bad)"' : '') + '>' + fmtInt(c.payoutMismatches) + '</td>' +
        '<td>' + (c.chainOk && c.outcomeMismatches === 0 && c.payoutMismatches === 0 ? '<span class="pfa-badge pfa-badge-ok">Verified chain</span>' : '<span class="pfa-badge pfa-badge-bad">Flagged</span>') + '</td>' +
        '</tr>';
    }).join('');
  }

  /* ----------------------------------------------------------- ledger */
  function populateFilters(r) {
    var gf = $('pfa-gameFilter'), pf = $('pfa-pairFilter');
    var gameOpts = '<option value="">All games</option>' + r.games.map(function (g) {
      return '<option value="' + esc(g.game) + '">' + esc(GAME_LABEL(g.game)) + ' (' + fmtInt(g.count) + ')</option>';
    }).join('');
    gf.innerHTML = gameOpts;
    gf.value = state.gameFilter;
    if (gf.value !== state.gameFilter) state.gameFilter = '';

    var pairOpts = '<option value="">All seed pairs</option>';
    r.pairs.forEach(function (p) {
      var label = 'Seed ' + shortHash(p.serverSeedHash || p.key, 8) + ' · ' + fmtInt(p.bets) + ' bets';
      pairOpts += '<option value="' + esc(p.key) + '">' + esc(label) + '</option>';
    });
    r.chains.forEach(function (c) {
      pairOpts += '<option value="' + esc(c.id) + '">Chain ' + esc(shortHash(c.id, 12)) + ' · ' + fmtInt(c.rounds) + ' rounds</option>';
    });
    pf.innerHTML = pairOpts;
    pf.value = state.pairFilter;
    if (pf.value !== state.pairFilter) state.pairFilter = '';
  }

  function filteredBets() {
    var r = state.result;
    if (!r) return [];
    var f = state.filter, g = state.gameFilter, p = state.pairFilter, q = state.search.trim().toLowerCase();
    return r.bets.filter(function (b) {
      if (g && b.game !== g) return false;
      if (p && b.pairKey !== p && b.chainId !== p) return false;
      if (f === 'anomalies' && b.status === 'verified') return false;
      if (f === 'outcome' && b.flags.indexOf('outcome_mismatch') < 0) return false;
      if (f === 'payout' && b.flags.indexOf('payout_mismatch') < 0) return false;
      if (f === 'seedhash' && b.flags.indexOf('seed_hash_mismatch') < 0) return false;
      if (f === 'unrevealed' && b.status !== 'unrevealed') return false;
      if (q) {
        var hay = [b.id, b.game, b.nonce == null ? '' : b.nonce, b.outcome || '', b.recordedOutcome || '', b.clientSeed || '', b.serverSeedHash || '', b.status].join(' ').toLowerCase();
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    });
  }

  function statusBadge(b) {
    switch (b.status) {
      case 'verified': return '<span class="pfa-badge pfa-badge-ok">Verified</span>';
      case 'outcome_mismatch': return '<span class="pfa-badge pfa-badge-bad">' + (b.flags.indexOf('chain_break') >= 0 ? 'Hash chain break' : 'Outcome mismatch') + '</span>';
      case 'payout_mismatch': return '<span class="pfa-badge pfa-badge-bad">Payout mismatch</span>';
      case 'seed_hash_mismatch': return '<span class="pfa-badge pfa-badge-bad">Seed hash mismatch</span>';
      case 'unrevealed': return '<span class="pfa-badge pfa-badge-warn">Unrevealed seed</span>';
      case 'unsupported': return '<span class="pfa-badge pfa-badge-muted">Unsupported game</span>';
      default: return '<span class="pfa-badge pfa-badge-muted">' + esc(b.status) + '</span>';
    }
  }

  function renderLedger() {
    var r = state.result;
    if (!r) return;
    var list = filteredBets();
    var body = $('pfa-ledgerBody');
    var shown = list.slice(0, state.ledgerLimit);
    if (!list.length) {
      body.innerHTML = '<tr><td colspan="8" class="pfa-empty">No bets match this filter.</td></tr>';
    } else {
      body.innerHTML = shown.map(function (b) {
        var flagged = b.status !== 'verified';
        var rowCls = flagged ? (b.status === 'unrevealed' || b.status === 'unsupported' ? 'is-warn' : 'is-flagged') : '';
        var recOut = b.recordedOutcome == null ? '<span class="pfa-muted">—</span>' : esc(b.recordedOutcome);
        var compOut = b.outcome == null ? '<span class="pfa-muted">—</span>' : esc(b.outcome);
        var pay = (b.payout == null ? '—' : fmtAmt(b.payout)) + ' / ' + (b.expectedPayout == null ? '—' : fmtAmt(b.expectedPayout));
        return '<tr class="' + rowCls + '" data-i="' + b.i + '" tabindex="0">' +
          '<td class="pfa-num">' + (b.i + 1) + '</td>' +
          '<td><b>' + esc(GAME_LABEL(b.game)) + '</b></td>' +
          '<td class="pfa-num">' + (b.nonce == null ? '<span class="pfa-muted">—</span>' : fmtInt(b.nonce)) + '</td>' +
          '<td class="pfa-num">' + (b.amount == null ? '—' : fmtAmt(b.amount)) + '</td>' +
          '<td>' + recOut + '</td>' +
          '<td>' + compOut + '</td>' +
          '<td class="pfa-num">' + pay + '</td>' +
          '<td>' + statusBadge(b) + '</td>' +
          '</tr>';
      }).join('');
    }
    $('pfa-ledgerCount').textContent = fmtInt(list.length) + ' bet' + (list.length === 1 ? '' : 's') + ' match · showing ' + fmtInt(shown.length) + ' of ' + fmtInt(list.length) + ' · ' + fmtInt(r.bets.length) + ' total';
    $('pfa-ledgerMore').hidden = list.length <= state.ledgerLimit;
  }

  function setActivePill(filter) {
    var pills = $('pfa-filterPills').querySelectorAll('.pfa-pill');
    for (var i = 0; i < pills.length; i++) pills[i].classList.toggle('is-active', pills[i].getAttribute('data-filter') === filter);
  }

  /* ------------------------------------------------------- modals helpers */
  function showModal(id) {
    var el = $(id);
    if (!el) return;
    el.hidden = false;
    var btn = el.querySelector('.pfa-modal-close');
    if (btn) { try { btn.focus(); } catch (e) {} }
  }
  function hideModal(id) {
    var el = $(id);
    if (el) el.hidden = true;
  }
  function hideAllModals() {
    hideModal('pfa-betModal');
    hideModal('pfa-mapModal');
  }

  /* -------------------------------------------------------- forensic modal */
  function openBetModal(index) {
    var r = state.result;
    if (!r) return;
    var row = null;
    for (var i = 0; i < r.bets.length; i++) if (r.bets[i].i === index) { row = r.bets[i]; break; }
    if (!row) return;
    var pair = null;
    if (row.pairKey) {
      for (var p = 0; p < r.pairs.length; p++) if (r.pairs[p].key === row.pairKey) { pair = r.pairs[p]; break; }
    }
    var f;
    try { f = E.forensics(row, pair, { houseEdge: r.houseEdge }); }
    catch (err) {
      toast('Forensic trace failed: ' + err.message, true);
      return;
    }
    renderBetModal(row, f);
    showModal('pfa-betModal');
  }

  function kvRow(k, v, cls) {
    return '<dt>' + esc(k) + '</dt><dd' + (cls ? ' class="' + cls + '"' : '') + '>' + v + '</dd>';
  }

  function renderBetModal(row, f) {
    $('pfa-betModalTitle').textContent = GAME_LABEL(row.game) + ' bet ' + row.id + ' — forensic trace';
    var h = '';
    var flags = row.flags && row.flags.length ? row.flags.map(function (x) { return '<code>' + esc(x) + '</code>'; }).join(' ') : '<span class="pfa-muted">none</span>';
    h += '<div class="pfa-forensic-section" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between">' +
      '<div>' + statusBadge(row) + ' <span class="pfa-muted" style="margin-left:6px">flags: ' + flags + '</span></div>' +
      '<div class="pfa-muted">row #' + (row.i + 1) + ' · ' + esc(GAME_LABEL(row.game)) + ' · nonce ' + (row.nonce == null ? '—' : fmtInt(row.nonce)) + '</div></div>';

    if (f.note) {
      h += '<div class="pfa-forensic-section"><div class="pfa-note">' + esc(f.note) + '</div></div>';
    }

    h += '<div class="pfa-forensic-section"><h4>Inputs &amp; seed commitment</h4><dl class="pfa-kv">';
    if (f.inputs.serverSeed != null) h += kvRow('serverSeed', '<span class="pfa-mono">' + esc(f.inputs.serverSeed) + '</span>');
    else h += kvRow('serverSeed', '<span class="pfa-muted">not revealed</span>');
    if (f.commitment) {
      h += kvRow('serverSeedHash (recorded)', '<span class="pfa-mono">' + esc(f.commitment.recorded || '—') + '</span>');
      h += kvRow('SHA-256(serverSeed)', '<span class="pfa-mono">' + esc(f.commitment.computed) + '</span> ' + (f.commitment.ok === true ? '<span class="pfa-ok">✓ match</span>' : f.commitment.ok === false ? '<span class="pfa-bad">✗ mismatch</span>' : '<span class="pfa-muted">not checked</span>'), f.commitment.ok === false ? 'pfa-bad' : '');
    }
    h += kvRow('clientSeed', '<span class="pfa-mono">' + esc(f.inputs.clientSeed == null ? '—' : f.inputs.clientSeed) + '</span>');
    h += kvRow('nonce', f.inputs.nonce == null ? '—' : fmtInt(f.inputs.nonce));
    if (f.inputs.amount != null) h += kvRow('amount', fmtAmt(f.inputs.amount));
    if (row.params && Object.keys(row.params).length) {
      var ptxt = Object.keys(row.params).sort().map(function (k) {
        var v = row.params[k];
        return k + '=' + (typeof v === 'object' ? JSON.stringify(v) : String(v));
      }).join(' · ');
      h += kvRow('game params', '<span class="pfa-mono" style="font-size:11px">' + esc(ptxt.length > 520 ? ptxt.slice(0, 520) + '…' : ptxt) + '</span>');
    }
    h += '</dl></div>';

    if (f.hashChain) {
      h += '<div class="pfa-forensic-section"><h4>Crash hash chain</h4><dl class="pfa-kv">' +
        kvRow('round hash', '<span class="pfa-mono">' + esc(f.hashChain.hash) + '</span>') +
        kvRow('prevHash (older)', f.hashChain.prevHash ? '<span class="pfa-mono">' + esc(f.hashChain.prevHash) + '</span>' : '<span class="pfa-muted">—</span>') +
        kvRow('SHA-256(prevHash)', f.hashChain.prevHash ? '<span class="pfa-mono">' + esc(f.hashChain.prevSha256) + '</span> ' + (f.hashChain.prevOk ? '<span class="pfa-ok">✓ equals round hash</span>' : '<span class="pfa-bad">✗ chain break</span>') : '<span class="pfa-muted">no prevHash on row</span>', f.hashChain.prevOk === false ? 'pfa-bad' : '') +
        kvRow('salt', '<span class="pfa-mono">' + esc(f.hashChain.salt) + '</span>') +
        kvRow('HMAC hex', '<span class="pfa-hex">' + esc(f.hashChain.hmacHex) + '</span>') +
        '</dl></div>';
    }

    if (f.hmacBlocks && f.hmacBlocks.length) {
      h += '<div class="pfa-forensic-section"><h4>HMAC-SHA256 blocks (key = serverSeed)</h4><div class="pfa-table-wrap"><table class="pfa-forensic-table"><thead><tr><th>cursor</th><th>message</th><th>32 raw bytes (hex)</th></tr></thead><tbody>';
      f.hmacBlocks.forEach(function (b) {
        h += '<tr><td>' + b.cursor + '</td><td class="pfa-mono">' + esc(b.message) + '</td><td><span class="pfa-hex">' + esc(b.hex) + '</span></td></tr>';
      });
      h += '</tbody></table></div></div>';
    }

    if (f.floats && f.floats.length) {
      h += '<div class="pfa-forensic-section"><h4>Byte-to-float conversion</h4><div class="pfa-table-wrap"><table class="pfa-forensic-table"><thead><tr><th>#</th><th>cursor</th><th>bytes b0 b1 b2 b3</th><th>math</th><th>float</th></tr></thead><tbody>';
      f.floats.forEach(function (fl, idx) {
        var bytes = fl.bytes.join(' ');
        var math = fl.bytes[0] + '/256 + ' + fl.bytes[1] + '/256² + ' + fl.bytes[2] + '/256³ + ' + fl.bytes[3] + '/256⁴';
        h += '<tr><td>' + idx + '</td><td>' + fl.cursor + '</td><td class="pfa-mono">' + esc(bytes) + '</td><td class="pfa-mono" style="font-size:10.5px">' + esc(math) + '</td><td class="pfa-mono"><b>' + fl.value.toFixed(10) + '</b></td></tr>';
      });
      h += '</tbody></table></div></div>';
    }

    if (f.steps && f.steps.length) {
      h += '<div class="pfa-forensic-section"><h4>Step-by-step conversion</h4><ol class="pfa-steps">' + f.steps.map(function (s) { return '<li>' + esc(s) + '</li>'; }).join('') + '</ol></div>';
    }

    var badExpected = row.status === 'outcome_mismatch' || row.status === 'seed_hash_mismatch' || row.status === 'payout_mismatch';
    h += '<div class="pfa-forensic-section"><h4>Expected vs recorded</h4><div class="pfa-compare">' +
      '<div class="pfa-compare-card ' + (row.status === 'verified' ? 'is-ok' : '') + '"><b>Computed from seeds</b>' +
      'Outcome: <span class="pfa-mono">' + esc(f.expected.outcomeLabel == null ? '—' : f.expected.outcomeLabel) + '</span><br>' +
      'Multiplier: <span class="pfa-mono">' + (f.expected.multiplier == null ? '—' : fmtNum(f.expected.multiplier, 6) + 'x') + '</span><br>' +
      'Payout: <span class="pfa-mono">' + (f.expected.payout == null ? '—' : fmtAmt(f.expected.payout)) + '</span></div>' +
      '<div class="pfa-compare-card ' + (badExpected ? 'is-bad' : '') + '"><b>Recorded in archive</b>' +
      'Outcome: <span class="pfa-mono">' + esc(f.recorded.outcomeLabel == null ? '—' : f.recorded.outcomeLabel) + '</span><br>' +
      'Multiplier: <span class="pfa-mono">' + (f.inputs.recordedMultiplier == null ? '—' : fmtNum(f.inputs.recordedMultiplier, 6) + 'x') + '</span><br>' +
      'Payout: <span class="pfa-mono">' + (f.recorded.payout == null ? '—' : fmtAmt(f.recorded.payout)) + '</span></div>' +
      '</div>';
    if (row.expectedPayout != null && row.payout != null) {
      h += '<p class="pfa-muted" style="margin-top:8px">Payout delta (recorded − expected): <b style="color:' + (Math.abs(row.payoutDelta) > 1e-6 ? 'var(--pfa-bad)' : 'var(--pfa-accent)') + '">' + (row.payoutDelta > 0 ? '+' : '') + fmtAmt(row.payoutDelta) + '</b> · tolerance 1e-6 · payout audit ' + (row.status === 'outcome_mismatch' || row.status === 'seed_hash_mismatch' ? 'skipped (outcome/commitment failed first)' : 'applied') + '.</p>';
    }
    h += '</div>';

    $('pfa-betModalBody').innerHTML = h;
  }

  /* -------------------------------------------------------- column mapper */
  var MAP_ROLES = [
    ['game', 'Game name', ['game', 'gamename', 'game_name', 'type']],
    ['serverSeed', 'Server seed', ['server_seed', 'serverseed', 'seed']],
    ['serverSeedHash', 'Server seed hash', ['server_seed_hash', 'server_seed_hashed', 'serverseedhashed', 'server_hash']],
    ['clientSeed', 'Client seed', ['client_seed', 'clientseed']],
    ['nonce', 'Nonce', ['nonce', 'bet_nonce', 'round']],
    ['amount', 'Amount', ['amount', 'bet', 'wager', 'stake']],
    ['payout', 'Payout', ['payout', 'win', 'returned']],
    ['payoutMultiplier', 'Payout multiplier', ['payout_multiplier', 'multiplier']],
    ['state', 'State / result (JSON or value)', ['state', 'result', 'outcome', 'data']],
    ['hash', 'Crash round hash', ['hash', 'round_hash', 'game_hash']],
    ['prevHash', 'Crash prev hash', ['prev_hash', 'prevhash', 'previous_hash']],
    ['salt', 'Crash salt', ['salt', 'game_salt']]
  ];

  function openMapModal(req) {
    state.mapReq = req;
    var cols = req.columns || [];
    var h = '<p style="font-size:13px;color:#b8c6d6;margin:0 0 4px">' + esc(req.file) + ' · ' + fmtInt(req.rowCount) + ' rows · columns: <span class="pfa-mono">' + esc(cols.join(', ')) + '</span></p>';
    h += '<p style="font-size:12.5px;color:#90a3b8;margin:0">Could not auto-detect this export. Map the fields you recognize — only game + seeds/nonce (or crash hash) are required. Game state can be a JSON column or flat columns such as roll, threshold, rows, risk, mines, gems, picks, drawn, segments, segment, target_multiplier, crash_point, prev_hash, salt.</p>';
    h += '<div class="pfa-map-grid">';
    MAP_ROLES.forEach(function (role) {
      var id = 'pfa-map-' + role[0];
      var guess = '';
      var aliases = role[2];
      for (var i = 0; i < cols.length && !guess; i++) {
        var nk = cols[i].toLowerCase().replace(/[^a-z0-9]/g, '');
        for (var a = 0; a < aliases.length; a++) {
          if (nk === aliases[a].replace(/[^a-z0-9]/g, '')) { guess = cols[i]; break; }
        }
      }
      h += '<div class="pfa-map-field"><label for="' + id + '">' + esc(role[1]) + '</label><select id="' + id + '"><option value="">— not mapped —</option>' +
        cols.map(function (c) { return '<option value="' + esc(c) + '"' + (c === guess ? ' selected' : '') + '>' + esc(c) + '</option>'; }).join('') +
        '</select></div>';
    });
    h += '</div>';
    if (req.sampleRows && req.sampleRows.length) {
      h += '<div class="pfa-map-sample">' + esc(req.sampleRows.map(function (r, i) { return 'row ' + (i + 1) + ': ' + JSON.stringify(r); }).join('\n')) + '</div>';
    }
    h += '<div class="pfa-map-actions"><button type="button" class="pfa-primary" id="pfa-mapApply">Apply mapping &amp; audit</button><button type="button" id="pfa-mapSkip">Cancel</button></div>';
    $('pfa-mapBody').innerHTML = h;
    showModal('pfa-mapModal');
  }

  function applyMapping() {
    if (!state.mapReq || !state.rawFiles) { hideModal('pfa-mapModal'); return; }
    var mapping = {};
    MAP_ROLES.forEach(function (role) {
      var el = $('pfa-map-' + role[0]);
      if (el && el.value) mapping[role[0]] = el.value;
    });
    if (!mapping.game && !mapping.hash) {
      toast('Map at least the game column (or the crash hash column).', true);
      return;
    }
    if (!mapping.hash && (!mapping.nonce || (!mapping.serverSeed && !mapping.serverSeedHash))) {
      toast('Map nonce and server seed (or server seed hash) to verify bets.', true);
      return;
    }
    hideModal('pfa-mapModal');
    runImport(state.rawFiles, mapping);
  }

  /* ------------------------------------------------------------- exports */
  function csvCell(v) {
    if (v == null) return '';
    var s = String(v);
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }
  function betsCsv(rows) {
    var header = ['index', 'id', 'game', 'nonce', 'client_seed', 'server_seed_hash', 'amount', 'recorded_payout', 'expected_payout', 'payout_delta', 'status', 'flags', 'recorded_outcome', 'computed_outcome', 'float', 'source'];
    var lines = [header.join(',')];
    rows.forEach(function (b) {
      lines.push([
        b.i + 1, b.id, b.game, b.nonce == null ? '' : b.nonce, b.clientSeed, b.serverSeedHash,
        b.amount == null ? '' : b.amount, b.payout == null ? '' : b.payout,
        b.expectedPayout == null ? '' : b.expectedPayout, b.payoutDelta || 0,
        b.status, (b.flags || []).join('|'), b.recordedOutcome == null ? '' : b.recordedOutcome,
        b.outcome == null ? '' : b.outcome, b.float == null ? '' : b.float, b.source
      ].map(csvCell).join(','));
    });
    return '\ufeff' + lines.join('\r\n') + '\r\n';
  }

  function certificate() {
    var r = state.result, s = r.summary, st = r.stats;
    function r4(x) { return x == null ? null : Math.round(x * 1e4) / 1e4; }
    return {
      schema: 'pfa-audit-certificate/1.0',
      tool: { name: 'Provably Fair Archive Auditor', version: r.version, protocol: r.protocol, mappingId: r.protocol, houseEdge: r.houseEdge },
      generatedAt: new Date().toISOString(),
      auditElapsedMs: r.elapsedMs,
      archive: {
        files: (r.files || []).map(function (f) { return { name: f.name, bytes: f.bytes, sha256: f.sha256, format: f.format, bets: f.bets, skippedRows: f.skippedRows }; }),
        duplicatesSkipped: r.importStats ? r.importStats.duplicatesSkipped : 0,
        totalBets: s.totalBets
      },
      verdict: s.verdict,
      summary: {
        totalBets: s.totalBets, verifiedBets: s.verified, verifiedPct: r4(s.verifiedPct * 100),
        mismatches: s.mismatches, anomalies: s.anomalies,
        seedPairs: s.seedPairCount, seedPairsVerified: s.seedPairsVerified,
        crashChains: s.chainCount, crashChainsContinuous: s.chainsOk,
        wagered: r4(s.wagered), returned: r4(s.returned), expectedReturn: r4(s.expectedReturn),
        actualRtp: r4(s.actualRtp), expectedRtp: r4(s.expectedRtp),
        net: r4(s.net), payoutDelta: r4(s.payoutDelta), shortfall: r4(s.shortfall), overpay: r4(s.overpay),
        zScore: r4(s.zScore), varianceP: s.varianceP, rtpVerdict: s.rtpVerdict
      },
      statistics: {
        chiSquare10: { statistic: r4(st.chi10.statistic), df: st.chi10.df, p: st.chi10.p, bins: 10 },
        chiSquare20: { statistic: r4(st.chi20.statistic), df: st.chi20.df, p: st.chi20.p, bins: 20 },
        kolmogorovSmirnov: { d: r4(st.ks.d), p: st.ks.p, n: st.ks.n },
        runs: { runs: st.runs.runs, n1: st.runs.n1, n2: st.runs.n2, z: r4(st.runs.z), p: st.runs.p },
        autocorrelationLag1: { r: r4(st.autocorr.r), t: r4(st.autocorr.t), df: st.autocorr.df, p: st.autocorr.p },
        sample: { n: st.n, mean: r4(st.mean), sd: r4(st.sd), min: r4(st.min), max: r4(st.max) }
      },
      seedPairs: r.pairs.map(function (p) {
        return {
          serverSeedHash: p.serverSeedHash, clientSeed: p.clientSeed,
          commitment: p.commitment, commitmentVerified: p.commitment === 'verified',
          bets: p.bets, verifiedBets: p.verified,
          nonceMin: p.nonce.min, nonceMax: p.nonce.max, distinctNonces: p.nonce.distinct,
          duplicateNonces: p.nonce.duplicates, missingNonces: p.nonce.missing,
          gaps: p.nonce.gaps, outOfOrder: p.nonce.outOfOrder,
          outcomeMismatches: p.outcomeMismatches, payoutMismatches: p.payoutMismatches,
          seedHashMismatches: p.seedHashMismatches, unrevealedBets: p.unrevealed,
          status: p.verifiedPair ? 'verified' : ((p.commitment === 'mismatch' || p.conflict) ? 'commitment_mismatch' : (p.unrevealed > 0 ? 'unrevealed' : 'flagged'))
        };
      }),
      crashChains: r.chains.map(function (c) {
        return { chainId: c.id, salt: c.salt, rounds: c.rounds, continuityBreaks: c.continuityBreaks, chainOk: c.chainOk, outcomeMismatches: c.outcomeMismatches, payoutMismatches: c.payoutMismatches };
      }),
      games: r.games.map(function (g) {
        return { game: g.game, bets: g.count, verified: g.verified, flagged: g.count - g.verified, wagered: r4(g.wagered), returned: r4(g.returned), actualRtp: r4(g.rtp), theoreticalRtp: r4(g.expectedRtp), delta: r4(g.delta) };
      }),
      flaggedBets: r.bets.filter(function (b) { return b.status !== 'verified'; }).map(function (b) {
        return {
          index: b.i + 1, id: b.id, game: b.game, nonce: b.nonce,
          clientSeed: b.clientSeed, serverSeedHash: b.serverSeedHash,
          amount: b.amount, recordedPayout: b.payout, expectedPayout: b.expectedPayout, payoutDelta: b.payoutDelta,
          recordedOutcome: b.recordedOutcome, computedOutcome: b.outcome,
          status: b.status, flags: b.flags
        };
      }),
      notes: [
        'Raw server seeds are excluded from this certificate by design; serverSeedHash and clientSeed identify each epoch.',
        'A verified outcome proves the result follows from the revealed seeds, nonce and game parameters. The commitment check proves SHA-256(serverSeed) equals the hash published before play.',
        'Statistical p-values are evidence, not proof: a fair RNG can fail a 5% test by chance and multiple tests multiply false positives.',
        'Payout audit compares recorded payout with round8(amount × recomputed multiplier) at a 1e-6 tolerance for outcome-verified bets only.'
      ]
    };
  }

  function download(name, text, mime) {
    try {
      var blob = new Blob([text], { type: mime || 'text/plain;charset=utf-8' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = name;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { try { URL.revokeObjectURL(url); } catch (e) {} }, 2000);
      toast('Downloaded ' + name);
    } catch (err) {
      toast('Download failed: ' + err.message, true);
    }
  }

  function exportCertificate() {
    if (!state.result) { toast('Audit an archive first.', true); return; }
    download('provably-fair-audit-certificate.json', JSON.stringify(certificate(), null, 2), 'application/json');
  }
  function exportCsv(anomaliesOnly) {
    if (!state.result) { toast('Audit an archive first.', true); return; }
    var rows = anomaliesOnly ? state.result.bets.filter(function (b) { return b.status !== 'verified'; }) : state.result.bets;
    if (anomaliesOnly && !rows.length) { toast('No anomalies to export — the archive is clean.'); }
    download(anomaliesOnly ? 'provably-fair-anomalies.csv' : 'provably-fair-verification.csv', betsCsv(rows), 'text/csv;charset=utf-8');
  }

  /* ---------------------------------------------------------- print report */
  function statusText(b) {
    switch (b.status) {
      case 'verified': return 'Verified';
      case 'outcome_mismatch': return b.flags.indexOf('chain_break') >= 0 ? 'Hash chain break' : 'Outcome mismatch';
      case 'payout_mismatch': return 'Payout mismatch';
      case 'seed_hash_mismatch': return 'Seed hash mismatch';
      case 'unrevealed': return 'Unrevealed seed';
      case 'unsupported': return 'Unsupported game';
      default: return b.status;
    }
  }

  function psTable(headers, rows) {
    return '<table class="pfa-ps-table"><thead><tr>' + headers.map(function (h) { return '<th>' + esc(h) + '</th>'; }).join('') + '</tr></thead><tbody>' +
      rows.map(function (r) { return '<tr>' + r.map(function (c) { return '<td>' + esc(c == null ? '' : c) + '</td>'; }).join('') + '</tr>'; }).join('') +
      '</tbody></table>';
  }

  function buildPrintSheet() {
    var r = state.result, el = $('pfa-printSheet');
    if (!r) { el.innerHTML = ''; return; }
    var s = r.summary, st = r.stats;
    var verdictTxt = s.verdict === 'verified' ? 'CRYPTOGRAPHICALLY VERIFIED' : (s.verdict === 'partial' ? 'PARTIAL — UNREVEALED SEEDS' : 'ANOMALIES DETECTED');
    var h = '<div class="pfa-ps-head"><h1>Provably Fair Forensic Audit Report</h1>' +
      '<p>Generated locally on ' + esc(new Date().toISOString().replace('T', ' ').slice(0, 19)) + ' UTC · auditor v' + esc(r.version) + ' · mapping ' + esc(r.protocol) + ' · house edge ' + (r.houseEdge * 100).toFixed(2) + '% · 0 bytes uploaded</p></div>';
    h += '<div class="pfa-ps-verdict"><b>' + esc(verdictTxt) + '</b><span>' + esc(fmtInt(s.totalBets)) + ' bets audited · ' + esc(fmtInt(s.verified)) + ' verified (' + esc(fmtPct(s.verifiedPct, 2)) + ') · ' + esc(fmtInt(s.mismatches)) + ' mismatches · ' + esc(fmtInt(s.anomalies.unrevealed)) + ' unrevealed · ' + esc(fmtInt(s.anomalies.unsupported)) + ' unsupported</span></div>';

    h += '<h2>1. Archive files</h2>' + psTable(['File', 'Format', 'Bets', 'Bytes', 'SHA-256'], (r.files || []).map(function (f) {
      return [f.name, f.format, fmtInt(f.bets), fmtInt(f.bytes), f.sha256 || '—'];
    }));

    h += '<h2>2. Key results</h2>' + psTable(['KPI', 'Value'], [
      ['Actual RTP vs expected RTP', (s.actualRtp == null ? '—' : fmtPct(s.actualRtp, 2)) + ' vs ' + (s.expectedRtp == null ? '—' : fmtPct(s.expectedRtp, 2))],
      ['Wagered / returned / expected', fmtAmt(s.wagered) + ' / ' + fmtAmt(s.returned) + ' / ' + fmtAmt(s.expectedReturn)],
      ['Net profit', signed(s.net)],
      ['RTP variance Z-score / p-value', fmtNum(s.zScore, 2) + ' / ' + fmtP(s.varianceP) + ' (' + s.rtpVerdict + ')'],
      ['Payout delta (shortfall / overpay)', signed(s.payoutDelta) + ' (' + fmtAmt(s.shortfall) + ' / ' + fmtAmt(s.overpay) + ' on ' + s.payoutFlagged + ' bets)'],
      ['Seed pairs verified', s.seedPairsVerified + ' / ' + s.seedPairCount + ' (broken ' + s.seedPairsBroken + ', unrevealed ' + s.seedPairsUnrevealed + ')'],
      ['Crash chains continuous', s.chainsOk + ' / ' + s.chainCount]
    ]);

    h += '<h2>3. RNG statistical tests</h2>' + psTable(['Test', 'Statistic', 'p-value'], [
      ['Chi-square uniformity, 10 bins (df ' + st.chi10.df + ')', 'χ² = ' + fmtNum(st.chi10.statistic, 3), fmtP(st.chi10.p)],
      ['Chi-square uniformity, 20 bins (df ' + st.chi20.df + ')', 'χ² = ' + fmtNum(st.chi20.statistic, 3), fmtP(st.chi20.p)],
      ['Kolmogorov-Smirnov', 'D = ' + fmtNum(st.ks.d, 5) + ' (n ' + fmtInt(st.ks.n) + ')', fmtP(st.ks.p)],
      ['Wald-Wolfowitz runs', 'z = ' + fmtNum(st.runs.z, 3) + ' · ' + fmtInt(st.runs.runs) + ' runs', fmtP(st.runs.p)],
      ['Lag-1 autocorrelation', 'r = ' + fmtNum(st.autocorr.r, 5) + ' · t = ' + fmtNum(st.autocorr.t, 3), fmtP(st.autocorr.p)],
      ['RTP variance Z-score', 'Z = ' + fmtNum(s.zScore, 3), fmtP(s.varianceP)]
    ]);

    h += '<h2>4. Seed pairs &amp; nonce continuity</h2>' + psTable(['Server seed hash (short)', 'Client seed (short)', 'Commitment', 'Nonce range', 'Bets', 'Missing', 'Mismatches', 'Status'], r.pairs.map(function (p) {
      return [shortHash(p.serverSeedHash || '—', 20), shortHash(p.clientSeed || '—', 16), p.commitment, p.nonce.min == null ? '—' : p.nonce.min + '–' + p.nonce.max, fmtInt(p.bets), fmtInt(p.nonce.missing), p.outcomeMismatches + p.payoutMismatches + p.seedHashMismatches, p.verifiedPair ? 'verified' : ((p.commitment === 'mismatch' || p.conflict) ? 'commitment failed' : (p.unrevealed > 0 ? 'unrevealed' : 'flagged'))];
    }));
    h += '<p class="pfa-ps-note">Seed hashes and client seeds are truncated for print; the full values and every bet are in the audit certificate JSON and verification CSV.</p>';
    if (r.chains.length) {
      h += psTable(['Crash chain', 'Salt', 'Rounds', 'Breaks', 'Mismatches', 'Status'], r.chains.map(function (c) {
        return [c.id, c.salt, fmtInt(c.rounds), c.continuityBreaks, c.outcomeMismatches + c.payoutMismatches, c.chainOk ? 'continuous' : 'break'];
      }));
    }

    h += '<h2>5. Per-game breakdown</h2>' + psTable(['Game', 'Bets', 'Verified', 'Flagged', 'Wagered', 'Returned', 'Actual RTP', 'Theoretical RTP', 'Delta'], r.games.map(function (g) {
      return [GAME_LABEL(g.game), fmtInt(g.count), fmtInt(g.verified), fmtInt(g.count - g.verified), fmtAmt(g.wagered), fmtAmt(g.returned), g.rtp == null ? '—' : fmtPct(g.rtp, 2), g.expectedRtp == null ? '—' : fmtPct(g.expectedRtp, 2), signed(g.delta)];
    }));

    var flagged = r.bets.filter(function (b) { return b.status !== 'verified'; });
    h += '<h2>6. Flagged bets (' + fmtInt(flagged.length) + ')</h2>';
    if (flagged.length) {
      h += psTable(['#', 'Game', 'Nonce', 'Amount', 'Recorded', 'Computed', 'Payout rec/exp', 'Status', 'Flags'], flagged.slice(0, 80).map(function (b) {
        return [b.i + 1, GAME_LABEL(b.game), b.nonce == null ? '—' : b.nonce, b.amount == null ? '—' : fmtAmt(b.amount), b.recordedOutcome || '—', b.outcome || '—', (b.payout == null ? '—' : fmtAmt(b.payout)) + ' / ' + (b.expectedPayout == null ? '—' : fmtAmt(b.expectedPayout)), statusText(b), (b.flags || []).join(', ')];
      }));
      if (flagged.length > 80) h += '<p class="pfa-ps-note">Showing first 80 of ' + fmtInt(flagged.length) + ' flagged bets; export the anomalies CSV for the full list.</p>';
    } else {
      h += '<p class="pfa-ps-note">No flagged bets: every supported bet with a revealed seed recomputed to its recorded outcome and payout.</p>';
    }

    h += '<p class="pfa-ps-foot">Method: SHA-256(serverSeed) commitment check; HMAC-SHA256(serverSeed, "clientSeed:nonce:cursor") → 4-byte floats → game outcome mapping; payout recomputed from published multiplier tables (1e-6 tolerance); chi-square, Kolmogorov-Smirnov, runs, autocorrelation and RTP variance Z-score on recomputed floats. Raw server seeds are not printed in this report — only seed hashes and client seeds. Statistical significance is evidence, not proof of misconduct. Verify at cryptogambling.best/tools/provably-fair-archive-auditor/.</p>';
    el.innerHTML = h;
  }

  function printReport() {
    if (!state.result) { toast('Audit an archive first.', true); return; }
    buildPrintSheet();
    setTimeout(function () { try { window.print(); } catch (e) { toast('Print unavailable in this browser', true); } }, 60);
  }

  /* ------------------------------------------------------------- scanner */
  function fieldHtml(id, label, type, value, extra) {
    return '<div class="pfa-field"><label for="' + id + '">' + esc(label) + '</label><input class="pfa-input" type="' + type + '" id="' + id + '" value="' + esc(value) + '"' + (extra || '') + '></div>';
  }
  function selectHtml(id, label, options, value) {
    return '<div class="pfa-field"><label for="' + id + '">' + esc(label) + '</label><select class="pfa-select" id="' + id + '">' +
      options.map(function (o) { return '<option value="' + esc(o[0]) + '"' + (o[0] === value ? ' selected' : '') + '>' + esc(o[1]) + '</option>'; }).join('') + '</select></div>';
  }

  function renderScanParams() {
    var g = $('pfa-scanGame').value;
    var h = '';
    if (g === 'dice') {
      h += fieldHtml('pfa-scanThreshold', 'Threshold (0–100, step 0.01)', 'number', '49.5', ' step="0.01" min="0.01" max="99.99"');
      h += selectHtml('pfa-scanOver', 'Direction', [['true', 'Roll over'], ['false', 'Roll under']], 'true');
    } else if (g === 'limbo') {
      h += fieldHtml('pfa-scanTarget', 'Target multiplier', 'number', '2', ' step="0.01" min="1.01"');
    } else if (g === 'plinko') {
      h += selectHtml('pfa-scanRows', 'Rows', [['8', '8'], ['9', '9'], ['10', '10'], ['11', '11'], ['12', '12'], ['13', '13'], ['14', '14'], ['15', '15'], ['16', '16']], '12');
      h += selectHtml('pfa-scanRisk', 'Risk', [['low', 'Low'], ['medium', 'Medium'], ['high', 'High']], 'medium');
    } else if (g === 'mines') {
      h += fieldHtml('pfa-scanMines', 'Mines (1–24)', 'number', '3', ' min="1" max="24" step="1"');
      h += fieldHtml('pfa-scanGems', 'Gems to reveal (1–24)', 'number', '3', ' min="1" max="24" step="1"');
    } else if (g === 'keno') {
      h += selectHtml('pfa-scanRisk', 'Risk', [['classic', 'Classic'], ['low', 'Low'], ['medium', 'Medium'], ['high', 'High']], 'medium');
      h += '<div class="pfa-field"><label>Picks</label><input class="pfa-input" type="text" value="1–10 (fixed demo picks)" disabled></div>';
    } else if (g === 'wheel') {
      h += selectHtml('pfa-scanSegments', 'Segments', [['10', '10'], ['20', '20'], ['30', '30'], ['40', '40'], ['50', '50']], '20');
      h += selectHtml('pfa-scanRisk', 'Risk', [['low', 'Low'], ['medium', 'Medium'], ['high', 'High']], 'medium');
    }
    $('pfa-scanParams').innerHTML = h;
  }

  function buildScanParams() {
    var g = $('pfa-scanGame').value;
    var p = {};
    if (g === 'dice') {
      p.threshold = Number($('pfa-scanThreshold').value);
      p.over = $('pfa-scanOver').value === 'true';
    } else if (g === 'limbo') {
      p.targetMultiplier = Number($('pfa-scanTarget').value);
    } else if (g === 'plinko') {
      p.rows = Number($('pfa-scanRows').value);
      p.risk = $('pfa-scanRisk').value;
    } else if (g === 'mines') {
      p.mines = Number($('pfa-scanMines').value);
      p.gems = Number($('pfa-scanGems').value);
    } else if (g === 'keno') {
      p.risk = $('pfa-scanRisk').value;
    } else if (g === 'wheel') {
      p.segments = Number($('pfa-scanSegments').value);
      p.risk = $('pfa-scanRisk').value;
    }
    return p;
  }

  function runScan(ev) {
    if (ev) ev.preventDefault();
    var params = {
      serverSeed: $('pfa-scanSeed').value.trim(),
      serverSeedHash: $('pfa-scanHash').value.trim(),
      clientSeed: $('pfa-scanClient').value,
      startNonce: Number($('pfa-scanStart').value),
      endNonce: Number($('pfa-scanEnd').value),
      game: $('pfa-scanGame').value,
      params: buildScanParams()
    };
    if (!params.serverSeed) { $('pfa-scanStatus').textContent = 'Paste a revealed server seed first.'; toast('Server seed is required.', true); return; }
    var count = params.endNonce - params.startNonce + 1;
    if (!isFinite(count) || count < 1) { $('pfa-scanStatus').textContent = 'End nonce must be >= start nonce.'; return; }
    if (count > 100000) { $('pfa-scanStatus').textContent = 'Range is ' + fmtInt(count) + ' nonces — the limit is 100,000 per scan.'; return; }
    var btn = $('pfa-scanRun');
    btn.disabled = true;
    $('pfa-scanStatus').textContent = 'Scanning ' + fmtInt(count) + ' nonces locally…';
    workerCall({ type: 'scan', params: params }).then(function (res) {
      btn.disabled = false;
      state.scanResult = res;
      renderScanResult(res);
      $('pfa-scanStatus').textContent = 'Scanned ' + fmtInt(res.count) + ' nonces in ' + fmtInt(res.elapsedMs) + ' ms · 0 bytes uploaded.';
    }).catch(function (err) {
      btn.disabled = false;
      $('pfa-scanStatus').textContent = 'Scan failed: ' + err.message;
      toast('Scan failed: ' + err.message, true);
    });
  }

  function renderScanResult(res) {
    var v = $('pfa-scanVerdict');
    var stateName = res.commitment === 'mismatch' ? 'anomalies' : (res.commitment === 'verified' ? 'verified' : 'partial');
    if (res.outcomes.distChi && res.outcomes.distChi.p < 0.01) stateName = 'anomalies';
    v.setAttribute('data-state', stateName);
    v.querySelector('.pfa-verdict-icon').textContent = stateName === 'verified' ? '✓' : stateName === 'partial' ? '◐' : '!';
    v.querySelector('h2').textContent = res.commitment === 'mismatch' ? 'SEED HASH MISMATCH' : (stateName === 'anomalies' ? 'DISTRIBUTION ANOMALY' : (res.commitment === 'verified' ? 'SEED COMMITMENT VERIFIED' : 'RANGE SCANNED — NO HASH PROVIDED'));
    v.querySelector('p').textContent = fmtInt(res.count) + ' nonces scanned on ' + res.label + ' · nonce ' + fmtInt(res.startNonce) + '–' + fmtInt(res.endNonce) + ' · ' + (res.commitment === 'mismatch' ? 'SHA-256(serverSeed) does not match serverSeedHash.' : (res.commitment === 'verified' ? 'SHA-256(serverSeed) equals the supplied serverSeedHash.' : 'Add a serverSeedHash to check the commitment.'));

    var st = res.stats, o = res.outcomes;
    var kpis = [
      ['Commitment', res.commitment === 'verified' ? 'Verified ✓' : res.commitment === 'mismatch' ? 'Mismatch ✗' : 'Unchecked', res.commitment === 'verified' ? 'SHA-256 matches' : res.commitment === 'mismatch' ? 'hash differs' : 'no serverSeedHash', res.commitment === 'verified' ? 'is-good' : res.commitment === 'mismatch' ? 'is-bad' : 'is-warn'],
      ['Chi-square p (20 bins)', 'p = ' + fmtP(st.chi20.p), 'χ² ' + fmtNum(st.chi20.statistic, 2) + ' · df ' + st.chi20.df, st.chi20.p < 0.01 ? 'is-bad' : (st.chi20.p < 0.05 ? 'is-warn' : 'is-good')],
      ['KS test p', 'p = ' + fmtP(st.ks.p), 'D ' + fmtNum(st.ks.d, 4), st.ks.p < 0.01 ? 'is-bad' : (st.ks.p < 0.05 ? 'is-warn' : 'is-good')],
      ['Runs test p', 'p = ' + fmtP(st.runs.p), 'z ' + fmtNum(st.runs.z, 2), st.runs.p < 0.01 ? 'is-bad' : (st.runs.p < 0.05 ? 'is-warn' : 'is-good')],
      ['Outcome distribution p', o.distChi ? 'p = ' + fmtP(o.distChi.p) : '—', o.distChi ? 'χ² ' + fmtNum(o.distChi.statistic, 2) + ' · df ' + o.distChi.df : 'no theoretical model', o.distChi ? (o.distChi.p < 0.01 ? 'is-bad' : (o.distChi.p < 0.05 ? 'is-warn' : 'is-good')) : ''],
      ['Observed vs theoretical RTP', (o.observedRtp == null ? '—' : fmtPct(o.observedRtp, 2)) + ' vs ' + (o.theoreticalRtp == null ? '—' : fmtPct(o.theoreticalRtp, 2)), o.note || 'mean multiplier over ' + fmtInt(res.count) + ' rounds', '']
    ];
    $('pfa-scanKpis').innerHTML = kpis.map(function (k) {
      return '<div class="pfa-kpi ' + k[3] + '"><span class="pfa-kpi-label">' + esc(k[0]) + '</span><b>' + esc(k[1]) + '</b><span class="pfa-kpi-sub">' + esc(k[2]) + '</span></div>';
    }).join('');

    $('pfa-scanHist').innerHTML = svgHistogram(res.hist, 'Float distribution for scanned nonce range');

    $('pfa-scanDistBody').innerHTML = o.distribution.map(function (d) {
      return '<tr><td class="pfa-mono">' + esc(d.label) + '</td><td class="pfa-num">' + fmtInt(d.count) + '</td><td class="pfa-num">' + fmtPct(d.pct, 2) + '</td><td class="pfa-num">' + (d.expectedPct == null ? '—' : fmtPct(d.expectedPct, 2)) + '</td></tr>';
    }).join('');

    $('pfa-scanSampleBody').innerHTML = res.sample.map(function (s) {
      return '<tr><td class="pfa-num">' + fmtInt(s.nonce) + '</td><td class="pfa-mono">' + (s.float == null ? '—' : s.float.toFixed(8)) + '</td><td>' + esc(s.outcome) + '</td><td class="pfa-num">' + (s.multiplier == null ? '—' : fmtNum(s.multiplier, 4) + 'x') + '</td></tr>';
    }).join('');

    $('pfa-scanStats').textContent = 'n ' + fmtInt(st.n) + ' · mean ' + fmtNum(st.mean, 4) + ' · sd ' + fmtNum(st.sd, 4) + ' · autocorr p ' + fmtP(st.autocorr.p) + ' · ' + fmtInt(res.elapsedMs) + ' ms';
  }

  /* ---------------------------------------------------------- event wiring */
  function wire() {
    // tabs
    $('pfa-tabAudit').addEventListener('click', function () { selectTab('audit'); });
    $('pfa-tabScan').addEventListener('click', function () { selectTab('scan'); });

    // theme
    $('pfa-themeBtn').addEventListener('click', function () {
      var root = $('pfa-root');
      var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      $('pfa-themeBtn').setAttribute('aria-pressed', next === 'light' ? 'true' : 'false');
      $('pfa-themeBtn').setAttribute('aria-label', next === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
      state.theme = next;
      try { localStorage.setItem('pfa-theme', next); } catch (e) {}
    });

    // samples
    $('pfa-sampleCleanBtn').addEventListener('click', function () { selectTab('audit'); loadSample('clean'); });
    $('pfa-sampleAnomalyBtn').addEventListener('click', function () { selectTab('audit'); loadSample('anomaly'); });

    // dropzone + input
    var dz = $('pfa-dropzone'), fi = $('pfa-fileInput');
    dz.addEventListener('click', function (e) {
      if (e.target && e.target.closest && e.target.closest('label')) return;
      fi.click();
    });
    dz.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fi.click(); }
    });
    fi.addEventListener('change', function () { handleFiles(fi.files); fi.value = ''; });
    ['dragenter', 'dragover'].forEach(function (evt) {
      dz.addEventListener(evt, function (e) { e.preventDefault(); e.stopPropagation(); dz.classList.add('is-drag'); });
    });
    ['dragleave', 'drop'].forEach(function (evt) {
      dz.addEventListener(evt, function (e) { e.preventDefault(); e.stopPropagation(); dz.classList.remove('is-drag'); });
    });
    dz.addEventListener('drop', function (e) {
      var dt = e.dataTransfer;
      if (dt && dt.files && dt.files.length) handleFiles(dt.files);
    });
    document.addEventListener('dragover', function (e) { e.preventDefault(); });
    document.addEventListener('drop', function (e) { e.preventDefault(); });

    // ledger controls
    $('pfa-filterPills').addEventListener('click', function (e) {
      var btn = e.target.closest ? e.target.closest('.pfa-pill') : null;
      if (!btn) return;
      state.filter = btn.getAttribute('data-filter') || 'all';
      state.ledgerLimit = 100;
      setActivePill(state.filter);
      renderLedger();
    });
    $('pfa-ledgerSearch').addEventListener('input', function () {
      state.search = $('pfa-ledgerSearch').value || '';
      state.ledgerLimit = 100;
      renderLedger();
    });
    $('pfa-gameFilter').addEventListener('change', function () {
      state.gameFilter = $('pfa-gameFilter').value;
      state.ledgerLimit = 100;
      renderLedger();
    });
    $('pfa-pairFilter').addEventListener('change', function () {
      state.pairFilter = $('pfa-pairFilter').value;
      state.ledgerLimit = 100;
      renderLedger();
    });
    $('pfa-ledgerMore').addEventListener('click', function () {
      state.ledgerLimit += 200;
      renderLedger();
    });
    $('pfa-ledgerBody').addEventListener('click', function (e) {
      var tr = e.target.closest ? e.target.closest('tr[data-i]') : null;
      if (tr) openBetModal(Number(tr.getAttribute('data-i')));
    });
    $('pfa-ledgerBody').addEventListener('keydown', function (e) {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      var tr = e.target.closest ? e.target.closest('tr[data-i]') : null;
      if (tr) { e.preventDefault(); openBetModal(Number(tr.getAttribute('data-i'))); }
    });

    // exports
    $('pfa-exportCert').addEventListener('click', exportCertificate);
    $('pfa-exportCsv').addEventListener('click', function () { exportCsv(false); });
    $('pfa-exportAnom').addEventListener('click', function () { exportCsv(true); });
    $('pfa-printBtn').addEventListener('click', printReport);

    // persistence
    $('pfa-idbToggle').addEventListener('change', function () {
      state.idbEnabled = $('pfa-idbToggle').checked;
      try { localStorage.setItem('pfa-idb', state.idbEnabled ? '1' : '0'); } catch (e) {}
      if (state.idbEnabled) saveAudit();
      else {
        idbHeal('readwrite', function (store) { return store.delete(IDB_KEY); }).then(function () { setIdbStatus('Auto-save is off. Saved audit removed.'); }).catch(function () { setIdbStatus('Auto-save is off.'); });
      }
    });
    var wipeArmed = false, wipeTimer = null;
    $('pfa-wipeBtn').addEventListener('click', function () {
      var btn = $('pfa-wipeBtn');
      if (!wipeArmed) {
        wipeArmed = true;
        btn.textContent = 'Click again to wipe';
        btn.classList.add('is-confirm');
        clearTimeout(wipeTimer);
        wipeTimer = setTimeout(function () { wipeArmed = false; btn.textContent = 'Wipe saved data'; btn.classList.remove('is-confirm'); }, 4000);
        return;
      }
      wipeArmed = false;
      clearTimeout(wipeTimer);
      btn.textContent = 'Wipe saved data';
      btn.classList.remove('is-confirm');
      idbHeal('readwrite', function (store) { return store.delete(IDB_KEY); }).then(function () {
        setIdbStatus('Saved audit wiped from this browser (IndexedDB). The current view stays until you reload.');
        toast('Saved local audit wiped');
      }).catch(function (err) {
        setIdbStatus('Wipe failed: ' + (err && err.message ? err.message : 'storage error'));
      });
    });

    // scanner
    $('pfa-scanGame').addEventListener('change', renderScanParams);
    $('pfa-scanForm').addEventListener('submit', runScan);

    // modals
    $('pfa-betModalClose').addEventListener('click', function () { hideModal('pfa-betModal'); });
    $('pfa-mapModalClose').addEventListener('click', function () { hideModal('pfa-mapModal'); });
    $('pfa-mapModal').addEventListener('click', function (e) {
      if (e.target && e.target.getAttribute && e.target.getAttribute('data-close') === 'pfa-mapModal') hideModal('pfa-mapModal');
    });
    $('pfa-betModal').addEventListener('click', function (e) {
      if (e.target && e.target.getAttribute && e.target.getAttribute('data-close') === 'pfa-betModal') hideModal('pfa-betModal');
    });
    $('pfa-mapBody').addEventListener('click', function (e) {
      if (e.target && e.target.id === 'pfa-mapApply') applyMapping();
      if (e.target && e.target.id === 'pfa-mapSkip') hideModal('pfa-mapModal');
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') hideAllModals();
    });

    // tooltip
    var tip = $('pfa-tooltip');
    $('pfa-root').addEventListener('mousemove', function (e) {
      var t = e.target && e.target.closest ? e.target.closest('[data-tip]') : null;
      if (!t) { if (!tip.hidden) tip.hidden = true; return; }
      tip.textContent = t.getAttribute('data-tip');
      tip.hidden = false;
      var x = e.clientX + 14, y = e.clientY + 14;
      if (x + 270 > window.innerWidth) x = e.clientX - 270;
      if (y + 70 > window.innerHeight) y = e.clientY - 64;
      tip.style.left = Math.max(6, x) + 'px';
      tip.style.top = Math.max(6, y) + 'px';
    });
    $('pfa-root').addEventListener('mouseleave', function () { tip.hidden = true; });

    // network badge
    document.addEventListener('pfa-net', updateNet);
    updateNet();
  }

  /* ------------------------------------------------------------------ boot */
  function boot() {
    try {
      var savedTheme = localStorage.getItem('pfa-theme');
      if (savedTheme === 'light' || savedTheme === 'dark') {
        $('pfa-root').setAttribute('data-theme', savedTheme);
        state.theme = savedTheme;
        $('pfa-themeBtn').setAttribute('aria-pressed', savedTheme === 'light' ? 'true' : 'false');
        $('pfa-themeBtn').setAttribute('aria-label', savedTheme === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
      }
      var idbPref = localStorage.getItem('pfa-idb');
      state.idbEnabled = idbPref !== '0';
      $('pfa-idbToggle').checked = state.idbEnabled;
    } catch (e) {}
    wire();
    renderEmpty();
    restoreAudit();
    window.addEventListener('beforeunload', function () { try { if (worker) worker.terminate(); } catch (e) {} });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
