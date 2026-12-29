/* Parsers & container pipeline: BOM/UTF-8, CSV quoting/delimiters, Stake JSON,
 * crash chains, JSONL, generic aliases, interactive mapping, gzip, zip, dedupe. */
import { test, summary, ok, eq, close } from './helpers.mjs';
import { createRequire } from 'node:module';
import zlib from 'node:zlib';

const require = createRequire(import.meta.url);
const A = require('../dist/archive.js');
const C = require('../dist/crypto.js');
const P = require('../dist/parsers.js');
const E = require('../dist/engine.js');

const enc = (s) => new Uint8Array(Buffer.from(s, 'utf8'));

console.log('== UTF-8 / BOM decoding ==');
await test('decodeText strips UTF-8 BOM and preserves multi-byte characters', () => {
  const t = P.decodeText(enc('\ufeff{"a":"héllo 🌍"}'));
  eq(t, '{"a":"héllo 🌍"}');
});
await test('decodeText handles UTF-16LE BOM', () => {
  const s = '{"game":"dice"}';
  const buf = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, 'utf16le')]);
  eq(P.decodeText(new Uint8Array(buf)), s);
});

console.log('== CSV parser ==');
await test('quoted commas, escaped quotes, CRLF and empty cells survive', () => {
  const csv = 'id,game,note,amount\r\n1,dice,"hello, ""world""",1.50\r\n2,dice,,2\r\n';
  const r = P.parseCSV(csv);
  eq(r.columns, ['id', 'game', 'note', 'amount']);
  eq(r.rows.length, 2);
  eq(r.rows[0].note, 'hello, "world"');
  eq(r.rows[1].note, '');
  eq(r.rows[0].amount, '1.50');
});
await test('delimiter sniffing supports semicolon and tab exports', () => {
  const semi = P.parseCSV('nonce;game;amount\n1;dice;2\n2;dice;3\n');
  eq(semi.columns, ['nonce', 'game', 'amount']);
  eq(semi.rows.length, 2);
  const tab = P.parseCSV('nonce\tgame\tamount\n1\tdice\t2\n');
  eq(tab.columns, ['nonce', 'game', 'amount']);
  eq(tab.rows[0].game, 'dice');
});

console.log('== Stake JSON shapes ==');
const stakeRow = (nonce) => ({
  id: 'stk-' + nonce, game: 'dice', amount: 1, payout: 1.98, payoutMultiplier: 1.98, nonce,
  clientSeed: 'cs-1', serverSeed: 'ss-1', serverSeedHashed: C.sha256Hex('ss-1'),
  data: { id: 'stk-' + nonce, gameName: 'dice', amount: 1, payout: 1.98, state: { roll: 42.42, threshold: 50, over: true, win: false } }
});
await test('top-level array archive parses as stake-json with full state', () => {
  const r = P.parseText('bets.json', JSON.stringify([stakeRow(1), stakeRow(2)]));
  eq(r.format, 'stake-json');
  eq(r.bets.length, 2);
  eq(r.bets[0].game, 'dice');
  eq(r.bets[0].nonce, 1);
  eq(r.bets[0].amount, 1);
  eq(r.bets[0].payout, 1.98);
  eq(r.bets[0].serverSeedHash, C.sha256Hex('ss-1'));
  eq(r.bets[0].recorded.roll, 42.42);
  eq(r.bets[0].params.threshold, 50);
  eq(r.bets[0].params.over, true);
});
await test('object wrappers {bets:[...]} and {data:{bets:[...]}} and single-object rows all parse', () => {
  const a = P.parseText('a.json', JSON.stringify({ bets: [stakeRow(1)] }));
  eq(a.bets.length, 1); eq(a.format, 'stake-json');
  const b = P.parseText('b.json', JSON.stringify({ data: { bets: [stakeRow(1), stakeRow(2)] } }));
  eq(b.bets.length, 2);
  const c = P.parseText('c.json', JSON.stringify(stakeRow(7)));
  eq(c.bets.length, 1); eq(c.bets[0].nonce, 7);
});
await test('JSONL / NDJSON parses line-delimited objects and skips malformed lines', () => {
  const text = JSON.stringify(stakeRow(1)) + '\n' + 'not json\n' + JSON.stringify(stakeRow(2)) + '\n';
  const r = P.parseText('bets.jsonl', text);
  eq(r.format, 'jsonl');
  eq(r.bets.length, 2);
  eq(r.skippedRows, 1);
});

console.log('== Crash hash chain parser ==');
await test('crash chain JSON with salt + rounds parses each round with hash/prevHash/cashout', () => {
  const h0 = C.sha256Hex('c0'), h1 = C.sha256Hex(h0), h2 = C.sha256Hex(h1);
  const text = JSON.stringify({
    game: 'crash', salt: 'public-salt', houseEdge: 0.01,
    rounds: [
      { round: 2, hash: h2, prevHash: h1, crashPoint: 2.5, cashout: 2, amount: 1, payout: 2 },
      { round: 1, hash: h1, prevHash: h0, crashPoint: 1.2, cashout: 2, amount: 1, payout: 0 }
    ]
  });
  const r = P.parseText('crash.json', text);
  eq(r.format, 'crash-chain-json');
  eq(r.bets.length, 2);
  eq(r.bets[0].game, 'crash');
  eq(r.bets[0].params.hash, h2);
  eq(r.bets[0].params.prevHash, h1);
  eq(r.bets[0].params.salt, 'public-salt');
  eq(r.bets[0].params.cashout, 2);
  eq(r.bets[0].recorded.crashPoint, 2.5);
  eq(r.bets[0].amount, 1);
  eq(r.bets[1].payout, 0);
});
await test('crash chain CSV columns (hash, prev_hash, salt, crash_point, cashout) parse too', () => {
  const h0 = C.sha256Hex('cc0'), h1 = C.sha256Hex(h0);
  const csv = 'hash,prev_hash,salt,crash_point,cashout,amount,payout\n' + h1 + ',' + h0 + ',s1,2.25,2,1,2\n';
  const r = P.parseText('crash.csv', csv);
  eq(r.format, 'crash-chain-csv');
  eq(r.bets.length, 1);
  eq(r.bets[0].params.salt, 's1');
  eq(r.bets[0].params.cashout, 2);
  eq(r.bets[0].recorded.crashPoint, 2.25);
});

console.log('== Generic CSV / mapping ==');
const genericCsv = 'bet_id,kind,server_seed,server_seed_hash,client_seed,nonce,amount,payout,payout_multiplier,roll,threshold,over\n' +
  'r1,dice,ss-ab,' + C.sha256Hex('ss-ab') + ',cs-x,1,2.00,3.96,1.98,10.00,50,true\n' +
  'r2,dice,ss-ab,' + C.sha256Hex('ss-ab') + ',cs-x,2,2.00,0,0,80.00,50,true\n';
await test('generic CSV auto-detects aliases and derives dice params from flat columns', () => {
  const r = P.parseText('roobet.csv', genericCsv);
  eq(r.format, 'stake-csv');
  eq(r.bets.length, 2);
  eq(r.bets[0].game, 'dice');
  eq(r.bets[0].serverSeed, 'ss-ab');
  eq(r.bets[0].clientSeed, 'cs-x');
  eq(r.bets[0].nonce, 1);
  eq(r.bets[0].amount, 2);
  eq(r.bets[0].payout, 3.96);
  eq(r.bets[0].recorded.roll, 10);
  eq(r.bets[0].params.threshold, 50);
  eq(r.bets[0].params.over, true);
});
await test('unrecognized CSV returns needsMapping with columns and sample rows (no guesses)', () => {
  const r = P.parseText('mystery.csv', 'alpha,beta,gamma\na,1,2\nb,3,4\n');
  eq(r.needsMapping, true);
  eq(r.columns, ['alpha', 'beta', 'gamma']);
  eq(r.rows, 2);
  eq(r.sampleRows.length, 2);
  eq(r.bets.length, 0);
});
await test('applying an explicit column mapping normalizes unknown exports into verifiable bets', () => {
  const seed = 'ss-map', cs = 'cs-map', nonce = 1;
  const params = { threshold: 50, over: true };
  const fs = new E.FloatStream(C.hmacSha256Prepare(seed), cs, nonce);
  const res = E.evalGame('dice', fs, params, 0.01);
  const amount = 1.5;
  const payout = E.round8(amount * res.multiplier);
  const state = JSON.stringify({ roll: res.detail.roll, threshold: 50, over: true });
  const cells = ['dice', seed, C.sha256Hex(seed), cs, String(nonce), String(amount), String(payout), state];
  const csv = 'alpha,beta,gamma,delta,eps,zeta,eta,theta\n' +
    cells.map((c) => /[",\n]/.test(c) ? '"' + c.replace(/"/g, '""') + '"' : c).join(',') + '\n';
  const mapping = { game: 'alpha', serverSeed: 'beta', serverSeedHash: 'gamma', clientSeed: 'delta', nonce: 'eps', amount: 'zeta', payout: 'eta', state: 'theta' };
  const r = P.parseText('mystery.csv', csv, mapping);
  eq(r.format, 'mapped-csv');
  eq(r.bets.length, 1);
  const b = r.bets[0];
  eq(b.game, 'dice');
  eq(b.nonce, 1);
  close(b.recorded.roll, res.detail.roll, 1e-9);
  eq(b.params.threshold, 50);
  const audit = E.audit(r.bets, { houseEdge: 0.01 });
  eq(audit.summary.verified, 1);
  eq(audit.summary.mismatches, 0);
});

console.log('== GZIP / ZIP / dedupe pipeline ==');
function zipStore(entries) {
  // minimal stored (method 0) ZIP writer for tests
  const parts = [], central = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, 'utf8');
    const data = Buffer.from(e.data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x0800, 6); local.writeUInt16LE(0, 8);
    local.writeUInt32LE(0, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26); local.writeUInt16LE(0, 28);
    parts.push(local, name, data);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(20, 4); cd.writeUInt16LE(20, 6); cd.writeUInt16LE(0x0800, 8); cd.writeUInt16LE(0, 10);
    cd.writeUInt32LE(0, 16); cd.writeUInt32LE(data.length, 20); cd.writeUInt32LE(data.length, 24);
    cd.writeUInt16LE(name.length, 28); cd.writeUInt32LE(offset, 42);
    central.push(cd, name);
    offset += local.length + name.length + data.length;
  }
  const cdBuf = Buffer.concat(central);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12); eocd.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...parts, cdBuf, eocd]));
}
await test('.gz archive (gzip of Stake JSON) is detected by magic bytes and parsed', async () => {
  const text = JSON.stringify([stakeRow(1), stakeRow(2)]);
  const gz = new Uint8Array(zlib.gzipSync(Buffer.from(text, 'utf8')));
  const ex = await A.expandFiles([{ name: 'bets.json.gz', bytes: gz }]);
  eq(ex.files.length, 1);
  eq(ex.files[0].name, 'bets.json');
  const parsed = P.parseText(ex.files[0].name, P.decodeText(ex.files[0].bytes));
  eq(parsed.bets.length, 2);
});
await test('pure-JS gunzip fallback also round-trips zlib gzip output', async () => {
  const text = '{"hello":"world"}'.repeat(50);
  const gz = new Uint8Array(zlib.gzipSync(Buffer.from(text, 'utf8')));
  const out = await A.gunzip(gz);
  eq(Buffer.from(out).toString('utf8'), text);
});
await test('.zip archive with a CSV member is unpacked and parsed; unknown members are reported skipped', async () => {
  const zip = zipStore([{ name: 'roobet.csv', data: Buffer.from(genericCsv, 'utf8') }, { name: 'image.png', data: Buffer.from([1, 2, 3]) }]);
  const ex = await A.expandFiles([{ name: 'bundle.zip', bytes: zip }]);
  eq(ex.files.length, 1);
  eq(ex.files[0].name, 'roobet.csv');
  eq(ex.skipped.length, 1);
  ok(/unsupported file type/.test(ex.skipped[0].reason));
  const parsed = P.parseText('roobet.csv', P.decodeText(ex.files[0].bytes));
  eq(parsed.bets.length, 2);
});
await test('importFiles: duplicate files are deduped, gz + zip + json combine, skipped files reported', async () => {
  const text = JSON.stringify([stakeRow(1), stakeRow(2)]);
  const gz = new Uint8Array(zlib.gzipSync(Buffer.from(text, 'utf8')));
  const zip = zipStore([{ name: 'generic.csv', data: Buffer.from(genericCsv, 'utf8') }]);
  const files = [
    { name: 'bets.json.gz', buffer: gz.buffer.slice(gz.byteOffset, gz.byteOffset + gz.byteLength) },
    { name: 'bundle.zip', buffer: zip.buffer.slice(zip.byteOffset, zip.byteOffset + zip.byteLength) },
    { name: 'bets-again.json.gz', buffer: gz.buffer.slice(gz.byteOffset, gz.byteOffset + gz.byteLength) },
    { name: 'notes.pdf', buffer: new Uint8Array([1, 2, 3, 4]).buffer }
  ];
  const out = await E.importFiles(files, null, {});
  eq(out.result.summary.totalBets, 4); // 2 stake + 2 generic, duplicates removed
  eq(out.importSummary.duplicatesSkipped, 2);
  eq(out.importSummary.filesSkipped, 1);
  ok(out.result.files.some((f) => f.format === 'skipped'), 'pdf reported as skipped');
  eq(out.result.summary.verified + out.result.summary.mismatches + out.result.summary.anomalies.unrevealed + out.result.summary.anomalies.unsupported, 4);
});
await test('importFiles returns needsMapping for an unknown export without importing guesses', async () => {
  const csv = 'alpha,beta,gamma\na,1,2\nb,3,4\n';
  const b = Buffer.from(csv, 'utf8');
  const out = await E.importFiles([{ name: 'mystery.csv', buffer: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }], null, {});
  ok(out.needsMapping, 'needsMapping flag');
  eq(out.needsMapping.columns, ['alpha', 'beta', 'gamma']);
  eq(out.needsMapping.rowCount, 2);
});

summary('parsers');
