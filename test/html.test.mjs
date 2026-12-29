/* Static contract tests: self-contained dist bundle, strict CSP, privacy
 * wrappers, .pfa-root/.pfa-modal CSS scoping, pfa- ID prefix, SEO markup. */
import { test, summary, ok, eq } from './helpers.mjs';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const DIST = join(here, '..', 'dist');
const html = readFileSync(join(DIST, 'index.html'), 'utf8');
const css = readFileSync(join(DIST, 'styles.css'), 'utf8');
const app = readFileSync(join(DIST, 'app.js'), 'utf8');
const assets = ['index.html', 'styles.css', 'app.js', 'worker.js', 'parsers.js', 'engine.js', 'sample.js', 'archive.js', 'crypto.js'];
const jsFiles = ['app.js', 'worker.js', 'parsers.js', 'engine.js', 'sample.js', 'archive.js', 'crypto.js'];
const LIVE = 'https://cryptogambling.best/tools/provably-fair-archive-auditor/';
const REPO = 'https://github.com/Kuldar-K/provably-fair-archive-auditor';

console.log('== Self-contained dist bundle ==');
await test('all scripts/styles exist locally and load in dependency order with app.js last', () => {
  for (const f of assets) ok(existsSync(join(DIST, f)), 'missing dist/' + f);
  const srcs = [...html.matchAll(/<script[^>]*\ssrc="([^"]+)"/g)].map((m) => m[1]);
  eq(srcs, ['archive.js', 'crypto.js', 'parsers.js', 'engine.js', 'sample.js', 'app.js']);
  ok(srcs.every((s) => existsSync(join(DIST, s))));
  ok(statSync(join(DIST, 'styles.css')).size > 20000, 'stylesheet too small');
  ok(statSync(join(DIST, 'app.js')).size > 40000, 'app.js too small');
  ok(statSync(join(DIST, 'engine.js')).size > 40000, 'engine.js too small');
});
await test('no remote scripts/images/fonts; only canonical and social meta URLs are external', () => {
  const srcRefs = [...html.matchAll(/<(?:script|img|iframe|source|video|audio|link)[^>]*\s(?:src|href)="([^"]+)"/g)].map((m) => m[1]);
  for (const u of srcRefs) {
    if (u.startsWith('data:')) continue;
    ok(!/^(https?:)?\/\//.test(u) || u === LIVE, 'external asset reference: ' + u);
  }
  ok(!/@import|url\(\s*['"]?https?:/.test(css), 'CSS must not import remote resources');
  for (const u of [...html.matchAll(/<a[^>]*\shref="([^"]+)"/g)].map((m) => m[1])) {
    ok(u.startsWith('#') || u === LIVE || u === REPO, 'unexpected external link: ' + u);
  }
});

console.log('== CSP & privacy guard ==');
await test('CSP meta locks scripts/styles to self, connect-src none, worker-src self', () => {
  const m = /<meta http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html);
  ok(m, 'CSP meta tag');
  const csp = m[1];
  ok(csp.includes("default-src 'self'"));
  ok(csp.includes("connect-src 'none'"));
  ok(csp.includes("worker-src 'self'"));
  ok(csp.includes("object-src 'none'"));
  ok(csp.includes("frame-src 'none'"));
  ok(csp.includes("base-uri 'none'"));
  ok(csp.includes("form-action 'none'"));
  ok(/script-src 'self'( 'unsafe-inline')?/.test(csp));
  ok(!/https?:\/\//.test(csp), 'no remote origins in CSP');
});
await test('index.html wraps fetch / XHR / sendBeacon / WebSocket / EventSource before app code', () => {
  for (const needle of ['window.fetch', 'XMLHttpRequest.prototype', 'navigator.sendBeacon', 'window.WebSocket', 'window.EventSource', '__pfaNetCalls', 'window.__pfaNet']) {
    ok(html.includes(needle), 'network wrapper must mention ' + needle);
  }
  const wrapAt = html.indexOf('window.fetch');
  const appAt = html.indexOf('src="app.js"');
  ok(wrapAt > 0 && wrapAt < appAt, 'wrapper must run before app.js');
  ok(html.includes('100% Local'), 'privacy badge copy');
  ok(/bytes uploaded/.test(html) && /net calls:/.test(html), 'badge copy: 0 bytes uploaded / net calls: 0');
  ok(html.includes('id="pfa-netCalls"') && html.includes('id="pfa-netBytes"'));
});
await test('no runtime network APIs or URLs in shipped JS', () => {
  for (const f of jsFiles) {
    const src = readFileSync(join(DIST, f), 'utf8');
    for (const pat of [/\bfetch\s*\(/, /XMLHttpRequest/, /\bWebSocket\s*\(/, /sendBeacon/, /EventSource/, /navigator\.connection/]) {
      ok(!pat.test(src), f + ' must not use ' + pat);
    }
    ok(!/https?:\/\//.test(src), f + ' must not contain URLs');
    ok(!/importScripts\s*\(\s*['"]https?:/.test(src), f + ' must not import remote scripts');
  }
});

console.log('== Embed scoping: .pfa-root/.pfa-modal + pfa- ids ==');
function cssSelectors(source) {
  const out = []; let buf = '';
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (ch === '{') { const s = buf.trim(); if (s && s[0] !== '@') out.push(s); buf = ''; }
    else if (ch === '}') buf = '';
    else buf += ch;
  }
  return out;
}
await test('every CSS selector is strictly anchored to .pfa-root or .pfa-modal; keyframes are pfa-*', () => {
  let stripped = css.replace(/\/\*[\s\S]*?\*\//g, '');
  stripped = stripped.replace(/@keyframes\s+[\w-]+\s*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}/g, '');
  const sels = cssSelectors(stripped).filter((s) => !/^(from|to|[0-9.,%\s]+)$/.test(s.trim()));
  ok(sels.length > 150, 'expected a real stylesheet, got ' + sels.length + ' rule blocks');
  const bad = [];
  for (const s of sels) {
    for (const part of s.split(',')) {
      const p = part.trim();
      if (!(p.startsWith('.pfa-root') || p.startsWith('.pfa-modal'))) bad.push(p);
    }
  }
  ok(bad.length === 0, 'selectors not anchored to .pfa-root/.pfa-modal: ' + JSON.stringify(bad.slice(0, 6)));
  ok(/\.pfa-root\s*\{/.test(stripped));
  ok(/\.pfa-modal\s*\{/.test(stripped));
  for (const k of [...css.matchAll(/@keyframes\s+([\w-]+)/g)].map((m) => m[1])) ok(/^pfa-/.test(k), 'keyframes must be namespaced: ' + k);
});
await test('all static HTML ids are pfa- prefixed and unique; dynamic app ids are prefixed too', () => {
  const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  ok(ids.length > 80, 'expected many ids, got ' + ids.length);
  const bad = ids.filter((x) => !x.startsWith('pfa-'));
  ok(bad.length === 0, 'ids without pfa- prefix: ' + JSON.stringify(bad));
  const dups = ids.filter((x, i) => ids.indexOf(x) !== i);
  ok(dups.length === 0, 'duplicate ids: ' + JSON.stringify([...new Set(dups)]));
  // literal ids generated in app.js (skip template concatenations that contain +)
  for (const m of app.matchAll(/\sid="([^"+]+)"/g)) ok(m[1].startsWith('pfa-'), 'dynamic id without prefix: ' + m[1]);
  for (const m of html.matchAll(/<label[^>]*\sfor="([^"]+)"/g)) ok(m[1].startsWith('pfa-'), 'label for without prefix: ' + m[1]);
});
await test('root is .pfa-root, modals are .pfa-modal, favicon is inline SVG', () => {
  ok(/<div class="pfa-root" id="pfa-root" data-theme="dark">/.test(html));
  ok(/class="pfa-modal" id="pfa-betModal"/.test(html));
  ok(/class="pfa-modal" id="pfa-mapModal"/.test(html));
  ok(/<link rel="icon"[^>]*href="data:image\/svg\+xml/.test(html));
  ok(/<html lang="en">/.test(html));
});

console.log('== SEO: meta, JSON-LD, visible FAQ/HowTo ==');
let blocks = [];
await test('three JSON-LD blocks parse: SoftwareApplication, FAQPage, HowTo', () => {
  blocks = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1]));
  eq(blocks.length, 3);
  const types = blocks.map((b) => b['@type']);
  ok(types.includes('SoftwareApplication') && types.includes('FAQPage') && types.includes('HowTo'), types.join(','));
  for (const b of blocks) eq(b['@context'], 'https://schema.org');
});
await test('SoftwareApplication: name, category, price 0, features, URL, MIT license, repo', () => {
  const a = blocks.find((b) => b['@type'] === 'SoftwareApplication');
  ok(/Provably Fair Archive Auditor/i.test(a.name));
  ok(/Utilities|Finance|Security/i.test(a.applicationCategory));
  ok(JSON.stringify(a.offers).includes('"price":"0"') || JSON.stringify(a.offers).includes('"price":0'));
  ok(Array.isArray(a.featureList) && a.featureList.length >= 8);
  eq(a.url, LIVE);
  eq(a.license, 'https://opensource.org/licenses/MIT');
  ok(a.sameAs === REPO || (Array.isArray(a.sameAs) && a.sameAs.includes(REPO)));
  eq(a.codeRepository, REPO);
});
await test('FAQPage questions match visible FAQ text; HowTo has 6 steps incl. Stake/BC.Game export instructions', () => {
  const faq = blocks.find((b) => b['@type'] === 'FAQPage');
  ok(faq.mainEntity.length >= 9);
  const visible = html.replace(/<script type="application\/ld\+json">[\s\S]*?<\/script>/g, '');
  for (const q of faq.mainEntity) {
    ok(q.name.length > 10 && q.acceptedAnswer.text.length > 20);
    ok(visible.includes(q.name), 'FAQ question not visible in page: ' + q.name);
  }
  const howto = blocks.find((b) => b['@type'] === 'HowTo');
  eq(howto.step.length, 6);
  ok(visible.includes('How to export your Stake / BC.Game bet archive'));
  ok(/Stake/.test(visible) && /BC\.Game/.test(visible));
  ok(/serverSeed/.test(visible) && /serverSeedHashed/.test(visible) && /clientSeed/.test(visible) && /nonce/.test(visible));
});
await test('canonical/og URLs, title, description, twitter card exist', () => {
  eq(/<link rel="canonical" href="([^"]+)">/.exec(html)[1], LIVE);
  eq(/<meta property="og:url" content="([^"]+)">/.exec(html)[1], LIVE);
  ok(/<title>[^<]{20,}<\/title>/.test(html));
  ok(/<meta name="description" content="[^"]{80,}">/.test(html));
  ok(/<meta name="twitter:card" content="summary">/.test(html));
});

console.log('== Feature surface present ==');
await test('samples, dropzone, KPIs, charts, stats, tables, ledger, exports, scanner, modals, IDB controls', () => {
  const need = ['pfa-sampleCleanBtn', 'pfa-sampleAnomalyBtn', 'pfa-fileInput', 'pfa-dropzone', 'pfa-importSummary', 'pfa-busy',
    'pfa-verdict', 'pfa-verdictTitle', 'pfa-verdictDetail', 'pfa-kpiVerified', 'pfa-kpiMismatch', 'pfa-kpiPairs', 'pfa-kpiRtp', 'pfa-kpiChi', 'pfa-kpiRuns', 'pfa-kpiDelta', 'pfa-kpiVariance',
    'pfa-chartHist', 'pfa-chartEquity', 'pfa-chartGames', 'pfa-statChi', 'pfa-statKS', 'pfa-statRuns', 'pfa-statAc', 'pfa-statRtp',
    'pfa-gamesBody', 'pfa-pairsBody', 'pfa-chainsBody', 'pfa-ledgerSearch', 'pfa-filterPills', 'pfa-gameFilter', 'pfa-pairFilter', 'pfa-ledgerCount', 'pfa-ledgerBody', 'pfa-ledgerMore',
    'pfa-exportCert', 'pfa-exportCsv', 'pfa-exportAnom', 'pfa-printBtn', 'pfa-idbToggle', 'pfa-wipeBtn', 'pfa-idbStatus',
    'pfa-tabAudit', 'pfa-tabScan', 'pfa-auditPanel', 'pfa-scanPanel', 'pfa-scanSeed', 'pfa-scanHash', 'pfa-scanClient', 'pfa-scanStart', 'pfa-scanEnd', 'pfa-scanGame', 'pfa-scanParams', 'pfa-scanRun', 'pfa-scanStatus', 'pfa-scanVerdict', 'pfa-scanKpis', 'pfa-scanHist',
    'pfa-betModal', 'pfa-betModalBody', 'pfa-mapModal', 'pfa-mapBody', 'pfa-printSheet', 'pfa-privacyBadge', 'pfa-themeBtn'];
  for (const id of need) ok(html.includes('id="' + id + '"'), 'missing #' + id);
  ok(/accept="\.json,\.jsonl,\.ndjson,\.csv,\.tsv,\.gz,\.zip/.test(html));
  ok(/Anomalies only/.test(html) && /Outcome mismatch/.test(html) && /Payout mismatch/.test(html) && /Unrevealed/.test(html) && /Seed hash mismatch/.test(html));
  ok(/Audit certificate JSON/.test(html) && /Full verification CSV/.test(html) && /Anomalies-only CSV/.test(html) && /Print forensic report/.test(html));
  ok(/@media print/.test(css));
});
await test('sample buttons and copy describe the 10,200-bet clean archive and injected anomalies', () => {
  ok(/Load 10,200-bet clean archive/.test(html));
  ok(/Load demo with injected anomalies/.test(html));
  ok(/1 broken seed commitment, 3 tampered outcomes, 2 underpaid payouts and 1 nonce gap/.test(html));
  ok(/10,200-bet|10,200 bets/.test(html));
  ok(/Seed-pair range scanner/.test(html));
});
await test('print stylesheet hides the app and shows the clean white print sheet', () => {
  ok(/\.pfa-root \.pfa-print-sheet\s*\{\s*display:\s*none/.test(css));
  ok(/@media print[\s\S]*\.pfa-root \.pfa-print-sheet\s*\{\s*display:\s*block/.test(css));
  ok(/@media print[\s\S]*\.pfa-root > main,[\s\S]*display:\s*none/.test(css));
});
await test('method & caveats are honest: evidence not proof, slots excluded, seeds local', () => {
  ok(/evidence, not proof/i.test(html));
  ok(/slots are counted, never guessed|Slot games are labelled Unsupported Game/i.test(html));
  ok(/never leave the tab/i.test(html));
  ok(/stake-cursor-v2/.test(html));
  ok(/Raw server seeds are used only in this tab/.test(html));
});

console.log('== Header MIT source link position ==');
await test('header has MIT source link with rel=noopener noreferrer directly left of the privacy badge', () => {
  const src = html.indexOf('class="pfa-source"');
  const badge = html.indexOf('id="pfa-privacyBadge"');
  ok(src > 0 && badge > src, 'source link must precede privacy badge');
  ok(badge - src < 600, 'source link should be directly left of the badge');
  const seg = html.slice(src - 60, badge);
  ok(seg.includes('href="' + REPO + '"'), 'source link href');
  ok(seg.includes('rel="noopener noreferrer"'), 'source link rel');
  ok(seg.includes('target="_blank"'), 'source link opens in a new tab');
  ok(/MIT source/.test(seg) && seg.includes('↗'), 'MIT source ↗ copy');
});

console.log('== SEO URLs: canonical, OG & Twitter point to the live tool ==');
function meta(attr, key) {
  const re = new RegExp('<meta ' + attr + '="' + key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '" content="([^"]*)">');
  const m = re.exec(html);
  return m ? m[1] : null;
}
await test('canonical, og:* and twitter:* all describe the live tool URL/title/description', () => {
  eq(/<link rel="canonical" href="([^"]+)">/.exec(html)[1], LIVE);
  eq(meta('property', 'og:url'), LIVE);
  eq(meta('property', 'og:type'), 'website');
  ok(/Provably Fair Archive Auditor/.test(meta('property', 'og:title') || ''));
  ok((meta('property', 'og:description') || '').length > 80);
  eq(meta('name', 'twitter:card'), 'summary');
  ok(/Provably Fair Archive Auditor/.test(meta('name', 'twitter:title') || ''));
  ok((meta('name', 'twitter:description') || '').length > 80);
  eq((html.match(/<link rel="canonical"/g) || []).length, 1);
});

console.log('== Publish contract (repo files) ==');
const ROOT = join(here, '..');
await test('LICENSE is MIT (2026 Kuldar-K); package.json points at the live tool and the GitHub repo', () => {
  const lic = readFileSync(join(ROOT, 'LICENSE'), 'utf8');
  ok(/MIT License/.test(lic) && /Copyright \(c\) 2026 Kuldar-K/.test(lic));
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  eq(pkg.license, 'MIT');
  eq(pkg.homepage, LIVE);
  eq(pkg.repository.url, REPO + '.git');
  eq(pkg.scripts.test, 'node test/run-all.mjs');
});
await test('.gitattributes pins LF text and binary PNGs; .gitignore exists', () => {
  const ga = readFileSync(join(ROOT, '.gitattributes'), 'utf8');
  ok(/\* text=auto eol=lf/.test(ga));
  ok(/\*\.png binary/.test(ga));
  ok(existsSync(join(ROOT, '.gitignore')));
});
await test('docs/screenshot.png is a 1440px-wide PNG of the anomaly demo (published README image)', () => {
  const p = join(ROOT, 'docs', 'screenshot.png');
  ok(existsSync(p), 'missing docs/screenshot.png');
  const buf = readFileSync(p);
  ok(buf.length > 200000, 'screenshot too small: ' + buf.length + ' bytes');
  eq(buf.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
  eq(buf.readUInt32BE(16), 1440);
  ok(buf.readUInt32BE(20) > 1500, 'screenshot height ' + buf.readUInt32BE(20));
});
await test('README opens with the live tool link, embeds docs/screenshot.png and documents the privacy check, benchmark, tests and companion CLI', () => {
  const md = readFileSync(join(ROOT, 'README.md'), 'utf8');
  const head = md.slice(0, 1200);
  ok(head.includes('**Live tool:** ' + LIVE), 'live tool link missing from README opening');
  ok(head.includes('**MIT source:** ' + REPO), 'MIT source link missing from README opening');
  ok(head.includes('**Companion Python CLI:** https://github.com/Kuldar-K/provably-fair-verifier'), 'companion CLI cross-link missing');
  ok(head.includes('![Provably Fair Archive Auditor'), 'screenshot alt text missing');
  ok(md.includes('(docs/screenshot.png)'), 'docs/screenshot.png embed missing');
  ok(/## 10-second DevTools Network check/.test(md), 'DevTools 0-byte check section missing');
  ok(/114 tests in 7 files/.test(md), '114 tests claim missing');
  ok(/109 core \+ 5 publish\/repo checks/.test(md), '109 core + publish checks breakdown missing');
  ok(/500,000 ops\/s/.test(md), 'HMAC throughput claim missing');
  ok(/github\.com\/Kuldar-K\/provably-fair-verifier/.test(md), 'companion repo URL missing');
  ok(/source published/.test(md), 'published status line missing');
  ok(!/no git repository/.test(md), 'stale local-only status text in README');
  ok(/Honest caveats/.test(md), 'caveats section missing');
});

summary('html');
