# Provably Fair Archive Auditor

**100% browser-local · 0 bytes uploaded · MIT** — a free provably fair bet-archive auditor that recomputes every HMAC-SHA256 outcome and payout inside your browser tab. No account, no server, no analytics.

**Live tool:** https://cryptogambling.best/tools/provably-fair-archive-auditor/  
**MIT source:** https://github.com/Kuldar-K/provably-fair-archive-auditor  
**Companion Python CLI:** https://github.com/Kuldar-K/provably-fair-verifier  
**▶ 90-second walkthrough:** https://www.youtube.com/watch?v=LBf3Z4laGJk

[![Provably Fair Archive Auditor — 90-second walkthrough (YouTube)](https://i.ytimg.com/vi/LBf3Z4laGJk/hqdefault.jpg)](https://www.youtube.com/watch?v=LBf3Z4laGJk)

**100% client-side, zero-upload verification of 100,000-bet Stake Originals, BC.Game crash hash-chain and generic CSV/JSON bet archives.** Drop an archive; every seed commitment, HMAC-SHA256 outcome and payout is recomputed in your browser with pure-JS crypto in a Web Worker, then graded with chi-square, Kolmogorov-Smirnov, runs, autocorrelation and an RTP variance Z-score. Export a cryptographic audit certificate, verification CSVs, or a printable forensic report — **0 bytes uploaded, 0 net calls**.

![Provably Fair Archive Auditor — anomaly demo: 10,208 bets, red ANOMALIES DETECTED banner, verified vs flagged KPIs, uniform float histogram, ±2σ cumulative profit curve and flagged discrepancy ledger](docs/screenshot.png)

> **Statistics are evidence, not proof.** A fair RNG fails a 5% test about 1 time in 20; the tool reports exact p-values and cryptographic mismatches, not a verdict of misconduct. Not legal, financial or gambling advice.

Status: **source published**; server deployment is separate. The header links to the MIT source; the privacy badge is live.

| | |
| --- | --- |
| **Tests** | `node test/run-all.mjs` — 114 tests in 7 files, all passing (~5 s; 109 core + 5 publish/repo checks) |
| **100k benchmark** | 100,000 mixed bets audited in ~1 s; pure-JS HMAC-SHA256 > 500,000 ops/s |
| **Stack** | static HTML, one scoped CSS file, vanilla JS, one Web Worker, IndexedDB, pure SVG, zero dependencies, no build step |
| **Local preview** | `python3 -m http.server 8797 --bind 127.0.0.1 --directory dist` → http://127.0.0.1:8797/ |

## 10-second DevTools Network check

1. Open the tool (live or local) and open **DevTools → Network**.
2. Tick **Preserve log** and click the clear icon.
3. Click **Load demo with injected anomalies** (or drop your own `.json` / `.json.gz` / `.csv` / `.zip` archive).
4. Watch the request list: **0 requests, 0 B transferred**. The header badge stays at `100% Local — 0 bytes uploaded · net calls: 0`.
5. Optional: set the Network throttle to **Offline** and repeat — parsing, the Worker, charts, exports and print still work because `connect-src 'none'` is enforced and the app never calls the network.

---

## 1. What is in the box

```
provably-fair-archive-auditor/
├── dist/                       the entire deployable static bundle (~315 KB)
│   ├── index.html              page, SEO/JSON-LD, privacy guard, CSP, all pfa- ids
│   ├── styles.css              every selector anchored to .pfa-root or .pfa-modal
│   ├── crypto.js               pure-JS SHA-256, HMAC-SHA256 (midstate cache), HMAC-SHA512
│   ├── archive.js              gzip/zip reader (native DecompressionStream + pure-JS inflate)
│   ├── parsers.js              Stake JSON, crash chains, CSV/JSON/JSONL, aliases, mapper
│   ├── engine.js               game tables, byte→float, 3-layer audit, statistics, scanner, forensics
│   ├── sample.js               deterministic clean + anomaly sample generators
│   ├── worker.js               Web Worker message router (import / scan)
│   └── app.js                  UI: samples, dropzone, charts, ledger, modals, exports, print, IndexedDB
├── test/                       node:test-style zero-dependency suite (7 *.test.mjs files)
│   └── fixtures/provably-fair-audit-1.2.0-vectors.json   25 PyPI engine vectors
├── docs/screenshot.png         full-page 1440px dark anomaly-demo capture (README image)
├── README.md, LICENSE, package.json, .gitignore, .gitattributes
```

`dist/` has no external font, script, image or stylesheet. Drop it on any static host (or embed it in a PHP tool page — see §3).

---

## 2. Quick start

```bash
cd C:\Users\martm\ego\provably-fair-archive-auditor-mvp
python3 -m http.server 8797 --bind 127.0.0.1 --directory dist
# open http://127.0.0.1:8797/
```

Click **Load 10,200-bet clean archive** or **Load demo with injected anomalies**. Both samples are generated as real Stake JSON, a generic CSV and a crash hash-chain JSON, encoded to UTF-8 bytes and fed through the real parsers and the Web Worker — nothing is pre-verified or hard-coded.

```bash
node test/run-all.mjs        # 114 tests + 100k benchmark, ~5 s
```

Requires a modern browser (Web Worker + DecompressionStream preferred) and Node 18+ for the tests (tested on Node 26). No npm install is needed.

---

## 3. Architecture & embedding contract

| Layer | File | Notes |
| --- | --- | --- |
| Crypto | `crypto.js` | Synchronous pure JS. SHA-256 with Int32 state; HMAC-SHA256 precomputes ipad/opad midstates per server seed and copies them per message (no microtasks, no WebCrypto); SHA-512/HMAC-SHA512 use BigInt (crash `bcgame` mode + tests only). |
| Containers | `archive.js` | Detects gzip/zip by magic bytes, unpacks nested archives to depth 3, reports skipped members instead of dropping them silently. |
| Parsing | `parsers.js` | See §5. Stake-shaped JSON, crash chains, generic alias detection, CSV/TSV with delimiter sniffing, JSONL/NDJSON, UTF-8 BOM + UTF-16 BOM, interactive column mapping. |
| Engine | `engine.js` | Protocol constants/tables, `FloatStream`, `evalGame`, `evalCrash`, `audit`, `gameMoments`, statistics, `importFiles`, `scanRange`, `forensics`, legacy 1.2.0 formulas. |
| Worker | `worker.js` | `importScripts('archive.js','crypto.js','parsers.js','engine.js','sample.js')`; handles `import` (with progress) and `scan`. All heavy work happens off the main thread. |
| UI | `app.js` | Worker requests, rendering, SVG charts, ledger virtualization (100-row pages), modals, downloads, print sheet, IndexedDB. |

**Embedding-ready constraints (asserted by `test/html.test.mjs`):**

- Every CSS selector in `styles.css` starts with `.pfa-root` or `.pfa-modal` (302 rule blocks checked); keyframes are `pfa-*`; custom properties are `--pfa-*`; `@page` is the only unscoped at-rule.
- Every HTML `id` (95 static + all dynamically generated ones) starts with `pfa-`.
- Strict CSP: `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; worker-src 'self'; connect-src 'none'; font-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'`.
- An inline `privacy guard` runs before `app.js` and wraps `fetch`, `XMLHttpRequest`, `navigator.sendBeacon`, `WebSocket` and `EventSource`, incrementing a live counter rendered in the header badge **“100% Local — 0 bytes uploaded · net calls: 0”** (`#pfa-privacyBadge`, `#pfa-netBytes`, `#pfa-netCalls`).
- No shipped JS file contains `fetch(`, `XMLHttpRequest`, `WebSocket(`, `sendBeacon`, `EventSource` or any `http(s)://` URL.

**IndexedDB:** database `pfa-auditor-v1`, store `state`, key `last`. Auto-save is on by default, capped at 25,000 bets (above that it skips with a visible notice instead of failing silently). Restore happens on reload; the toggle persists in `localStorage`; wipe is two-step (“Click again to wipe”); open/read/write failures trigger a self-healing delete-database + retry. Raw server seeds live only in memory and in this local IndexedDB record — they are excluded from every export and from the print report.

---

## 4. Protocol, exact formulas and game specs

### 4.1 Byte generator (Stake `cursor-v2`)

```
bytes(r) = HMAC_SHA256(key = serverSeed, message = `${clientSeed}:${nonce}:${r}`)     // r = 0,1,2…
float_k  = b0/256 + b1/256² + b2/256³ + b3/256⁴
```

Each `r` yields 32 bytes = 8 floats. Floats continue across rounds: float index 8 uses `r = 1`, offset 0. Games consuming more than 8 floats therefore use multiple HMAC blocks (Keno 2, Plinko up to 2, Mines 3). The engine matches `node:crypto` bit-for-bit, including the golden block hex and first ten floats for `cgb-demo-server-seed` / `player-1` / nonce 1.

**Commitment:** for every seed pair, `SHA-256(serverSeed) === serverSeedHash`. Pair identity is `(serverSeedHash, clientSeed)`. Multiple conflicting server seeds under one hash are flagged.

### 4.2 Per-game outcome, multiplier and payout

`edge` defaults to `0.01`; payouts are `round8(amount × multiplier)`; payout audit tolerance is `1e-6`.

| Game | Outcome from floats | Multiplier / payout rule |
| --- | --- | --- |
| **Dice** | `roll = floor(float × 10001) / 100` (0.00–100.00) | Wins if `roll > threshold` (over) or `roll < threshold` (under). Win chance `w = over ? 100 − threshold : threshold`. Win: `(1 − edge) × 100 / w`; loss: `0`. |
| **Limbo** | `floatPoint = 1e8 / (float × 1e8) × (1 − edge)`; `result = max(1.00, floor(floatPoint × 100) / 100)` | Win if `result ≥ targetMultiplier`; multiplier `target` else `0`. (`float === 0` is capped at `1e9` for display; probability 2⁻³².) |
| **Plinko** | Rows 8–16. For each row: `float < 0.5` → left, else right. `bucket = number of rights`. | Multiplier from the published Stake table for `(rows, risk ∈ low/medium/high)`; 9×3 symmetric tables in `PFA.Engine.TABLES.PLINKO` (every table verified to return ≈99.0–99.16% RTP; 16-row high: `[1000,130,26,9,4,2,0.2,0.2,0.2,0.2,0.2,2,4,9,26,130,1000]`). |
| **Mines** | `mines ∈ 1..24`. Fisher-Yates shuffle of tiles `0..24` using 24 floats (`i = 24…1`, `j = floor(float × (i+1))`). First `mines` tiles are mines. Player `picks` (reveal order, `gems` tiles) are checked against the mine set. | If all `gems` picks are safe: `round2((1 − edge) × C(25, gems) / C(25 − mines, gems))`; otherwise `0`. Table checks: 1 mine gems 1–5 → 1.03, 1.08, 1.13, 1.18, 1.24; 3 mines 1–3 → 1.13, 1.29, 1.48. |
| **Keno** | 10 unique numbers from 1..40 via partial Fisher-Yates (`j = floor(float × (40 − i))`, swap with last), 10 floats (2 HMAC blocks). | `hits = |picks ∩ drawn|`. 10-spot tables (`index = hits 0…10`): Classic `[0,0,0,1.40,2.25,4.50,8,17,50,80,100]`; Low `[0,0,1.10,1.20,1.30,1.80,3.50,13,50,250,1000]`; Medium `[0,0,0,1.60,2,4,7,26,100,500,1000]`; High `[0,0,0,0,3.50,8,13,63,500,800,1000]`. RTP 99.04 / 98.76 / 98.97 / 99.01%. |
| **Wheel** | `segment = floor(float × segments)` (`segments ∈ 10,20,30,40,50`) | Multiplier = published wheel strip for `(segments, risk)`. Low repeats `[1.5,1.2,1.2,1.2,0,1.2,1.2,1.2,1.2,0]`; High has one top segment (`9.9/19.8/29.7/39.6/49.5`) at index `segments − 1`; Medium strips follow the published per-segment layout. All 15 tables return exactly 99.0%. |
| **Crash / Slide** | Salted hash-chain game, no cursor floats. Chain: `h_n = SHA-256(h_{n−1})`, published newest first; continuity checks `SHA-256(prevHash) === hash`. `u` = first 4 bytes of `HMAC_SHA256(salt, hash)` as float. | `crashPoint = max(1.00, floor((1 − edge) / (1 − u) × 100) / 100)`. Payout: if `cashout ≤ crashPoint`, `amount × cashout`, else `0`. `mode: 'bcgame'` uses 52-bit HMAC-SHA512 (first 13 hex chars / 2⁵²) with the same curve. |

Recorded outcome comparison is numeric to 2 decimals for Dice/Limbo/Crash, bucket index for Plinko, sorted mine set for Mines, sorted drawn set for Keno, segment index for Wheel.

### 4.3 Payout layer

For every bet whose commitment, outcome and reveal checks passed, expected payout is recomputed and compared with the recorded payout. `|recorded − expected| > 1e-6` ⇒ **Payout Mismatch**. The summary accumulates net `payoutDelta` (recorded − expected), `shortfall` (underpayments) and `overpay` (overpayments). Bets that already failed a commitment or outcome check are not double-counted as payout mismatches; a payout flag never hides an outcome flag.

### 4.4 Compatibility with `provably-fair-audit` 1.2.0 (Python)

Companion CLI: **[Kuldar-K/provably-fair-verifier](https://github.com/Kuldar-K/provably-fair-verifier)** — the Python CLI/provably-fair-audit 1.2.0 engine that publishes the 25 official vectors reused here.

The Python package itself was **not installed on this machine** (`pip show provably-fair-audit` → not found; no local module). A local clone of `provably-fair-verifier` (the repository that publishes the PyPI package) was found with `verify.py` and 25 official vectors; the 1.2.0 PyPI README was also read.

- All 25 official vectors are copied to `test/fixtures/provably-fair-audit-1.2.0-vectors.json` and pass against the pure-JS crypto and `PFA.Engine.legacy` (commitment hash, digest, Dice / Crash / Limbo values).
- The legacy 1.2.0 protocol (`HMAC_SHA256(serverSeed, "clientSeed:nonce")`, Dice = first 32 bits mod 10001 / 100, Crash = 52-bit, Limbo = 32-bit) is exposed as `PFA.Engine.legacy` for bit-exact reproduction.
- The archive auditor's primary protocol is **`stake-cursor-v2`**, as required by the brief and used by current Stake Originals archives (cursor blocks, 4-byte floats, the documented `1e8 / (float × 1e8)` Limbo formula). The two protocols differ only in byte derivation and bit-width; both are documented in the certificate as distinct mapping IDs (`stake-cursor-v2` vs legacy formulas). If you later want a venue selector that audits an archive with the 1.2.0 protocol end-to-end, it is a thin wrapper over `legacy.digestHex` + game translators — not enabled in the MVP to keep the mapping surface honest.

---

## 5. Archive ingestion

| Source | Detection | Notes |
| --- | --- | --- |
| Stake Originals archive `.json` / `.json.gz` | Array, `{bets:[…]}`, `{data:{bets:[…]}}` or single row; any row with `serverSeed`, `serverSeedHashed`/`serverSeedHash`, `clientSeed`, `nonce` or `data.state` | Top-level fields are merged with `data`; state is read from `data.state` / `state`. Aliases for seeds, hash, game (`game`/`gameName`), amount, payout, multiplier. |
| Crash hash chain `.json` | Root `{salt, houseEdge, rounds:[…]}` or array of rounds with `hash` + crash fields | Each round carries `hash`, `prevHash`, `salt`, `crashPoint`, `cashout`, `amount`, `payout`; `chainId` defaults to `salt:<salt>`. Salt can be per-round or root-level. Snake_case CSV columns (`crash_point`, `prev_hash`) supported. |
| Generic CSV / TSV | Delimiter sniffed (`,` `;` tab `\|`), quoted cells, escaped quotes, CRLF, BOM | Alias detection for `server_seed`, `client_seed`, `nonce`, `game`/`kind`/`type`, `amount`/`wager`, `payout`, `payout_multiplier`; game params can be flat columns (`threshold`, `over`, `rows`, `risk`, `mines`, `gems`, `picks`, `drawn`, `segments`, `segment`, `target_multiplier`, `crash_point`, …) or a JSON `state` column. |
| JSONL / NDJSON | One object per line (malformed lines counted and skipped) | Same normalization as JSON. |
| Unrecognized columns | Returns `needsMapping` with columns + up to 3 sample rows | The UI opens **Map your columns**: map game, serverSeed, serverSeedHash, clientSeed, nonce, amount, payout, payoutMultiplier, state JSON, crash hash, prevHash, salt. Applying re-runs the real pipeline with the mapping. Nothing is guessed. |
| `.gz` / `.zip` | Magic bytes (`1f 8b`, `PK`), any extension | Native `DecompressionStream` with pure-JS inflate fallback; nested archives up to depth 3; unsupported members listed in the import summary. |

**Dedupe:** key is `crash|<hash>` for crash rows, `sp|<hashKey>|<clientSeed>|<nonce>` for seed-based rows (hash = `serverSeedHash` or `SHA-256(serverSeed)`), or `id|<id>` as a fallback. Duplicates across different files are skipped and counted; repeated nonces inside the same file are kept so the continuity audit can flag them.

**Status badges:** `Verified`, `Outcome mismatch` (includes hash-chain breaks, flagged `chain_break`), `Payout mismatch`, `Seed hash mismatch`, `Unrevealed seed`, `Unsupported game`. Precedence: unsupported → unrevealed → seed hash → outcome → payout.

**Nonce continuity:** per `(serverSeedHash, clientSeed)` pair: min, max, distinct count, duplicate count (sorted duplicates), missing count and gap intervals, out-of-order descents in input order.

---

## 6. Statistical layer

Floats tested are the **first float of every supported, seed-revealed bet** (including flagged ones, since they are still deterministic functions of the seeds). RTP variance uses **verified bets only**.

| Test | Definition |
| --- | --- |
| **Chi-square uniformity** | 10 and 20 equal bins of `[0,1)`. `χ² = Σ (O−E)²/E`, `df = bins − 1`, p-value = regularized upper incomplete gamma `Q(df/2, χ²/2)` (series + Lentz continued fraction). Validated against df=9: 16.919→0.05, 21.666→0.01; df=19: 30.1435→0.05, 36.1909→0.01. |
| **Kolmogorov-Smirnov** | Two-sided D on the empirical CDF; `λ = (√n + 0.12 + 0.11/√n)·D`; `p = 2 Σ_{k≥1} (−1)^{k−1} e^{−2k²λ²}` (asymptotic with finite-sample correction; documented approximation). |
| **Wald-Wolfowitz runs** | Binary above/below 0.5 (exact 0.5 excluded). `μ = 2n₁n₂/n + 1`, `σ² = 2n₁n₂(2n₁n₂ − n)/(n²(n−1))`, `z = (R − μ)/σ`, two-tailed normal p. |
| **Lag-1 autocorrelation** | Pearson r on consecutive floats; `t = r·√((n−2)/(1−r²))`, two-tailed p from the incomplete beta `I_{df/(df+t²)}(df/2, 1/2)`. |
| **RTP & variance Z-score** | For each verified bet, exact multiplier moments from its params: Dice `p = winChance/100, m = (1−edge)/p`; Limbo `p = (1−edge)/T`; Plinko binomial weights; Mines hypergeometric; Keno hypergeometric over 10-spot tables; Wheel uniform segments; Crash `p = (1−edge)/cashout`. `E = Σ amount·μ`, `Var = Σ amount²·σ²`, `Z = (returned − E)/√Var`, two-tailed normal p, verdict “Normal variance” if `p ≥ 0.01`, else “Statistical anomaly”. |

Per-game breakdown reports bets, verified, flagged, wagered, returned, actual RTP, theoretical RTP (from the same moments) and return delta.

---

## 7. Sample archives (deterministic, real parsers)

Both samples are built from one base seed (`0x5eedc0de`) as real serialized files, then parsed and audited by the Worker:

| File | Clean | Anomaly |
| --- | --- | --- |
| `stake-originals*.json` | 9,800 Stake Originals bets (Dice 3,000; Limbo 1,500; Plinko 1,500; Mines 1,500; Keno 1,300; Wheel 1,000) | same base with injections (below) |
| `roobet-dice-export.csv` (UTF-8 BOM, CRLF) | 200 dice bets, separate seed pair | same |
| `crash-chain-200.json` | 200 reverse-chain crash rounds | same |
| **Total** | **10,200** | **10,208** |

Anomaly injections, all verified by tests:

1. **1 broken seed commitment** — dedicated 1-bet pair whose `serverSeedHashed` differs from `SHA-256(serverSeed)` → `Seed hash mismatch`.
2. **3 tampered outcomes** — Dice nonce 777, Limbo nonce 333, Keno nonce 111 have recorded results altered → `Outcome mismatch` (payout audit skipped for these).
3. **2 underpaid payouts** — Plinko nonce 250 (payout × 0.7) and Mines nonce 602 (payout × 0.6) → `Payout mismatch`; total shortfall 0.59376.
4. **1 nonce gap** — Dice nonce 1500 removed from the 1–3000 sequence → gap 1500–1500, 2,999 distinct nonces.
5. **1 unrevealed seed pair** — 8 Keno bets with hash + nonce but no server seed → `Unrevealed seed`, pair unchecked.

Verified results:

| | Clean | Anomaly |
| --- | --- | --- |
| Verdict | **CRYPTOGRAPHICALLY VERIFIED** | **ANOMALIES DETECTED** |
| Verified bets | 10,200 / 10,200 (100%) | 10,194 / 10,208 (99.86%) |
| Mismatches | 0 | 6 (3 outcome, 2 payout, 1 seed hash) + 8 unrevealed |
| Seed pairs verified | 7 / 7 (+ 1/1 chain) | 2 / 9 (+ 1/1 chain; 1 broken, 1 unrevealed) |
| Actual vs expected RTP | 97.40% vs 99.00% (Z −0.88, p 0.377, Normal variance) | 97.42% vs 99.00% (Z −0.87, p 0.383) |
| Chi-square p (20 bins) | 0.5414 | 0.5361 |
| KS p / Runs p / Autocorr p | 0.7002 / 0.1640 / 0.4110 | 0.7002 / 0.1640 / 0.4110 |
| Payout delta | 0 | −0.59376 (shortfall 0.59376) |

The clean base seed was selected so the demo's statistical tests land comfortably in the healthy range; the suite asserts those p-values so a regression in the generator or tests is caught immediately.

---

## 8. Test suite & benchmark results

`node test/run-all.mjs` → **7/7 files, 114 tests passed in ~4.9–7.6 s** (measured on the build machine, Node 26; 109 core audit/crypto/parser/stats/UI tests + 5 publish-contract checks for LICENSE, package.json, .gitattributes, docs/screenshot.png and README links).

| File | Tests | Coverage |
| --- | --- | --- |
| `crypto.test.mjs` | 12 | SHA-256 vs `node:crypto` (string matrix + 200 random buffers 0–600 B); HMAC-SHA256 (10×10 key/msg matrix incl. empty, UTF-8, 63/64/65/127/128/200-byte keys + 20 binary pairs + prepared-key reuse); HMAC-SHA512 (9×8 matrix + 30 binary pairs + unkeyed boundaries); 25 official `provably-fair-audit` 1.2.0 vectors. |
| `games.test.mjs` | 24 | Independent golden vectors (generated with `node:crypto`, not the engine) for cursor blocks, 10 floats, Dice, Limbo, Plinko 8/12/16, Mines, Keno, Wheel, Crash (HMAC-SHA256 + bcgame 52-bit); table lengths, symmetry, max values and RTP for all 27 Plinko / 4 Keno / 15 Wheel combinations; Mines table values and win/bust picks; game moments. |
| `audit.test.mjs` | 23 | Clean + anomaly samples; broken hash, altered roll, under/over-paid payout, 1e-6 tolerance boundary, unrevealed, unsupported, duplicate nonce, gap interval, out-of-order, crash chain break, crash point mismatch, cross-file dedupe, forensics, range scanner (50k-vector sanity, mismatch, keno/plinko distributions, limit and inverted range errors). |
| `stats.test.mjs` | 12 | Exact chi-square p at df 9/19 critical values; chi/KS/runs/autocorr pass uniform and reject biased/clustered/alternating/smooth sequences at p<0.001; t-distribution p; normal tails; RTP Z-score on honest 5,000-bet sample (Normal variance) and cherry-picked winners (Statistical anomaly). |
| `parsers.test.mjs` | 17 | BOM UTF-8/UTF-16; CSV quotes/CRLF/empty cells/semicolon/tab; Stake array, wrapper and single-row shapes; JSONL; crash JSON & CSV; generic aliases; `needsMapping`; explicit mapping; gzip native + JS fallback; zip with skipped members; combined import + dedupe; `needsMapping` pipeline. |
| `html.test.mjs` | 22 | Bundle order, no remote assets/URLs in JS, CSP directives, network wrapper before app, CSS scoping (302 selectors), `pfa-` ID prefix & uniqueness, JSON-LD (SoftwareApplication/FAQPage/HowTo), canonical/OG/Twitter URLs, visible FAQ and export guide, feature-surface IDs, sample copy, print CSS, honest-caveat copy, MIT source link placement, plus publish contract: LICENSE, package.json, .gitattributes, 1440px docs/screenshot.png and README links. |
| `benchmark.test.mjs` | 4 | 100k mixed audit, 40k dice audit, 100k CSV parse, pure-JS HMAC throughput. |

### 100,000-bet benchmark (Node, single core, no network)

| Measurement | Result (range across runs) |
| --- | --- |
| Audit 100,000 mixed bets (40k Dice, 20k Limbo, 15k Plinko, 10k Mines, 10k Keno, 5k Wheel; 6 seed pairs) | **926–1,409 ms** (~71,000–108,000 bets/s), heap +48–73 MB; budget in test < 6,000 ms |
| Audit 40,000 Dice bets | **268–426 ms** (~94,000–149,000 bets/s) |
| Parse 100,000-row CSV | **1,022–1,527 ms** |
| Pure-JS HMAC-SHA256, prepared key, short message | **505,000–562,000 ops/s** |

Browser observations: 10,200-bet clean sample import + audit finished in **175–330 ms** (main thread remains interactive); manual scanner handled **50,000 dice nonces in 131 ms**, 5,000 Plinko nonces in 20 ms and 2,000 Keno nonces in 11 ms.

---

## 9. Browser QA (ego-browser, Chromium)

Local server `http://127.0.0.1:8797/`, driven with `ego-browser nodejs`. Published evidence is `docs/screenshot.png`; a larger local QA bundle (extra screenshots, print PDF, sample certificates) was captured during the build and is intentionally not part of this repository.

- **Desktop 1440 dark & light, default ~1234 dark:** both samples; verdict banner, 8 KPI cards, 3 SVG charts, stats grid, per-game table, seed-pair + chain tables, ledger, exports. No horizontal overflow (`scrollWidth − innerWidth = −15` = scrollbar).
- **Mobile 390 × 844:** `innerWidth 390`, `scrollWidth 390`, 0 overflowing elements; nav hidden; KPI grid 2 columns; dropzone wraps; tables scroll inside their own wrappers; header keeps logo + privacy badge + theme toggle.
- **Print emulation + PDF:** `@media print` shows `#pfa-printSheet`, hides header/main/modals; white background; 7 tables / 47 rows for the anomaly sample; `Page.printToPDF` produced a 262,546-byte PDF, visually verified.
- **Both samples:** clean → CRYPTOGRAPHICALLY VERIFIED, 10,200/10,200, 7/7 pairs, 1/1 chain, chi20 p 0.5414, runs p 0.1640, Normal variance. Anomaly → ANOMALIES DETECTED, 10,194/10,208, 6 mismatches, 14 flagged rows across all “Anomalies only” (14), Outcome (3), Payout (2), Seed hash (1), Unrevealed (8) pills; search, game filter, pair filter and seed-pair gap row verified.
- **Forensic modal:** opened from the ledger (Dice #777), inspected inputs, commitment match, HMAC hex, byte→float math, 5-step conversion, expected vs recorded cards and flags; scrolled body; closed with Escape and with the × button.
- **Real uploads:** 5 files (`stake-originals.json` 5.41 MB, copy, CSV, crash JSON, `bundle.zip` with CSV+crash) → **20,400 parsed, 10,200 imported, 10,200 duplicates skipped**, 0 mismatches. `.json.gz` upload (330 KB) → 10,000 bets verified. Unrecognized `mystery-dice.csv` (columns `kind, ss, ssh, cs, n, amt, pay, st`) opened the mapper, mapped 8 fields, re-audited → 60/60 verified.
- **Scanner tab:** 50,000 dice nonces verified with commitment, chi p 0.9614, KS 0.4229, runs 0.1992, distribution p 0.6553, observed RTP 98.55% vs 99.00%; mismatched hash → SEED HASH MISMATCH; Plinko 5,000 (13 buckets) and Keno 2,000 (11 hit bins) scans; 200,000-nonce limit message.
- **Exports:** clean certificate 9,335 B (7 pairs, 0 flagged, no `serverSeed` key, file SHA-256s), clean CSV 10,201 lines; anomaly certificate 17,879 B (14 flagged, gap recorded, no raw seeds), anomalies CSV 15 lines, full anomaly CSV 10,209 lines; print button invoked `window.print` once with a populated print sheet.
- **IndexedDB:** save notice appeared, reload restored the anomaly audit with “Restored the last audit from this browser… Nothing was re-uploaded”, two-step wipe showed “Click again to wipe” → “Saved audit wiped…”, reload showed the empty state.
- **Throughout:** `window.__pfaNet = { calls: 0, bytes: 0 }`, header badge “100% Local — 0 bytes uploaded · net calls: 0”, `window.__pfaErrors = []` (zero console errors, zero unhandled rejections).

---

## 10. Honest caveats & limits

- **Statistics are evidence, not proof.** A fair RNG fails a 5% test about 1 in 20 times; running several tests on several games multiplies false positives. The UI shows p-values, not only badges. The RTP Z-score assumes amounts and game parameters were fixed in advance and ignores optional stopping/selection — a cherry-picked set of verified winning rounds produces a “Statistical anomaly” verdict (this is demonstrated by a test), which is a property of the statistic, not of tampering.
- **An outcome match is not proof of pre-commitment on its own.** It proves the result follows from the revealed seeds and nonce; the SHA-256 commitment check is what ties those seeds to what was published before play. The tool cannot detect a seed chosen dishonestly before the fact, incomplete account statements, or deposit/withdrawal issues.
- **Archive schema drift is real.** The parsers are alias-tolerant and the mapper covers unknowns, but only the documented Stake-style shape, the documented generic crash chain and the sample/generated archives are tested end-to-end. Live exports from other venues may need additional aliases or game-state fields.
- **Games not covered:** slots, blackjack, roulette, video poker, hilo, baccarat, diamond poker, etc. are counted as `Unsupported game` with exact per-name counts, never guessed.
- **Crash/Slide:** the generic chain uses `HMAC-SHA256(salt, hash)` with the survival curve; the `bcgame` 52-bit HMAC-SHA512 variant exists as a mode but is not claimed to be bit-exact against every operator's private variant. "Slide" is routed through the same crash-family salted-HMAC path — no separate Slide table is implemented.
- **Mines payout audit relies on recorded player picks.** Without `picks`, the mine layout is verified but the multiplier is computed for the recorded `gems` target; the modal notes when payout audit was skipped.
- **Missing game params** (e.g. Dice threshold, Limbo target, Plinko rows/risk) leave the outcome verifiable but skip the payout check; bet state then carries no payout flag. Sample and test fixtures always include params.
- **Scale:** the scanner is capped at 100,000 nonces per run; IndexedDB auto-save is skipped above 25,000 bets; the ledger renders 100 rows per page (200 more per click). 100,000-bet archives were benchmarked in Node and in the Worker only via the 10.2k sample uploads — the full 100k browser UI path was not exercised with a 100k file.
- **Seed handling:** raw server seeds stay in this tab (and in the local IndexedDB record if auto-save is on); they are deliberately excluded from the certificate, CSVs and print report. Client seeds are included in exports for reproducibility. Rotate any seed pair you consider sensitive.
- **Not legal, financial or gambling advice.** The tool audits math and publishes p-values; it does not establish misconduct or a legal claim.
- **Deliberately out of scope here:** no server deployment (that is handled separately from the published source), no GitHub releases, and no network calls of any kind inside the tool.

---

## 11. License

MIT © 2026 Kuldar-K. See `LICENSE`.
