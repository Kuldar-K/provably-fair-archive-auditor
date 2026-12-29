/* PFA Archive — zero-dependency GZIP / ZIP reader.
 * Uses the browser's native DecompressionStream when it supports the format,
 * with a pure-JS raw-inflate fallback for older engines (and Node < 21).
 * No network access, no external libraries. */
(function (global) {
  'use strict';

  var hasNativeDeflateRaw = false, hasNativeGzip = false;
  try { new DecompressionStream('deflate-raw'); hasNativeDeflateRaw = true; } catch (e) {}
  try { new DecompressionStream('gzip'); hasNativeGzip = true; } catch (e) {}

  function u8(x) {
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (x && x.buffer instanceof ArrayBuffer) return new Uint8Array(x.buffer, x.byteOffset || 0, x.byteLength);
    throw new TypeError('Expected bytes');
  }

  async function nativeInflate(bytes, fmt) {
    var ds = new DecompressionStream(fmt);
    var stream = new Blob([bytes]).stream().pipeThrough(ds);
    var buf = await new Response(stream).arrayBuffer();
    return new Uint8Array(buf);
  }

  /* ---------------- pure-JS raw inflate (RFC 1951) ---------------- */
  var LBASE = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
  var LEXT  = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
  var DBASE = [1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
  var DEXT  = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];
  var CLORDER = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];

  function inflateRawJS(src) {
    src = u8(src);
    var bitPos = 0;
    function readBit() {
      var byte = bitPos >> 3;
      if (byte >= src.length) throw new Error('inflate: unexpected end of input');
      var b = (src[byte] >> (bitPos & 7)) & 1;
      bitPos++;
      return b;
    }
    function readBits(n) {
      var v = 0;
      for (var i = 0; i < n; i++) v |= readBit() << i;
      return v;
    }
    var out = new Uint8Array(Math.max(1024, src.length * 4));
    var outLen = 0;
    function ensure(n) {
      if (outLen + n > out.length) {
        var nb = new Uint8Array(Math.max(out.length * 2, outLen + n + 64));
        nb.set(out.subarray(0, outLen));
        out = nb;
      }
    }
    function buildHuff(lengths, n) {
      var counts = new Int32Array(16), i;
      for (i = 0; i < n; i++) counts[lengths[i]]++;
      counts[0] = 0;
      var offs = new Int32Array(16), total = 0;
      for (i = 1; i < 16; i++) { offs[i] = total; total += counts[i]; }
      var symbols = new Int32Array(total);
      for (i = 0; i < n; i++) if (lengths[i]) symbols[offs[lengths[i]]++] = i;
      return { counts: counts, symbols: symbols };
    }
    function decodeSym(h) {
      var code = 0, first = 0, index = 0;
      for (var len = 1; len < 16; len++) {
        code |= readBit();
        var count = h.counts[len];
        if (code - first < count) return h.symbols[index + (code - first)];
        index += count; first += count; first <<= 1; code <<= 1;
      }
      throw new Error('inflate: invalid huffman code');
    }
    function inflateBlock(lit, dist) {
      for (;;) {
        var sym = decodeSym(lit);
        if (sym < 256) { ensure(1); out[outLen++] = sym; }
        else if (sym === 256) return;
        else {
          var li = sym - 257;
          if (li >= 29) throw new Error('inflate: bad length symbol');
          var len = LBASE[li] + (LEXT[li] ? readBits(LEXT[li]) : 0);
          var di = decodeSym(dist);
          if (di >= 30) throw new Error('inflate: bad distance symbol');
          var d = DBASE[di] + (DEXT[di] ? readBits(DEXT[di]) : 0);
          if (d > outLen) throw new Error('inflate: distance too far back');
          ensure(len);
          for (var k = 0; k < len; k++) { out[outLen] = out[outLen - d]; outLen++; }
        }
      }
    }
    var fixedLit = null, fixedDist = null;
    function getFixed() {
      if (fixedLit) return;
      var ll = new Uint8Array(288), dl = new Uint8Array(32), i;
      for (i = 0; i < 144; i++) ll[i] = 8;
      for (; i < 256; i++) ll[i] = 9;
      for (; i < 280; i++) ll[i] = 7;
      for (; i < 288; i++) ll[i] = 8;
      for (i = 0; i < 32; i++) dl[i] = 5;
      fixedLit = buildHuff(ll, 288); fixedDist = buildHuff(dl, 32);
    }
    var last, type;
    do {
      last = readBit();
      type = readBits(2);
      if (type === 0) {
        bitPos = (bitPos + 7) & ~7;
        var p = bitPos >> 3;
        if (p + 4 > src.length) throw new Error('inflate: truncated stored block');
        var len = src[p] | (src[p + 1] << 8);
        var nlen = src[p + 2] | (src[p + 3] << 8);
        if ((len ^ 0xffff) !== nlen) throw new Error('inflate: stored block length mismatch');
        p += 4; bitPos = p << 3;
        if (p + len > src.length) throw new Error('inflate: truncated stored data');
        ensure(len);
        out.set(src.subarray(p, p + len), outLen); outLen += len; bitPos += len << 3;
      } else if (type === 1) {
        getFixed(); inflateBlock(fixedLit, fixedDist);
      } else if (type === 2) {
        var hlit = readBits(5) + 257, hdist = readBits(5) + 1, hclen = readBits(4) + 4;
        var cl = new Uint8Array(19), i;
        for (i = 0; i < hclen; i++) cl[CLORDER[i]] = readBits(3);
        var clh = buildHuff(cl, 19);
        var lens = new Uint8Array(hlit + hdist), idx = 0;
        while (idx < hlit + hdist) {
          var s = decodeSym(clh);
          if (s < 16) lens[idx++] = s;
          else {
            var rep, val = 0;
            if (s === 16) { if (idx === 0) throw new Error('inflate: bad repeat'); val = lens[idx - 1]; rep = 3 + readBits(2); }
            else if (s === 17) rep = 3 + readBits(3);
            else rep = 11 + readBits(7);
            while (rep-- > 0) { if (idx >= lens.length) throw new Error('inflate: too many lengths'); lens[idx++] = val; }
          }
        }
        var lit = buildHuff(lens.subarray(0, hlit), hlit);
        var dist = buildHuff(lens.subarray(hlit), hdist);
        inflateBlock(lit, dist);
      } else {
        throw new Error('inflate: invalid block type');
      }
    } while (!last);
    return out.slice(0, outLen);
  }

  async function inflateRaw(bytes) {
    bytes = u8(bytes);
    if (hasNativeDeflateRaw) {
      try { return await nativeInflate(bytes, 'deflate-raw'); } catch (e) { /* fall through */ }
    }
    return inflateRawJS(bytes);
  }

  function gzipHeaderLength(b) {
    if (b.length < 10 || b[0] !== 0x1f || b[1] !== 0x8b) throw new Error('Not a gzip stream');
    var flg = b[3], p = 10;
    if (flg & 4) { var xlen = b[p] | (b[p + 1] << 8); p += 2 + xlen; }          // FEXTRA
    if (flg & 8) { while (p < b.length && b[p] !== 0) p++; p++; }              // FNAME
    if (flg & 16) { while (p < b.length && b[p] !== 0) p++; p++; }             // FCOMMENT
    if (flg & 2) p += 2;                                                        // FHCRC
    return p;
  }

  async function gunzip(bytes) {
    bytes = u8(bytes);
    if (hasNativeGzip) {
      try { return await nativeInflate(bytes, 'gzip'); } catch (e) { /* fall through */ }
    }
    var start = gzipHeaderLength(bytes);
    return inflateRawJS(bytes.subarray(start));
  }

  /* ---------------- ZIP (central directory) ---------------- */
  function rd16(b, o) { return b[o] | (b[o + 1] << 8); }
  function rd32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 16777216; }

  function findEOCD(b) {
    var min = Math.max(0, b.length - 65557);
    for (var i = b.length - 22; i >= min; i--) {
      if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) return i;
    }
    return -1;
  }

  function decodeName(bytes) {
    if (typeof TextDecoder !== 'undefined') {
      try { return new TextDecoder('utf-8').decode(bytes); } catch (e) {}
    }
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return s;
  }

  async function readZip(bytes) {
    bytes = u8(bytes);
    var eocd = findEOCD(bytes);
    if (eocd < 0) throw new Error('Not a ZIP archive (no end-of-central-directory record)');
    var count = rd16(bytes, eocd + 10);
    var cdOffset = rd32(bytes, eocd + 16);
    var p = cdOffset, entries = [], skipped = [];
    for (var i = 0; i < count; i++) {
      if (p + 46 > bytes.length || rd32(bytes, p) !== 0x02014b50) throw new Error('Corrupt ZIP central directory');
      var method = rd16(bytes, p + 10);
      var compSize = rd32(bytes, p + 20);
      var uncompSize = rd32(bytes, p + 24);
      var nameLen = rd16(bytes, p + 28);
      var extraLen = rd16(bytes, p + 30);
      var commentLen = rd16(bytes, p + 32);
      var localOff = rd32(bytes, p + 42);
      var name = decodeName(bytes.subarray(p + 46, p + 46 + nameLen));
      p += 46 + nameLen + extraLen + commentLen;
      if (/\/$/.test(name)) continue; // directory entry
      if (compSize === 0xffffffff || localOff === 0xffffffff) { skipped.push({ name: name, reason: 'zip64 entries are not supported' }); continue; }
      if (localOff + 30 > bytes.length || rd32(bytes, localOff) !== 0x04034b50) { skipped.push({ name: name, reason: 'bad local header' }); continue; }
      var lNameLen = rd16(bytes, localOff + 26);
      var lExtraLen = rd16(bytes, localOff + 28);
      var dataStart = localOff + 30 + lNameLen + lExtraLen;
      var comp = bytes.subarray(dataStart, dataStart + compSize);
      try {
        var data;
        if (method === 0) data = comp.slice();
        else if (method === 8) data = await inflateRaw(comp);
        else { skipped.push({ name: name, reason: 'unsupported compression method ' + method }); continue; }
        entries.push({ name: name, data: data, size: data.length });
      } catch (err) {
        skipped.push({ name: name, reason: String(err && err.message || err) });
      }
    }
    return { entries: entries, skipped: skipped };
  }

  function extOf(name) {
    var m = /\.([a-z0-9]+)$/i.exec(name);
    return m ? m[1].toLowerCase() : '';
  }

  var TEXT_EXT = { txt: 1, log: 1, csv: 1, tsv: 1, json: 1, jsonl: 1, ndjson: 1, '': 1 };

  /* Expand uploaded files: text formats stay as bytes; .gz/.zip are unpacked
   * recursively (nested archives up to depth 3). Unsupported members are
   * reported in `skipped`, never silently dropped. */
  async function expandFiles(files, depth) {
    depth = depth || 0;
    var out = [], skipped = [];
    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      var bytes = u8(f.bytes);
      var name = f.name || ('file' + (i + 1));
      var ext = extOf(name);
      if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
        // gzip (whatever the extension says)
        try {
          var inner = await gunzip(bytes);
          var innerName = name.replace(/\.gz$/i, '') || 'gunzipped';
          if (!/\.(txt|log|csv|tsv|json|jsonl|ndjson|zip|gz)$/i.test(innerName)) innerName = innerName.replace(/\.[a-z0-9]+$/i, '') + '.json';
          var res = await expandFiles([{ name: innerName, bytes: inner }], depth + 1);
          out = out.concat(res.files); skipped = skipped.concat(res.skipped);
        } catch (e) { skipped.push({ name: name, reason: 'gzip: ' + (e && e.message || e) }); }
      } else if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && (bytes[2] === 0x03 || bytes[2] === 0x05)) {
        if (depth >= 3) { skipped.push({ name: name, reason: 'nested archive depth limit reached' }); continue; }
        try {
          var zip = await readZip(bytes);
          var innerFiles = [];
          for (var k = 0; k < zip.entries.length; k++) {
            var en = zip.entries[k];
            var e = extOf(en.name);
            if (e === 'zip' || e === 'gz') innerFiles.push({ name: en.name, bytes: en.data });
            else if (TEXT_EXT[e]) innerFiles.push({ name: en.name, bytes: en.data });
            else skipped.push({ name: name + '!' + en.name, reason: 'unsupported file type inside archive' });
          }
          for (var s = 0; s < zip.skipped.length; s++) skipped.push({ name: name + '!' + zip.skipped[s].name, reason: zip.skipped[s].reason });
          var res2 = await expandFiles(innerFiles, depth + 1);
          out = out.concat(res2.files); skipped = skipped.concat(res2.skipped);
        } catch (e2) { skipped.push({ name: name, reason: 'zip: ' + (e2 && e2.message || e2) }); }
      } else if (TEXT_EXT[ext]) {
        out.push({ name: name, bytes: bytes });
      } else {
        skipped.push({ name: name, reason: 'unsupported file type .' + ext });
      }
    }
    return { files: out, skipped: skipped };
  }

  global.PFA = global.PFA || {};
  global.PFA.Archive = {
    inflateRawJS: inflateRawJS,
    inflateRaw: inflateRaw,
    gunzip: gunzip,
    readZip: readZip,
    expandFiles: expandFiles,
    capabilities: function () { return { nativeDeflateRaw: hasNativeDeflateRaw, nativeGzip: hasNativeGzip }; }
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = global.PFA.Archive;
})(typeof self !== 'undefined' ? self : (typeof globalThis !== 'undefined' ? globalThis : this));
