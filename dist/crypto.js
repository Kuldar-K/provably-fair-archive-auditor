/* PFA Crypto — pure-JS synchronous SHA-256, HMAC-SHA256 (with precomputed
 * ipad/opad midstate cache for per-serverSeed reuse) and HMAC-SHA512.
 *
 * No WebCrypto, no promises, no dependencies. Identical output to Node's
 * node:crypto (cross-checked bit-for-bit in test/crypto.test.mjs).
 * UMD: browser global PFA.Crypto, Node module.exports.
 */
(function (global) {
  'use strict';

  /* ------------------------------------------------------------------ utils */

  function utf8Bytes(str) {
    str = String(str);
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) {
        out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        var c2 = str.charCodeAt(i + 1);
        if (c2 >= 0xdc00 && c2 <= 0xdfff) {
          var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
          out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
          i++;
        } else {
          out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
        }
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      }
    }
    return new Uint8Array(out);
  }

  function toBytes(x) {
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (x && x.buffer instanceof ArrayBuffer) return new Uint8Array(x.buffer, x.byteOffset || 0, x.byteLength);
    if (typeof x === 'string') return utf8Bytes(x);
    throw new TypeError('Expected string, Uint8Array or ArrayBuffer');
  }

  var HEX = '0123456789abcdef';
  function bytesToHex(u8) {
    var s = '';
    for (var i = 0; i < u8.length; i++) {
      s += HEX[u8[i] >> 4] + HEX[u8[i] & 15];
    }
    return s;
  }

  function hexToBytes(hex) {
    hex = String(hex).trim();
    if (hex.length % 2) hex = '0' + hex;
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) {
      var v = parseInt(hex.substr(i * 2, 2), 16);
      if (isNaN(v)) throw new Error('Invalid hex string');
      out[i] = v;
    }
    return out;
  }

  /* ---------------------------------------------------------------- SHA-256 */

  var K256 = new Int32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  var W256 = new Int32Array(64);

  function sha256Init() {
    return new Int32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]);
  }

  /* Compress one 64-byte block at data[off] into the 8-word state H. */
  function sha256Block(H, data, off) {
    var i, x, y, s0, s1, t1, t2, S0, S1, ch, maj;
    for (i = 0; i < 16; i++) {
      var j = off + (i << 2);
      W256[i] = (data[j] << 24) | (data[j + 1] << 16) | (data[j + 2] << 8) | data[j + 3];
    }
    for (i = 16; i < 64; i++) {
      x = W256[i - 15]; y = W256[i - 2];
      s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      W256[i] = (W256[i - 16] + s0 + W256[i - 7] + s1) | 0;
    }
    var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (i = 0; i < 64; i++) {
      S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      ch = (e & f) ^ (~e & g);
      t1 = (h + S1 + ch + K256[i] + W256[i]) | 0;
      S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      maj = (a & b) ^ (a & c) ^ (b & c);
      t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }

  function wordsToBytes(H) {
    var out = new Uint8Array(32);
    for (var i = 0; i < 8; i++) {
      var w = H[i];
      out[i * 4] = w >>> 24; out[i * 4 + 1] = (w >>> 16) & 255;
      out[i * 4 + 2] = (w >>> 8) & 255; out[i * 4 + 3] = w & 255;
    }
    return out;
  }

  /* Absolute bit length of the whole hashed message, spread over 8 bytes. */
  function writeLen64(pad, p, totalBytes) {
    var bits = totalBytes * 8;
    var hi = Math.floor(bits / 4294967296);
    var lo = bits >>> 0;
    pad[p] = (hi >>> 24) & 255; pad[p + 1] = (hi >>> 16) & 255;
    pad[p + 2] = (hi >>> 8) & 255; pad[p + 3] = hi & 255;
    pad[p + 4] = (lo >>> 24) & 255; pad[p + 5] = (lo >>> 16) & 255;
    pad[p + 6] = (lo >>> 8) & 255; pad[p + 7] = lo & 255;
  }

  function sha256(input) {
    var msg = toBytes(input);
    var H = sha256Init();
    var len = msg.length, off = 0;
    while (len - off >= 64) { sha256Block(H, msg, off); off += 64; }
    var rem = len - off;
    var padLen = rem < 56 ? 64 : 128;
    var pad = new Uint8Array(padLen);
    pad.set(msg.subarray(off, len), 0);
    pad[rem] = 0x80;
    writeLen64(pad, padLen - 8, len);
    sha256Block(H, pad, 0);
    if (padLen === 128) sha256Block(H, pad, 64);
    return wordsToBytes(H);
  }

  function sha256Hex(input) {
    return bytesToHex(sha256(input));
  }

  /* ----------------------------------------------------------- HMAC-SHA256 */

  /* Precompute the ipad/opad midstates for a key. The returned object can be
   * reused for every message keyed with the same server seed. */
  function hmacSha256Prepare(key) {
    var k = toBytes(key);
    if (k.length > 64) k = sha256(k);
    var ipad = new Uint8Array(64), opad = new Uint8Array(64);
    var i;
    for (i = 0; i < 64; i++) {
      var kb = i < k.length ? k[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }
    var inner = sha256Init(), outer = sha256Init();
    sha256Block(inner, ipad, 0);
    sha256Block(outer, opad, 0);
    return { inner: inner, outer: outer };
  }

  /* HMAC-SHA256 with a prepared key: 2 state copies + message blocks +
   * one fixed outer block (32-byte digest + padding at byte 32, bitlen 768). */
  function hmacSha256Prepared(pre, message) {
    var msg = typeof message === 'string' ? utf8Bytes(message) : toBytes(message);
    var H = new Int32Array(pre.inner);
    var len = msg.length, off = 0;
    while (len - off >= 64) { sha256Block(H, msg, off); off += 64; }
    var rem = len - off;
    var padLen = rem < 56 ? 64 : 128;
    var pad = new Uint8Array(padLen);
    pad.set(msg.subarray(off, len), 0);
    pad[rem] = 0x80;
    writeLen64(pad, padLen - 8, 64 + len);
    sha256Block(H, pad, 0);
    if (padLen === 128) sha256Block(H, pad, 64);

    var H2 = new Int32Array(pre.outer);
    var outerBlock = new Uint8Array(64);
    for (var i = 0; i < 8; i++) {
      var w = H[i];
      outerBlock[i * 4] = w >>> 24; outerBlock[i * 4 + 1] = (w >>> 16) & 255;
      outerBlock[i * 4 + 2] = (w >>> 8) & 255; outerBlock[i * 4 + 3] = w & 255;
    }
    outerBlock[32] = 0x80;
    /* 32-byte inner digest hashed in the outer context: (64 + 32) * 8 = 768 bits */
    outerBlock[62] = 0x03; outerBlock[63] = 0x00;
    sha256Block(H2, outerBlock, 0);
    return wordsToBytes(H2);
  }

  function hmacSha256(key, message) {
    return hmacSha256Prepared(hmacSha256Prepare(key), message);
  }

  function hmacSha256Hex(key, message) {
    return bytesToHex(hmacSha256(key, message));
  }

  /* ----------------------------------------------------------- SHA-512 family
   * Implemented with BigInt (80 rounds) — only used for BC.Game-style salted
   * crash chains and tests, never in the 100k per-bet hot path. */

  var MASK64 = (1n << 64n) - 1n;
  var K512 = [
    0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
    0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
    0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
    0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
    0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
    0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
    0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
    0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
    0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
    0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
    0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
    0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
    0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
    0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
    0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
    0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
    0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
    0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
  ];

  function rotr64(x, n) {
    return ((x >> n) | (x << (64n - n))) & MASK64;
  }

  function sha512(input) {
    var msg = toBytes(input);
    var H = [
      0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
      0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
    ];
    var len = msg.length;
    var padLen = (len % 128 < 112) ? 128 : 256;
    var total = len - (len % 128) + padLen;
    // build full padded message
    var padded = new Uint8Array(total);
    padded.set(msg, 0);
    padded[len] = 0x80;
    var lenBits = BigInt(len) * 8n;
    for (var k = 0; k < 16; k++) {
      padded[total - 1 - k] = Number((lenBits >> BigInt(8 * k)) & 255n);
    }
    var W = new Array(80);
    for (var off = 0; off < total; off += 128) {
      var i;
      for (i = 0; i < 16; i++) {
        var v = 0n;
        for (var b = 0; b < 8; b++) v = (v << 8n) | BigInt(padded[off + i * 8 + b]);
        W[i] = v;
      }
      for (i = 16; i < 80; i++) {
        var s0 = rotr64(W[i - 15], 1n) ^ rotr64(W[i - 15], 8n) ^ (W[i - 15] >> 7n);
        var s1 = rotr64(W[i - 2], 19n) ^ rotr64(W[i - 2], 61n) ^ (W[i - 2] >> 6n);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) & MASK64;
      }
      var a = H[0], bb = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 80; i++) {
        var S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
        var ch = (e & f) ^ ((~e & MASK64) & g);
        var t1 = (h + S1 + ch + K512[i] + W[i]) & MASK64;
        var S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
        var maj = (a & bb) ^ (a & c) ^ (bb & c);
        var t2 = (S0 + maj) & MASK64;
        h = g; g = f; f = e; e = (d + t1) & MASK64; d = c; c = bb; bb = a; a = (t1 + t2) & MASK64;
      }
      H[0] = (H[0] + a) & MASK64; H[1] = (H[1] + bb) & MASK64; H[2] = (H[2] + c) & MASK64; H[3] = (H[3] + d) & MASK64;
      H[4] = (H[4] + e) & MASK64; H[5] = (H[5] + f) & MASK64; H[6] = (H[6] + g) & MASK64; H[7] = (H[7] + h) & MASK64;
    }
    var out = new Uint8Array(64);
    for (var w = 0; w < 8; w++) {
      for (var j = 7; j >= 0; j--) {
        out[w * 8 + j] = Number(H[w] & 255n);
        H[w] >>= 8n;
      }
    }
    return out;
  }

  function hmacSha512(key, message) {
    var k = toBytes(key);
    if (k.length > 128) k = sha512(k);
    var ipad = new Uint8Array(128), opad = new Uint8Array(128);
    for (var i = 0; i < 128; i++) {
      var kb = i < k.length ? k[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }
    var msg = typeof message === 'string' ? utf8Bytes(message) : toBytes(message);
    var inner = new Uint8Array(128 + msg.length);
    inner.set(ipad, 0); inner.set(msg, 128);
    var innerHash = sha512(inner);
    var outer = new Uint8Array(128 + 64);
    outer.set(opad, 0); outer.set(innerHash, 128);
    return sha512(outer);
  }

  function hmacSha512Hex(key, message) {
    return bytesToHex(hmacSha512(key, message));
  }

  var api = {
    utf8Bytes: utf8Bytes,
    toBytes: toBytes,
    bytesToHex: bytesToHex,
    hexToBytes: hexToBytes,
    sha256: sha256,
    sha256Hex: sha256Hex,
    sha512: sha512,
    hmacSha256Prepare: hmacSha256Prepare,
    hmacSha256Prepared: hmacSha256Prepared,
    hmacSha256: hmacSha256,
    hmacSha256Hex: hmacSha256Hex,
    hmacSha512: hmacSha512,
    hmacSha512Hex: hmacSha512Hex
  };

  global.PFA = global.PFA || {};
  global.PFA.Crypto = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : (typeof globalThis !== 'undefined' ? globalThis : this));
