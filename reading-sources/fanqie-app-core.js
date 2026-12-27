/* SPDX-License-Identifier: GPL-3.0-or-later
 * Fanqie App protocol adapter for Legado, 2026-12-27 (v2).
 *
 * Signature layout (x-argus/x-ladon/x-khronos/x-gorgon/x-helios/x-medusa,
 * ticket selection, current query pairs) ported to ES5 from openfanqie 0.1.0
 * (https://github.com/J3n5en/openfanqie); its signing code derives from
 * naiyQAQ/fanqie-assistant (GPL-3.0).
 * Anonymous device registration and Legado bridge retained from the
 * 2026-10-30 direct-source adapter.
 *
 * No BigInt, no WebCrypto, no Buffer: 64-bit arithmetic uses 32-bit pairs and
 * all byte buffers are plain arrays so Legado's Rhino engine can run it.
 */
var FQApp = (function () {
  function hex(a) { var s = ''; for (var i = 0; i < a.length; i++) s += ('0' + (a[i] & 255).toString(16)).slice(-2); return s; }
  function unhex(s) { var a = []; for (var i = 0; i < s.length; i += 2) a.push(parseInt(s.substr(i, 2), 16)); return a; }
  function zeros(n) { var a = []; while (n-- > 0) a.push(0); return a; }
  function b64(a) {
    var t = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', s = '';
    for (var i = 0; i < a.length; i += 3) { var n = (a[i] << 16) | ((a[i + 1] || 0) << 8) | (a[i + 2] || 0); s += t.charAt(n >>> 18 & 63) + t.charAt(n >>> 12 & 63) + (i + 1 < a.length ? t.charAt(n >>> 6 & 63) : '=') + (i + 2 < a.length ? t.charAt(n & 63) : '='); }
    return s;
  }
  function unb64(s) {
    var t = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', a = [], n = 0, bits = 0;
    s = String(s).replace(/\s/g, '');
    for (var i = 0; i < s.length; i++) { var v = t.indexOf(s.charAt(i)); if (v < 0) continue; n = (n << 6) | v; bits += 6; if (bits >= 8) { bits -= 8; a.push(n >>> bits & 255); } }
    return a;
  }
  function pad(a) { var n = 16 - a.length % 16, b = a.slice(); for (var i = 0; i < n; i++) b.push(n); return b; }
  function rol(x, n) { n &= 31; x = x >>> 0; if (!n) return x; return ((x << n) | (x >>> (32 - n))) >>> 0; }
  function ror32(x, n) { n &= 31; x = x >>> 0; if (!n) return x; return ((x >>> n) | (x << (32 - n))) >>> 0; }
  function read32(a, p) { return (a[p] | a[p + 1] << 8 | a[p + 2] << 16 | a[p + 3] << 24) >>> 0; }
  function read32be(a, p) { return ((a[p] << 24) | (a[p + 1] << 16) | (a[p + 2] << 8) | a[p + 3]) >>> 0; }
  function longAt(a, p) { return [read32(a, p), read32(a, p + 4)]; }
  function longBytes(v) { var a = []; for (var i = 0; i < 2; i++) for (var j = 0; j < 4; j++) a.push(v[i] >>> (j * 8) & 255); return a; }
  function xor(a, b) { return [(a[0] ^ b[0]) >>> 0, (a[1] ^ b[1]) >>> 0]; }
  function and(a, b) { return [(a[0] & b[0]) >>> 0, (a[1] & b[1]) >>> 0]; }
  function add(a, b) { var n = (a[0] >>> 0) + (b[0] >>> 0); return [n >>> 0, ((a[1] >>> 0) + (b[1] >>> 0) + (n >= 4294967296 ? 1 : 0)) >>> 0]; }
  function ror64(a, n) { n &= 63; if (n >= 32) { a = [a[1], a[0]]; n -= 32; } if (!n) return a.slice(); return [((a[0] >>> n) | (a[1] << (32 - n))) >>> 0, ((a[1] >>> n) | (a[0] << (32 - n))) >>> 0]; }
  function le32(v) { v = v >>> 0; return [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255]; }
  function be32(v) { v = v >>> 0; return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; }
  function bitReverse(v) { var r = 0; for (var i = 0; i < 8; i++) r = ((r << 1) | ((v >> i) & 1)) & 255; return r; }
  function leDecimal(s) { var out = []; for (var i = 0; i < 8; i++) { var next = '', rem = 0; for (var j = 0; j < s.length; j++) { var n = rem * 10 + Number(s.charAt(j)), q = Math.floor(n / 256); rem = n % 256; if (next || q) next += q; } out.push(rem); s = next || '0'; } return out; }

  function sm3(a) {
    var m = a.slice(), bitLength = a.length * 8, state = [0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e];
    m.push(128); while (m.length % 64 !== 56) m.push(0);
    var len = zeros(8); for (var j = 7; j >= 0; j--) { len[j] = bitLength % 256; bitLength = Math.floor(bitLength / 256); } m = m.concat(len);
    for (var offset = 0; offset < m.length; offset += 64) {
      var w = [], ewords = [];
      for (var i = 0; i < 16; i++) { var p = offset + i * 4; w[i] = (m[p] << 24) | (m[p + 1] << 16) | (m[p + 2] << 8) | m[p + 3]; }
      for (i = 16; i < 68; i++) { var v = w[i - 16] ^ w[i - 9] ^ rol(w[i - 3], 15); w[i] = v ^ rol(v, 15) ^ rol(v, 23) ^ rol(w[i - 13], 7) ^ w[i - 6]; }
      for (i = 0; i < 64; i++) ewords[i] = w[i] ^ w[i + 4];
      var A = state[0], B = state[1], C = state[2], D = state[3], E = state[4], F = state[5], G = state[6], HH = state[7];
      for (i = 0; i < 64; i++) {
        var ss1 = rol((rol(A, 12) + E + rol(i < 16 ? 0x79cc4519 : 0x7a879d8a, i)) | 0, 7), ss2 = ss1 ^ rol(A, 12);
        var tt1 = ((i < 16 ? A ^ B ^ C : (A & B) | (A & C) | (B & C)) + D + ss2 + ewords[i]) | 0;
        var tt2 = ((i < 16 ? E ^ F ^ G : (E & F) | (~E & G)) + HH + ss1 + w[i]) | 0;
        D = C; C = rol(B, 9); B = A; A = tt1; HH = G; G = rol(F, 19); F = E; E = tt2 ^ rol(tt2, 9) ^ rol(tt2, 17);
      }
      var end = [A, B, C, D, E, F, G, HH]; for (i = 0; i < 8; i++) state[i] ^= end[i];
    }
    var out = []; for (var k = 0; k < 8; k++) out.push(state[k] >>> 24, state[k] >>> 16 & 255, state[k] >>> 8 & 255, state[k] & 255); return out;
  }

  // ---- constants (ported from openfanqie/src/sign/const.js) ----
  var SBOX_B64 = '+n0Ia5xZs0sEXznQOEqRmQBnpiCf9U2Ccybu3xhmgzOAAxn72f6uqqmwUsYL83klTni0NqxdGieeiNu9PGPsSRXBMB/cuFbUbM3KCUPINaPvHvSW0vwOcnuUhNHqRVpiAj/TEoE0K91+5ijypUYTATsh9mE3KSoN7Yyvv51cuyR2D3XkU4nhmI2xmmVwT1RMWKtub4sjxAcRDLrPoKSO2AU9FLLadMPX577Wf95IFj6FkKFVt3dCIsmGUC4X+WQxLJvxbRxEaOPpqJOXyzJX6+Vxaq3AzMfF/WAdoi1Hp+JRaV56zgpBtpWP97mH4DoGEIq1+FvV8LyS/3wvwugbQOwb2r26mJEMsiuDQTRn+wrYdrVGBVlhI3WQhyrjUBVMrLF5667llUcEaPCGPVGLD8qO5LlO8hKCvA7V9+8oJc9bXelqVQLhM76T5/WtnT45JKji+hdX0HoNCDDWuKON/QeaxB5uImSX0h2wv0VmP2zd2yeApxHcpsVS+MC2yFwAc2B7oBkTqsk1SEvTpM2fmfMQREBUfin0Bh+iq6EvPPavhWI2IX9e3yAas7Tm/3KEj2UmlFp36kN4x0rMLBRrxuh0U/zUHM4xcAMYjJY4MonxOl/X+alpt2M3WMI7w3HLnpIBigtNiJu7T21v4P6lSd5WFgntnMEt7oF92XzRLkJbTcGmXepE/UVOG6E/0YnhfS+q26utWcuxzpooyeD2cDlK1/8w9d28VzsRjbLuALbmGlp8+d7EzS6Au7lMpZ+ECMZvQmzwJ+eLOpxR+2chdUExp8ogQyq3v9l68rX4jCwjg0+PYKAEEzcU4wHFY2ZcdIHfWL1okD3SszT0GZMyKdZJrg1L2AeerB4tC0C4crp2EHGo5FYdSP7lwkeR2ocmnR+Ia8CYviUJlzOjhRZef9xuVOn3qcjow3fQgivsAmKKkg4+sA8F8/GWeDiGNhg8JM8KtFPMYWWkx5TVFX5t73kiNRJqjlIGVXtGZFCV4gzt0xcDopuZ6xz8r9Rzafpf9ywev8jh8592gHFIqpStZPuJxmDDMrNN0uBE3V+oscdoIzTJbRJ/t+sVvqnReJOgDJKk10fjisJwqyZBmnmn2BSFj8BvVtCMEbkuPOKdzw7eA11GPs04Qw8zWtkaZWwiO/wwpojqN6K0jY5RnNZA7vn4hPSul+nKCkVnVwQvg1zVxcSCtqORmB9KrJaBbssbCQivGJVJfVTt+hYxOtq4ZvWl8f4QAQZ0zGPffCgl9s6yT4vlvIdpu4YhBwA25wtQWZsc6GJYGWHyvSdeuh3mmUI9DSq13Fsp8C1MU3tqc04/df9LoTUXVXI5INOw/e8C7Hd+5CvbkMEFnnrUUmskEw==';
  var BRANCH2_ORDERS_HEX = '0f0704000908030a060b050d0e010c020f05080c0009020103070e060b0a0d04060500070c000a04080f010b0d09020e060b02050403080101070a000d0c090e0d070e0f0b0208030c0509010004060a0d0902060f0b0a040807000c0503010e0c090f07060f030e020d0405010b0a000c050a090e0802040407030f01060b000b0f0408020a0700090d06010e03050c0b060a0508020c03070f0e090d0001040906080f050800040a0b030d01020c0e090d0c0604070a03030f00080105020e01000d0f090a0b0e0402080703060c0501080a0c0f0905060b000304020e070d04080f000c0f0e0d0a01060207090503040205080d0b0a0606000e0f070c09030a08040f000b01060d0c0709030e05020a070b050f00020e0108030d0c0609040d070f08050f06040b0a0e0c090002030d0c020704010b0e0e08060f09050003';
  var MEDUSA_SIGN_KEY_HEX = '8ebdfa3806ecc5cee79423e6029ed82540bc2218bb7eaef71cb691f7aa8aa2f5';
  var MEDUSA_AES_KEY_HEX = 'f1593376766ea98d34f31b057a9d5be4';
  var MEDUSA_AES_IV_HEX = '1fe109a4125283f418de9e051a969e12';
  var GORGON_SDK = 67503104, APP_ID = '1967', CHANNEL_ID = '1588093228';
  var BRANCH2_SV = [0xa7aefe20, 0x7149f1d6, 0x47e4ca07, 0xe9b58f67, 0x93b924de, 0xc614d0f5, 0x38afe0ef, 0xb2bbad73, 0xe24444c3, 0x9d3aec9b, 0xdf7b37e4, 0xd8b16d40, 0xf8ac31b8, 0x76b9a90b, 0x31d833ee, 0x953fce64, 0x353595a4, 0x4609c13b, 0x36925008, 0x8c6d0925, 0x5df5c177, 0x1cfbf52b, 0x8a4fa7f0, 0x114ca35e, 0x8193f984, 0x7a7a8733, 0x316ab4d5, 0x3c20cfc9, 0xa6d84453, 0x3a18500c, 0x798ec47a, 0x97a76b28, 0x66c4ff96, 0x51716443, 0x0dd2fc3b, 0xb5696da7, 0xbbeb3ac5, 0x5c53d204, 0xd32608ce, 0x7279b9ec, 0xf4188ecf, 0xf7d793db, 0x332cc491, 0xab76ae15, 0x9bebe727, 0x18a01384, 0x5be9f8a7, 0x5f90a754, 0x39b663c0, 0x36673c83, 0x7c92f514, 0x9d7d94d7, 0xe2e8d9aa, 0x5f7e9ea9, 0x7abd4551, 0x569e05da, 0x40a25632, 0x3df5a9a5, 0xbab37d80, 0x454286dc, 0x3f5d4e78, 0x03d7b75d, 0xb1fe4af7, 0xa5ab26a3];
  var BRANCH0_IV = [0xc4a78580, 0xb3c0fd39, 0xc58c5686, 0xc9aa3ba7, 0xf5a7adf2, 0x963c2ed1];
  var BRANCH0_TT = [0xebb64faf, 0x07aadcc2, 0xcf3187bf, 0xe01138ff, 0x6d0bfcff, 0x5a30a3be, 0xb41ad638, 0x34180eb8, 0xf233eb6f, 0xb1a584cc, 0xccc30dc7, 0x47d1db51, 0xd55653de, 0x70a84fa1, 0x57473c12, 0xf76f0288, 0x2c077f0a, 0xda0dcad0, 0xfbb86f6c, 0xfdc4cf00, 0x688a020d, 0xe676c6a6, 0x8cd6338b, 0x1a3c8d0e, 0xcce8b06b, 0x6ad0ed0b, 0xa0522717, 0xdc71ac83, 0x2285db71, 0xd5b4dda6, 0x736f8650, 0x6560306c, 0x617ce2a6, 0xe423417e, 0x0a40e143, 0x544e4032, 0x88dffb2a, 0x716c1ae0, 0x4c467a88, 0x05b23bb3, 0xe1d0b866, 0xbaa3dcb8, 0xae3374d3, 0xc3381a50, 0x1702f75b, 0xfe6da368, 0xf0b4cf48, 0x4e0ffbb8, 0x72aad10d, 0x26c53a3d, 0xf2bce0f6, 0xb4557581, 0x4a257fdd, 0x8c3182a2, 0xab0b3b86, 0x3d5dfb14, 0x4f103634, 0xd37b52d7, 0x444eff16, 0xeb0a33d1, 0x6ca86f6e, 0x00284ba7, 0x08387cfa, 0x5fb37586];
  var BRANCH0_INIT = [0x7aba4fc8, 0x67166507, 0x6403fa00, 0x340f512f, 984304912, 3005047866, 2874125293, 2152413264];
  var BRANCH0_ROUNDS = [[101, 5, 7, 6, 3, 2, 1, 0, 5, 4, 3], [96, 0, 6, 7, 5, 3, 2, 1, 5, 4, 4], [96, 7, 6, 2, 1, 4, 0, 5, 4, 3, 5], [99, 3, 6, 2, 4, 5, 1, 0, 0, 7, 6], [96, 0, 5, 6, 7, 3, 1, 2, 5, 4, 4], [100, 2, 0, 3, 5, 4, 6, 7, 2, 1, 5]];
  var SBOX = unb64(SBOX_B64), BRANCH2_ORDERS = unhex(BRANCH2_ORDERS_HEX), MEDUSA_SIGN_KEY = unhex(MEDUSA_SIGN_KEY_HEX), MEDUSA_AES_KEY = unhex(MEDUSA_AES_KEY_HEX), MEDUSA_AES_IV = unhex(MEDUSA_AES_IV_HEX);
  var AES_CON2 = [[1, 0, 2, 3], [2, 0, 3, 1], [0, 1, 3, 2], [1, 0, 2, 3]];
  var AES_ORDER = [[0, 9, 14, 11, 4, 13, 2, 7, 8, 1, 6, 15, 12, 5, 10, 3], [0, 9, 14, 15, 4, 13, 2, 7, 8, 1, 6, 3, 12, 5, 10, 11], [0, 9, 14, 7, 4, 13, 2, 11, 8, 1, 6, 3, 12, 5, 10, 15], [0, 9, 14, 11, 4, 13, 2, 7, 8, 1, 6, 15, 12, 5, 10, 3]];
  var AES_INIT_WORD = [0xca025ddc, 0x823dc546, 0xc9420583, 0xc298225f];

  function create(H) {
    var shared = unhex('ac25c67ddd8f38c1b37a2348828e222e');
    var cacheName = 'fanqie.app.protocol.device.v2';
    var UA = 'com.dragon.read/61732 (Linux; U; Android 14; zh_CN; 23127PN0CC; Build/UKQ1.230804.001; Cronet/TTNetVersion:8d40f833 2026-03-03 QuicVersion:21ac1950 2025-11-18)';

    // ---------- 64-bit helpers for helios (arrays of [lo, hi]) ----------
    function hDiffuse(words) {
      var table = [words[0]], b0 = words[0], b8 = words[1], queue = words.slice(2);
      for (var i = 0; i < 34; i++) {
        var x8 = xor(add(ror64(b8, 8), b0), [i >>> 0, 0]);
        queue.push(x8);
        x8 = xor(x8, ror64(b0, 61));
        table.push(x8);
        b0 = x8;
        b8 = queue.shift();
      }
      return table;
    }
    function hPad(khronos) {
      var text = H.utf8(String(khronos >>> 0) + '-' + CHANNEL_ID + '-' + APP_ID);
      var fill = 16 - (text.length % 16);
      var size = Math.floor((text.length + 1 + 15) / 16) * 16;
      var out = zeros(size), i;
      for (i = 0; i < size; i++) out[i] = fill;
      for (i = 0; i < text.length; i++) out[i] = text[i];
      return out;
    }
    function assembleHelios(khronos, random) {
      var r = random >>> 0;
      var seed = le32(r).concat(H.utf8(APP_ID));
      var ascii = H.utf8(hex(H.md5(seed)));
      var words = [], i;
      for (i = 0; i < 4; i++) words.push(longAt(ascii, i * 8));
      var table = hDiffuse(words), padded = hPad(khronos), output = le32(r);
      for (var off = 0; off < padded.length; off += 16) {
        var a = longAt(padded, off), b = longAt(padded, off + 8);
        for (i = 0; i < 34; i++) {
          b = xor(table[i], add(a, ror64(b, 8)));
          a = xor(b, ror64(a, 61));
        }
        output = output.concat(longBytes(a), longBytes(b));
      }
      return b64(output);
    }

    // ---------- gorgon (optional header, ported for fidelity) ----------
    function gorgonRc4(data, key) {
      var s = zeros(256), i, j = 0;
      for (i = 0; i < 256; i++) s[i] = i;
      for (i = 0; i < 256; i++) {
        j = (j + s[i] + key[i % key.length]) & 255;
        s[i] = s[j];
      }
      var out = zeros(data.length);
      i = 0; j = 0;
      for (var n = 0; n < data.length; n++) {
        i++;
        var x = s[i & 255];
        j += x;
        var y = s[j & 255];
        s[i & 255] = y;
        out[n] = data[n] ^ s[(y + y) & 255];
      }
      return out;
    }
    function xGorgon(query, bodyBytes, hasBody, khronos, random) {
      var qmd5 = H.md5(H.utf8(query));
      var bmd5 = hasBody ? H.md5(bodyBytes) : zeros(16);
      var input = qmd5.slice(0, 4).concat(bmd5.slice(0, 4), [0, 0, 0, 0], le32(GORGON_SDK), be32(khronos >>> 0));
      var r = random >>> 0;
      var key = [0x4a, 0x40, 0x16, (r >>> 8) & 255, 0x47, 0x6c, 0x01, r & 255];
      var out = gorgonRc4(input, key), n = out.length;
      for (var i = 0; i < n; i++) {
        var value = out[i];
        var swapped = ((value >> 4) | (value << 4)) & 255;
        var next = i + 1 < n ? out[i + 1] : out[0];
        out[i] = (~(bitReverse(next ^ swapped) ^ 20)) & 255;
      }
      return hex([0x84, 0x04, r & 255, (r >>> 8) & 255, 0x40, 0x01].concat(out));
    }

    // ---------- f13 hash (ported from openfanqie/src/sign/f13.js) ----------
    function getIV(iv, data) {
      var value = iv >>> 0;
      for (var i = 0; i < data.length; i++) {
        var b = data[i];
        if ((i & 1) === 0) value = ((value >>> 4) ^ value ^ (value << 6) ^ b) >>> 0;
        else { var inner = ((value >>> 7) ^ value ^ (b | (value << 12))) >>> 0; value = (~inner) >>> 0; }
      }
      return value;
    }
    function sumMD5(data) {
      var check = 0x20220420;
      for (var i = 0; i < 12; i++) {
        var temp;
        if ((i & 1) === 0) { temp = ((check >>> 3) ^ check) >>> 0; check = (data[i] ^ (check << 7)) >>> 0; }
        else { temp = ((check >>> 5) ^ check) >>> 0; check = (~(data[i] | (check << 11))) >>> 0; }
        check = (check ^ temp) >>> 0;
      }
      return ((check | 4) ^ 0x01000000) >>> 0;
    }
    function branchOf(query, bodyMD5, ts) {
      var iv = getIV(0x20230928, query);
      iv = getIV(iv, bodyMD5);
      iv = getIV(iv, ts);
      var low = iv & 15;
      return (low - (((low * 171) >>> 9) * 3)) >>> 0;
    }
    function expandWords(data) {
      var di = [], off;
      for (off = 0; off + 4 <= data.length; off += 4) di.push(read32be(data, off));
      var di0 = di[0];
      for (var i = 0; i < 112; i++) {
        var di1 = di[i + 1], di14 = di[i + 14];
        var r1 = (rol(di1, 14) ^ rol(di1, 25) ^ (di1 >>> 3)) >>> 0;
        var r2 = (rol(di14, 13) ^ rol(di14, 15) ^ (di14 >>> 10)) >>> 0;
        di.push((di0 + di[i + 9] + r1 + r2) >>> 0);
        di0 = di1;
      }
      return di;
    }
    function mixRounds(state, rounds, di, tt, ivV1) {
      for (var i = 0; i < rounds[0]; i++) {
        var base = (ivV1 + i) >>> 0;
        var w = di[base & 127];
        var n1 = (((state[rounds[3]] ^ state[rounds[4]]) & state[rounds[1]]) ^ state[rounds[3]]) >>> 0;
        var n2 = (rol(state[rounds[1]], 26) ^ rol(state[rounds[1]], 21) ^ rol(state[rounds[1]], 7)) >>> 0;
        var n4 = (w + n1 + n2 + tt[base & 63] + state[rounds[5]]) >>> 0;
        var n5 = (rol(state[rounds[2]], 30) ^ rol(state[rounds[2]], 19) ^ rol(state[rounds[2]], 10)) >>> 0;
        var n6 = ((state[rounds[2]] & state[rounds[6]]) | ((state[rounds[2]] | state[rounds[6]]) & state[rounds[7]])) >>> 0;
        var n7 = (n5 + n6) >>> 0;
        var old = state[rounds[9]];
        var last = state[state.length - 1];
        state = [last].concat(state.slice(0, -1));
        state[rounds[10]] = (n7 + n4) >>> 0;
        state[rounds[8]] = (old + n4) >>> 0;
      }
      return state;
    }
    function branch0F13(querySM3, bodyMD5, ts, khronos, ivV0) {
      var ivV1 = BRANCH0_IV[Math.min(ivV0, BRANCH0_IV.length - 1)] >>> 0;
      var countV1 = (ivV1 + khronos + 1) & 255;
      var countV2 = (ivV1 + khronos) >>> 0;
      var tt = [], i;
      for (i = 0; i < BRANCH0_TT.length; i++) tt.push(ror32(BRANCH0_TT[i], countV1));
      var n0 = (countV2 + 2) & 7, seed = [0xfa, 0x45, 0x61, 0xd7], padBytes = zeros(4);
      for (i = 0; i < 4; i++) { var combined = seed[i] | (seed[i] << 8); padBytes[i] = (combined >> n0) & 255; }
      var data = querySM3.concat(bodyMD5, ts, padBytes, unhex('00000000000001a0'));
      var di = expandWords(data), init = [];
      for (i = 0; i < BRANCH0_INIT.length; i++) init.push(ror32(BRANCH0_INIT[i], countV2 & 31));
      var d = mixRounds(init.slice(), BRANCH0_ROUNDS[ivV0], di, tt, ivV1);
      var ret = zeros(32);
      for (i = 0; i < 8; i++) {
        var w = (d[i] + init[i]) >>> 0;
        ret[i * 4] = w >>> 24 & 255; ret[i * 4 + 1] = w >>> 16 & 255; ret[i * 4 + 2] = w >>> 8 & 255; ret[i * 4 + 3] = w & 255;
      }
      for (i = 0; i < 16; i++) ret[i] ^= ret[16 + i];
      return ret.slice(0, 16).concat(le32(sumMD5(ret.slice(0, 16))));
    }
    function md5V3Step(kind, a, b, c, d, m, shift, constant) {
      var f;
      if (kind === 0) f = ((b & c) | (~b & d)) >>> 0;
      else if (kind === 1) f = ((b & d) | (c & ~d)) >>> 0;
      else if (kind === 2) f = (b ^ c ^ d) >>> 0;
      else f = (c ^ (b | ~d)) >>> 0;
      return (b + rol((a + f + m + constant) >>> 0, shift)) >>> 0;
    }
    function md5SumV3(message, countV2, orders, countV1) {
      var sv = [], i;
      for (i = 0; i < BRANCH2_SV.length; i++) sv.push(ror32(BRANCH2_SV[i], countV1));
      var start = [ror32(0x79e0f2fb, countV2), ror32(0xc8b52570, countV2), ror32(0xebc2f8cd, countV2), ror32(0x7c104d93, countV2)];
      var endCount = (countV2 + 6) & 255;
      var end = [ror32(0x19be4866, endCount), ror32(0xe85986b4, endCount), ror32(0xe19b326e, endCount), ror32(0x71d1d7d4, endCount)];
      var m = [];
      for (i = 0; i < 16; i++) m.push(read32(message, i * 4));
      var a = start[0], b = start[1], c = start[2], d = start[3];
      function run(kind, shifts, offset) {
        for (var k = 0; k < 16; k++) {
          var phase = k & 3, w = m[orders[offset + k]], kk = sv[offset + k];
          if (phase === 0) a = md5V3Step(kind, a, b, c, d, w, shifts[k], kk);
          else if (phase === 1) d = md5V3Step(kind, d, a, b, c, w, shifts[k], kk);
          else if (phase === 2) c = md5V3Step(kind, c, d, a, b, w, shifts[k], kk);
          else b = md5V3Step(kind, b, c, d, a, w, shifts[k], kk);
        }
      }
      run(0, [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22], 0);
      run(1, [5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20], 16);
      run(2, [4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23], 32);
      run(3, [6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21], 48);
      var words = le32((((start[0] + a) >>> 0) ^ end[0]) >>> 0)
        .concat(le32((((start[1] + b) >>> 0) ^ end[1]) >>> 0))
        .concat(le32((((start[2] + c) >>> 0) ^ end[2]) >>> 0))
        .concat(le32((((start[3] + d) >>> 0) ^ end[3]) >>> 0));
      return words.concat(le32(sumMD5(words)));
    }
    function branch2F13(iv, querySM3, bodyMD5, ts, khronos) {
      var v = ((iv & 13) * 86) >>> 0;
      var ivV0 = (((v >>> 15) & 255) + ((v >>> 8) & 255)) >>> 0;
      var n1s = [0x8980f29b, 0xeb549c7f, 0xb08726db, 0xd40cb5e6, 0xe8f559e4];
      var n1 = n1s[Math.min(ivV0, n1s.length - 1)] >>> 0;
      var countV1 = (n1 + khronos + 1) & 255;
      var countV2 = (n1 + khronos) >>> 0;
      var shift = (countV2 + 5) & 7;
      var seed = [0x84, 0x96, 0x77, 0x9d, 0xd4, 0x15, 0x0b, 0xf8], padBytes = zeros(8), i;
      for (i = 0; i < 8; i++) { var combined = seed[i] | (seed[i] << 8); padBytes[i] = (combined >> shift) & 255; }
      var input = querySM3.concat(bodyMD5, ts, padBytes, unhex('a0010000'));
      var begin = ivV0 << 6;
      return md5SumV3(input, countV2, BRANCH2_ORDERS.slice(begin, begin + 64), countV1);
    }
    function hashF13(querySM3, bodyMD5, ts, khronos) {
      var iv = getIV(0x20230928, querySM3);
      iv = getIV(iv, bodyMD5);
      iv = getIV(iv, ts);
      var low = iv & 15;
      var ivV0 = (low * 171) >>> 9;
      var branch = (low - ivV0 * 3) >>> 0;
      if (branch === 2) return branch2F13(iv, querySM3, bodyMD5, ts, khronos >>> 0);
      if (branch !== 0) return querySM3.slice(0, 16).concat(bodyMD5, le32(sumMD5(querySM3.concat(bodyMD5))));
      return branch0F13(querySM3, bodyMD5, ts, khronos >>> 0, ivV0);
    }

    // ---------- protobuf helpers ----------
    function varint(n) {
      var out = [];
      n = Math.floor(n);
      while (n > 127) { out.push((n % 128) | 128); n = Math.floor(n / 128); }
      out.push(n & 255);
      return out;
    }
    function zigzag(n) { return n >= 0 ? n * 2 : -n * 2 - 1; }
    function protoKey(tag, wire) { return varint(tag * 8 + wire); }
    function protoBytes(tag, body) { if (body == null || body.length === 0) return []; return protoKey(tag, 2).concat(varint(body.length), body); }
    function protoString(tag, s) { return protoBytes(tag, H.utf8(String(s))); }
    function protoSInt(tag, value) { return protoKey(tag, 0).concat(varint(zigzag(value))); }
    function protoFloatBits(tag, bits) { return protoKey(tag, 5).concat(bits); }

    // ---------- custom AES variant used by x-medusa ----------
    function xorRepeat(a, b) { var out = a.slice(); for (var i = 0; i < out.length; i++) out[i] ^= b[i % b.length]; return out; }
    function expandAES(key, word) {
      var init = AES_INIT_WORD[word] >>> 0, box = SBOX.slice(word * 256, word * 256 + 256);
      var le = le32(init), initial = le.concat(le, le, le), expanded = zeros(48), i;
      for (i = 0; i < 16; i++) expanded[i] = initial[i] ^ key[i];
      var rounds = 8;
      for (i = 4; i < 12; i++) {
        var at = 4 * (i - 1), a = expanded[at], b = expanded[at + 1], c = expanded[at + 2], d = expanded[at + 3];
        if ((i & 3) === 0) {
          var t = (((init >>> (rounds & 24)) ^ box[b]) & 255);
          b = box[c]; c = box[d]; d = box[a]; a = t;
        }
        rounds = (rounds + 2) >>> 0;
        expanded[at + 4] = a ^ expanded[at - 12];
        expanded[at + 5] = b ^ expanded[at - 11];
        expanded[at + 6] = c ^ expanded[at - 10];
        expanded[at + 7] = d ^ expanded[at - 9];
      }
      var keys = [];
      for (i = 0; i < 12; i++) keys.push([expanded[i * 4], expanded[i * 4 + 1], expanded[i * 4 + 2], expanded[i * 4 + 3]]);
      return keys;
    }
    function aesAddCon(state, keys, con2) { for (var i = 0; i < 4; i++) for (var j = 0; j < 4; j++) state[i][j] ^= keys[i][con2[j]]; }
    function aesSub(a, state) {
      var i, j;
      for (i = 0; i < 4; i++) for (j = 0; j < 4; j++) state[i][j] = a.box[state[i][j]];
      var old = []; for (i = 0; i < 4; i++) old.push(state[i].slice());
      for (i = 0; i < 4; i++) state[i] = old[a.con2[i]].slice();
    }
    function aesShift(a, state) {
      var flat = zeros(16), i, j;
      for (i = 0; i < 4; i++) for (j = 0; j < 4; j++) flat[i * 4 + j] = state[i][j];
      for (i = 0; i < 16; i++) state[(i / 4) | 0][i % 4] = flat[a.order[i]];
    }
    function aesShiftCon(state, con2) { var old = [], i, j; for (i = 0; i < 4; i++) old.push(state[i].slice()); for (i = 0; i < 4; i++) for (j = 0; j < 4; j++) state[i][j] = old[i][con2[j]]; }
    function xt(x) { var v = (x << 1) & 255; if ((x & 128) !== 0) v ^= 0x1b; return v; }
    function mixColumns(state) {
      for (var i = 0; i < 4; i++) {
        var t = state[0][i] ^ state[1][i] ^ state[2][i] ^ state[3][i], u = state[0][i];
        state[0][i] ^= t ^ xt(state[0][i] ^ state[1][i]);
        state[1][i] ^= t ^ xt(state[1][i] ^ state[2][i]);
        state[2][i] ^= t ^ xt(state[2][i] ^ state[3][i]);
        state[3][i] ^= t ^ xt(state[3][i] ^ u);
      }
    }
    function aesBlock(a, value) {
      var state = [[0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]], i, j;
      for (i = 0; i < 4; i++) for (j = 0; j < 4; j++) state[i][j] = value[i * 4 + j];
      var keys = a.keys;
      aesAddCon(state, keys.slice(0, 4), a.con2);
      for (i = 1; i < 3; i++) {
        aesSub(a, state);
        aesShift(a, state);
        if (i === 1) { aesShiftCon(state, a.con2); mixColumns(state); }
        aesAddCon(state, keys.slice(i * 4, i * 4 + 4), a.con2);
      }
      for (i = 0; i < 4; i++) for (j = 0; j < 4; j++) state[i][j] ^= keys[4 + i][j];
      var out = zeros(16);
      for (i = 0; i < 4; i++) for (j = 0; j < 4; j++) out[i * 4 + j] = state[i][j];
      return out;
    }
    function newAESV3(key, khronos) {
      var word = khronos & 3;
      return { box: SBOX.slice(word * 256, word * 256 + 256), con2: AES_CON2[word], order: AES_ORDER[word], keys: expandAES(key, word) };
    }
    function encryptMedusa(data, iv, khronos) {
      var source = data.slice(), plaintext = zeros(32), i;
      for (i = 0; i < 31; i++) {
        var at = i * 8;
        var n0 = (source[at] >> 4) & 2;
        var n1 = n0 | (source[at + 1] & 64);
        var n2 = n1 | ((source[at + 2] >> 2) & 1);
        var n3 = n2 | (((source[at + 3] << 3) & 255) & 128);
        var n4 = n3 | ((source[at + 4] >> 1) & 4);
        var n5 = n4 | (((source[at + 5] << 3) & 255) & 16);
        var n6 = n5 | (((source[at + 6] << 5) & 255) & 32);
        plaintext[i] = n6 | ((source[at + 7] >> 4) & 8);
      }
      plaintext[31] = 1;
      var aes = newAESV3(MEDUSA_AES_KEY, khronos >>> 0);
      var previous = iv.slice(), blocks = [];
      for (var off = 0; off < 32; off += 16) {
        var value = aesBlock(aes, xorRepeat(plaintext.slice(off, off + 16), previous));
        blocks.push(value);
        previous = value;
      }
      var blockBytes = blocks[0].concat(blocks[1]);
      var out = source;
      for (i = 0; i < 31; i++) {
        var at2 = i * 8, k = blockBytes[i];
        out[at2] = (out[at2] & 0xdf) | ((k << 4) & 32);
        out[at2 + 1] = (out[at2 + 1] & 0xbf) | (k & 64);
        out[at2 + 2] = (out[at2 + 2] & 0xfb) | ((k << 2) & 4);
        out[at2 + 3] = (out[at2 + 3] & 0xef) | ((k >> 3) & 16);
        out[at2 + 4] = (out[at2 + 4] & 0xf7) | (((k + k) & 255) & 8);
        out[at2 + 5] = (out[at2 + 5] & 0xfd) | ((k >> 3) & 2);
        out[at2 + 6] = (out[at2 + 6] & 0xfe) | ((k >> 5) & 1);
        out[at2 + 7] = (out[at2 + 7] & 0x7f) | ((k << 4) & 128);
      }
      return [blockBytes[31]].concat(out);
    }

    // ---------- medusa ----------
    function xmxor(data, key) {
      var n = data.length, encoded = zeros(n), i;
      for (i = 0; i < n; i++) {
        var at = (i * 4) & 28;
        var d0 = key[at], d1 = key[at + 1];
        var d2 = (((((data[i] << 4) | (data[i] >> 4)) & 255) + d0) & 255);
        d2 = ((~d2) & 255) ^ d1;
        d2 = ((d2 << 3) | (d2 >> 5)) & 255;
        d2 = (d2 + d1) & 255;
        d2 ^= d0;
        encoded[n - i - 1] = (~d2) & 255;
      }
      var last = encoded[n - 1] ^ encoded[n - 2], first = encoded[0];
      encoded[0] = ((~last) + first) & 255;
      encoded[1] = ((encoded[0] ^ encoded[n - 1] ^ 254) + encoded[1]) & 255;
      var shifted = ((encoded[1] << 3) | (encoded[1] >> 5)) & 255;
      var fix2 = ((last - first) ^ (shifted ^ 2)) & 255;
      encoded[2] = (encoded[2] + fix2) & 255;
      for (i = 0; i < n - 4; i++) {
        var sh = ((encoded[i + 2] << 3) | (encoded[i + 2] >> 5)) & 255;
        var temp = sh ^ encoded[i + 1] ^ ((i + 3) & 255);
        encoded[i + 3] = ((~temp) + encoded[i + 3]) & 255;
      }
      encoded[n - 1] ^= encoded[n - 2];
      var sum = 0;
      for (i = 1; i < n; i++) sum = (sum + encoded[i]) >>> 0;
      encoded[0] = ((encoded[0] ^ encoded[1]) + (sum & 255)) & 255;
      return encoded;
    }
    function medusaKeyHash(signKey, random) {
      var r = random >>> 0;
      var hash = sm3(signKey.concat(le32(r), signKey));
      var d1 = (r >>> 16) & 255;
      var d2 = ((d1 << 11) | (r >>> 24)) >>> 0;
      d2 = (d2 ^ (d1 >>> 5)) >>> 0;
      d2 = (d2 ^ d1) >>> 0;
      d2 = (~d2) >>> 0;
      return { hash: hash, seed: le32(d2) };
    }
    function medusaDeviceProto(deviceID) {
      return protoSInt(1, 1).concat(protoSInt(2, 2), protoString(3, APP_ID), protoString(4, deviceID),
        protoString(5, 'Ai6svO3PyrwDOUSmO6ZcResxu'), protoString(6, '!noperm!'), protoSInt(7, -888888),
        protoSInt(8, -888888), protoSInt(9, 3), protoSInt(10, -888888), protoString(11, '!notset!'),
        protoString(12, 'Asia/Shanghai,8'), protoString(13, 'zh_CN'), protoSInt(14, 4),
        protoFloatBits(16, [252, 63, 127, 67]), protoFloatBits(17, [14, 88, 14, 66]),
        protoFloatBits(18, [176, 234, 93, 64]), protoFloatBits(19, [176, 234, 93, 64]),
        protoFloatBits(20, [237, 44, 127, 67]), protoFloatBits(21, [167, 179, 40, 66]),
        protoString(22, '16'), protoSInt(23, 41), protoSInt(24, 36), protoSInt(25, 1728388016635),
        protoSInt(26, 1728388016635), protoSInt(27, 1728388016635), protoSInt(28, 1728388016637),
        protoSInt(29, -1), protoString(30, '25053RT47C'), protoString(31, 'Redmi'), protoString(32, '25053RT47C'),
        protoString(33, '25053RT47C'), protoString(34, 'Xiaomi'), protoString(35, 'Redmi'),
        protoString(36, 'Redmi'), protoSInt(38, 31));
    }
    function indexByte(s, c) { for (var i = 0; i < s.length; i++) if (s.charCodeAt(i) === c) return i; return -1; }
    function assembleMedusa(rawURL, bodyBytes, hasBody, khronos, deviceID, versionName, entropy) {
      var bodyMD5 = hasBody ? H.md5(bodyBytes) : zeros(16), i;
      var q = indexByte(rawURL, 0x3f);
      var queryRaw = q >= 0 ? rawURL.slice(q + 1) : '';
      var querySM3 = sm3(H.utf8(queryRaw));
      var ts = le32(khronos >>> 0);
      var queryBodyTS = hashF13(querySM3, bodyMD5, ts, khronos >>> 0);
      var check = (((querySM3[0] & 63) << 14) | 0x18000001 | ((queryBodyTS[0] & 63) << 8)) >>> 0;
      var nested = protoSInt(1, 111).concat(protoSInt(2, 10), protoSInt(3, 694367), protoSInt(5, 586952199));
      var nested13 = protoSInt(1, entropy.NowSecs).concat(protoSInt(2, -2), protoSInt(4, 200));
      var env = protoSInt(1, entropy.EnvLaunch).concat(protoSInt(2, 146331399), protoSInt(3, 146331396),
        protoSInt(5, 7), protoString(6, 'v04.06.04.03-bugfix'), protoSInt(7, entropy.EnvPID),
        protoBytes(12, medusaDeviceProto(deviceID)), protoBytes(13, nested13), protoString(14, versionName));
      var queryHash = sm3(H.utf8(queryRaw).concat(bodyMD5, H.utf8('none')));
      var fixed1 = unhex('f7e85ffad7d7dc3bd62ac87057cf6118'), fixed2 = unhex('4001000000000000');
      var message = protoBytes(1, fixed1).concat(protoSInt(2, 3), protoSInt(3, entropy.MessageRandom >>> 0),
        protoString(4, APP_ID), protoString(5, deviceID), protoString(6, CHANNEL_ID), protoString(7, versionName),
        protoString(8, 'v04.06.04-ml-android'), protoSInt(9, 67503104), protoBytes(10, fixed2),
        protoSInt(12, khronos >>> 0), protoBytes(13, queryBodyTS), protoBytes(14, querySM3.slice(0, 6)),
        protoBytes(15, nested), protoString(16, 'AXYQOS6n2m60x1fVZHIrH3iol'), protoSInt(17, khronos >>> 0),
        protoBytes(19, queryHash), protoString(20, 'none'), protoSInt(21, 312), protoBytes(23, env),
        protoString(24, '{"cmr":16777216,"cmr2":16777216,"un_h":1879194040,"vpn":0,"kd":0,"fkd":3672518972,"pd":-1872573247,"dyn":"","do":0,"tk":true}'));
      var kh = medusaKeyHash(MEDUSA_SIGN_KEY, entropy.Random >>> 0);
      var transformed = fixed2.concat(xmxor(message, kh.hash));
      for (i = 0, q = transformed.length - 1; i < q; i++, q--) { var tmp = transformed[i]; transformed[i] = transformed[q]; transformed[q] = tmp; }
      for (i = 0; i < transformed.length; i++) transformed[i] ^= kh.seed[(~i) & 3];
      var packed = [0x35].concat(le32(entropy.PackedRandom >>> 0), le32(check), transformed,
        [(entropy.Random >>> 16) & 255, (entropy.Random >>> 24) & 255]);
      var encrypted = encryptMedusa(packed, MEDUSA_AES_IV, khronos >>> 0);
      var version = unhex('03000000f7e85ffad7d7dc3bd62ac87057cf6118'), prefix = zeros(20);
      for (i = 0; i < 5; i++) {
        var v = read32(version, i * 4), b = le32((v ^ (khronos >>> 0)) >>> 0);
        prefix[i * 4] = b[0]; prefix[i * 4 + 1] = b[1]; prefix[i * 4 + 2] = b[2]; prefix[i * 4 + 3] = b[3];
      }
      var out = prefix.concat([entropy.Random & 255, (entropy.Random >>> 8) & 255, 0, 1], encrypted);
      return b64(out);
    }

    // ---------- request signing ----------
    function makeEntropy() {
      var r = H.random(16);
      return {
        EnvLaunch: 100 + (r[0] % 21),
        EnvPID: 10001 + ((r[8] | (r[9] << 8)) % 2000),
        NowSecs: 0,
        MessageRandom: read32(r, 0) >>> 0,
        Random: read32(r, 4) >>> 0,
        PackedRandom: read32(r, 8) >>> 0,
        GorgonRandom: (r[12] | (r[13] << 8)) >>> 0,
        HeliosRandom: read32(r, 12) >>> 0
      };
    }
    function encodeQuery(pairs) {
      var out = [];
      for (var i = 0; i < pairs.length; i++) out.push(encodeURIComponent(pairs[i][0]) + '=' + encodeURIComponent(pairs[i][1]));
      return out.join('&');
    }
    function signRequest(path, pairs, now, deviceID, versionName, body, entropy) {
      var ent = entropy || makeEntropy();
      var hasBody = body !== undefined && body !== null;
      var bodyBytes = hasBody ? H.utf8(String(body)) : null;
      var bodyMD5 = hasBody ? H.md5(bodyBytes) : zeros(16);
      var base = now, ticket = 0, khronos = 0, query = '', offset;
      for (offset = 0; offset < 32; offset++) {
        ticket = base + offset;
        khronos = Math.floor(ticket / 1000) >>> 0;
        var withTicket = pairs.slice();
        withTicket.push(['ts', String(khronos)]);
        withTicket.push(['_rticket', String(ticket)]);
        query = encodeQuery(withTicket);
        var sum = sm3(H.utf8(query));
        if (branchOf(sum, bodyMD5, le32(khronos)) !== 1) break;
      }
      if (ent.NowSecs === 0) ent.NowSecs = khronos;
      var rawURL = 'https://reading.snssdk.com' + path + '?' + query;
      var headers = {
        'Accept': 'application/json; charset=utf-8,application/x-protobuf',
        'x-xs-from-web': '0',
        'x-ss-req-ticket': String(ticket),
        'x-tt-request-tag': 't=0;n=0',
        'sdk-version': '2',
        'passport-sdk-version': '50561',
        'x-vc-bdturing-sdk-version': '3.7.2.cn',
        'x-khronos': String(khronos),
        'x-ladon': b64(be32(khronos)),
        'x-argus': b64(le32(khronos)),
        'x-gorgon': xGorgon(query, bodyBytes, hasBody, khronos, ent.GorgonRandom >>> 0),
        'x-helios': assembleHelios(khronos, ent.HeliosRandom >>> 0),
        'x-medusa': assembleMedusa(rawURL, bodyBytes, hasBody, khronos, String(deviceID), versionName, ent)
      };
      if (hasBody) {
        headers['Content-Type'] = 'application/json; charset=UTF-8';
        headers['x-ss-stub'] = hex(H.md5(bodyBytes)).toUpperCase();
      }
      return { query: query, headers: headers, ticket: ticket, khronos: khronos };
    }
    function devicePairs(d, extra) {
      return [['iid', d.install_id], ['device_id', d.device_id], ['ac', 'wifi'], ['channel', 'xiaomi_1967_64'],
        ['aid', '1967'], ['app_name', 'novelapp'], ['cdid', d.cdid], ['version_code', '61732'], ['version_name', '6.1.7.32'],
        ['device_platform', 'android'], ['os', 'android'], ['ssmix', 'a'], ['device_type', '23127PN0CC'],
        ['device_brand', 'Xiaomi'], ['language', 'zh'], ['os_api', '34'], ['os_version', '14'],
        ['manifest_version_code', '61732'], ['resolution', '1200*2670'], ['dpi', '460'], ['update_version_code', '61732'],
        ['host_abi', 'arm64-v8a'], ['dragon_device_type', 'phone'], ['pv_player', '61732'], ['compliance_status', '0'],
        ['need_personal_recommend', '1'], ['player_so_load', '1'], ['is_android_pad_screen', '0'], ['openudid', d.openudid]]
        .concat(extra || []);
    }
    function parseResponse(s, label) {
      s = String(s || ''); if (!s.trim()) throw new Error(label + '返回空响应，请稍后重试或切换网络');
      try { return JSON.parse(s.replace(/("(?:device_id|install_id)"\s*:\s*)(\d{16,})/g, '$1"$2"')); } catch (e) { throw new Error(label + '返回非 JSON 内容，请检查网络'); }
    }
    function uuid() { var h = hex(H.random(16)); return h.slice(0, 8) + '-' + h.slice(8, 12) + '-4' + h.slice(13, 16) + '-8' + h.slice(17, 20) + '-' + h.slice(20); }
    function save(d) { H.save(cacheName, JSON.stringify(d)); }

    // Device registration query uses the older app identity that still works
    // on log.snssdk.com (verified live with the new signed requests).
    function regQuery(d) {
      var pairs = [['iid', d.install_id], ['device_id', d.device_id], ['ac', 'wifi'], ['channel', '43536163a'], ['aid', '1967'],
        ['app_name', 'novelapp'], ['version_code', '73733'], ['version_name', '7.3.7.33'], ['device_platform', 'android'],
        ['os', 'android'], ['ssmix', 'a'], ['device_type', 'P30'], ['device_brand', 'HUAWEI'], ['language', 'zh'], ['os_api', '31'],
        ['os_version', '12'], ['manifest_version_code', '73733'], ['resolution', '1280*720'], ['dpi', '240'],
        ['update_version_code', '73733'], ['_rticket', String(H.now())], ['host_abi', 'arm64-v8a'], ['cdid', d.cdid], ['openudid', d.openudid]];
      var out = [];
      for (var i = 0; i < pairs.length; i++) out.push(encodeURIComponent(pairs[i][0]) + '=' + encodeURIComponent(pairs[i][1]));
      return out.join('&');
    }
    function device() {
      var cached = H.load(cacheName), d;
      if (cached) { try { d = JSON.parse(String(cached)); if (d.device_id && d.install_id) return d; } catch (ignore) {} }
      d = { cdid: uuid(), openudid: hex(H.random(8)), clientudid: uuid() };
      var now = H.now();
      var header = { display_name: '番茄小说', update_version_code: 73733, manifest_version_code: 73733, aid: 1967, channel: '43536163a', package: 'com.dragon.read', app_version: '7.3.7.33', version_code: 73733, sdk_version: '3.7.2.cn', os: 'Android', os_version: '12', os_api: 31, device_model: 'P30', device_brand: 'HUAWEI', device_manufacturer: 'HUAWEI', cpu_abi: 'arm64-v8a', density_dpi: 240, resolution: '1280x720', language: 'zh', timezone: 8, access: 'wifi', not_request_sender: 0, rom_version: 'S643.217451.03386707', cdid: d.cdid, openudid: d.openudid, clientudid: d.clientudid, region: 'CN', tz_name: 'Asia/Shanghai', tz_offset: 28800, sim_region: 'cn', req_id: uuid(), apk_first_install_time: now - 86400000, is_system_app: 0, sdk_flavor: 'china' };
      var res = parseResponse(H.request('https://log.snssdk.com/service/2/device_register/?' + regQuery({ install_id: '0', device_id: '0', cdid: d.cdid, openudid: d.openudid }), JSON.stringify({ magic_tag: 'ss_app_log', header: header, _gen_time: now }), { 'Content-Type': 'application/json; charset=utf-8', 'User-Agent': 'com.dragon.read/73733 (Linux; U; Android 12; zh_CN; P30; Build/S643.217451.03386707;tt-ok/3.12.13.5-tiktok)' }), '匿名设备注册');
      d.device_id = String(res.device_id_str || res.device_id || ''); d.install_id = String(res.install_id_str || res.install_id || '');
      if (!/^\d+$/.test(d.device_id) || d.device_id === '0' || !/^\d+$/.test(d.install_id) || d.install_id === '0') throw new Error('匿名设备注册失败，请稍后重试');
      save(d); return d;
    }
    function call(d, path, extra, body) {
      var ticket = H.now();
      var signed = signRequest(path, devicePairs(d, extra), ticket, d.device_id, '6.1.7.32', body, null);
      var h = signed.headers;
      h['User-Agent'] = UA; h['x-ss-dp'] = '1967'; h['lc'] = '101';
      h['Cookie'] = 'store-region=; store-region-src=; install_id=' + d.install_id + '; ttreq=';
      // Legado/OkHttp does NOT transparently gunzip when the caller sets
      // Accept-Encoding itself, so ask the server for an uncompressed body.
      h['Accept-Encoding'] = 'identity';
      h['x-reading-request'] = String(ticket) + '-' + String(Math.floor(Math.random() * 2147483647));
      var url = 'https://api5-normal-sinfonlinea.fqnovel.com' + path + '?' + signed.query;
      var res = parseResponse(H.request(url, body, h), '番茄 App 接口');
      if (Number(res.code) !== 0) throw new Error('番茄 App 接口失败：' + String(res.message || res.msg || res.code));
      return res.data;
    }
    function registerKey(d) {
      var ivStr = uuid().slice(0, 16), iv = H.utf8(ivStr);
      var payload = leDecimal(d.device_id).concat(zeros(8));
      var ct = H.aes(shared, iv, payload, false);
      var body = JSON.stringify({ content: b64(iv.concat(ct)), keyver: 0 });
      var res = call(d, '/reading/crypt/registerkey', [], body);
      if (!res || !res.key) throw new Error('未取得正文解密密钥');
      var raw = unb64(res.key), key = H.aes(shared, raw.slice(0, 16), raw.slice(16), true);
      if (key.length !== 16) throw new Error('正文密钥长度异常');
      d.key = hex(key); d.keyver = res.keyver; d.keyTime = H.now(); save(d);
    }
    function cleanup(markup) {
      var result = String(markup).replace(/<\s*(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, '')
        .replace(/<\/?(?:p|div|section|br|h[1-6])\b[^>]*>/gi, '\n').replace(/<[^>]*>/g, '')
        .replace(/&#(x[0-9a-f]+|\d+);/gi, function (_, n) {
          var c = n.charAt(0).toLowerCase() === 'x' ? parseInt(n.slice(1), 16) : Number(n);
          return c <= 65535 ? String.fromCharCode(c) : String.fromCharCode(55296 + ((c - 65536) >> 10), 56320 + ((c - 65536) & 1023));
        })
        .replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/&lt;/gi, '<').replace(/&gt;/gi, '>')
        .replace(/&quot;/gi, '"').replace(/&#39;/gi, "'")
        .replace(/[ \t]+\n/g, '\n').replace(/\n[ \t]+/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
      return result;
    }
    function chapter(bookId, itemId) {
      bookId = String(bookId); itemId = String(itemId);
      if (!/^\d+$/.test(bookId) || !/^\d+$/.test(itemId)) throw new Error('未取得正确的番茄书籍或章节编号');
      var d = device();
      if (!d.key || H.now() - Number(d.keyTime || 0) > 604800000) registerKey(d);
      for (var attempt = 0; attempt < 2; attempt++) {
        var data = call(d, '/reading/reader/full/v', [['book_id', bookId], ['item_id', itemId]]);
        if (!data) throw new Error('番茄 App 未返回该章节');
        if (data.need_pay === true || data.needPay === true) throw new Error('本章需要在官方平台购买后阅读');
        var kv = data.key_version;
        if (Number(data.crypt_status) === 2 || (kv !== undefined && kv !== null && d.keyver !== undefined && String(kv) !== String(d.keyver))) {
          if (attempt === 0) { registerKey(d); continue; }
        }
        if (!data.content || data.content === 'Invalid') {
          if (attempt === 0) { registerKey(d); continue; }
          throw new Error('番茄 App 未返回完整正文，请稍后重试');
        }
        var html;
        try {
          var blob = unb64(data.content);
          if (blob.length <= 16) throw new Error('正文数据过短');
          var plain = H.aes(unhex(d.key), blob.slice(0, 16), blob.slice(16), true);
          if (Number(data.compress_status) === 1) { try { plain = H.gunzip(plain); } catch (ignore) {} }
          html = H.decode(plain);
        } catch (e) {
          if (attempt === 0) { registerKey(d); continue; }
          throw new Error('番茄 App 正文解密失败：' + (e && e.message ? e.message : e));
        }
        var result = html;
        if (/^\s*[{\[]/.test(html)) { try { var obj = JSON.parse(html); result = obj.content || (obj.data && obj.data.content) || ''; } catch (ignore) {} }
        result = cleanup(result);
        if (!result) throw new Error('番茄 App 未返回完整正文');
        return { title: data.title, content: result, rawChars: html.length, paragraphs: data.paragraphs_num };
      }
      throw new Error('未取得番茄章节');
    }
    return { signRequest: signRequest, chapter: chapter, registerKey: registerKey, device: device, sm3: sm3, sign: function (url, body, now) { var q = String(url).split('?')[1] || ''; var d = /(?:^|&)device_id=([^&]+)/.exec(q), v = /(?:^|&)version_name=([^&]+)/.exec(q); var r = signRequest('/x', [], now, d ? decodeURIComponent(d[1]) : '', v ? decodeURIComponent(v[1]) : '6.1.7.32', body, null); var h = r.headers; h['x-ss-req-ticket'] = String(now); return h; } };
  }
  function android(bridge, cacheStore) {
    var J = Packages.java, C = Packages.javax.crypto, random = new J.security.SecureRandom();
    function jbytes(a) { return bridge.hexDecodeToByteArray(hex(a)); }
    function bytes(a) { var out = []; for (var i = 0; i < a.length; i++) out.push(a[i] & 255); return out; }
    return create({
      now: function () { return new Date().getTime(); },
      random: function (n) { var a = jbytes(zeros(n)); random.nextBytes(a); return bytes(a); },
      utf8: function (s) { return bytes(new J.lang.String(String(s)).getBytes('UTF-8')); },
      decode: function (a) { return String(new J.lang.String(jbytes(a), 'UTF-8')); },
      md5: function (a) { return bytes(J.security.MessageDigest.getInstance('MD5').digest(jbytes(a))); },
      aes: function (key, iv, a, decrypt) { var cipher = C.Cipher.getInstance('AES/CBC/PKCS5Padding'); cipher.init(decrypt ? 2 : 1, new C.spec.SecretKeySpec(jbytes(key), 'AES'), new C.spec.IvParameterSpec(jbytes(iv))); return bytes(cipher.doFinal(jbytes(a))); },
      gunzip: function (a) { var input = new J.util.zip.GZIPInputStream(new J.io.ByteArrayInputStream(jbytes(a))), output = new J.io.ByteArrayOutputStream(), buf = jbytes(zeros(4096)); try { var n; while ((n = input.read(buf)) !== -1) { output.write(buf, 0, n); if (output.size() > 4194304) throw new Error('章节数据超过大小限制'); } return bytes(output.toByteArray()); } finally { input.close(); output.close(); } },
      // Older Legado versions expose only ajax(Object), so pass a single Java String.
      request: function (url, body, h) { var options = { headers: h, retry: 0, timeout: 18000 }; if (typeof body !== 'undefined') { options.method = 'POST'; options.body = body; } return String(bridge.ajax(new J.lang.String(url + ',' + JSON.stringify(options)))); },
      load: function (key) { return cacheStore.get(key); },
      save: function (key, value) { cacheStore.put(key, value); }
    });
  }
  return { create: create, android: android, hex: hex, unhex: unhex, b64: b64, unb64: unb64, leDecimal: leDecimal };
}());
if (typeof module !== 'undefined' && module.exports) module.exports = FQApp;
