(function (global) {
  'use strict';

  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function strToBytes(str) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(str);
    }
    const utf8 = unescape(encodeURIComponent(str));
    const arr = new Uint8Array(utf8.length);
    for (let i = 0; i < utf8.length; i++) arr[i] = utf8.charCodeAt(i);
    return arr;
  }

  function bytesToStr(bytes) {
    if (typeof TextDecoder !== 'undefined') {
      return new TextDecoder().decode(bytes);
    }
    let str = '';
    for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
    return decodeURIComponent(escape(str));
  }

  function bytesToHex(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, '0');
    }
    return out.toUpperCase();
  }

  function hexToBytes(hex) {
    const clean = hex.replace(/[^0-9A-Fa-f]/g, '');
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function randomBytes(len) {
    const arr = new Uint8Array(len);
    if (global.crypto && typeof global.crypto.getRandomValues === 'function') {
      global.crypto.getRandomValues(arr);
      return arr;
    }
    throw new Error('Secure random generator unavailable.');
  }

  function sha256Bytes(bytes) {
    const len = bytes.length;
    const bitLen = len * 8;
    const paddedLen = Math.ceil((len + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(bytes);
    buf[len] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let i = 0; i < paddedLen; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = view.getUint32(i + t * 4, false);
      for (let t = 16; t < 64; t++) {
        const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let t = 0; t < 64; t++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (h + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const ov = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, idx) => ov.setUint32(idx * 4, v, false));
    return out;
  }

  function hmacSha256Bytes(keyInput, msgInput) {
    let key = typeof keyInput === 'string' ? strToBytes(keyInput) : keyInput;
    if (key.length > 64) key = sha256Bytes(key);
    const kPad = new Uint8Array(64);
    kPad.set(key);
    const oPad = new Uint8Array(64);
    const iPad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      oPad[i] = kPad[i] ^ 0x5c;
      iPad[i] = kPad[i] ^ 0x36;
    }
    const msg = typeof msgInput === 'string' ? strToBytes(msgInput) : msgInput;
    const inner = new Uint8Array(64 + msg.length);
    inner.set(iPad);
    inner.set(msg, 64);
    const innerHash = sha256Bytes(inner);
    const outer = new Uint8Array(64 + 32);
    outer.set(oPad);
    outer.set(innerHash, 64);
    return sha256Bytes(outer);
  }

  function hmacSha256Hex(keyInput, msgInput) {
    return bytesToHex(hmacSha256Bytes(keyInput, msgInput));
  }

  function pbkdf2Sha256(passwordStr, saltBytes, iterations, keyLen) {
    const passBytes = strToBytes(passwordStr);
    const blocks = Math.ceil(keyLen / 32);
    const out = new Uint8Array(blocks * 32);
    for (let b = 1; b <= blocks; b++) {
      const saltBlock = new Uint8Array(saltBytes.length + 4);
      saltBlock.set(saltBytes);
      const dv = new DataView(saltBlock.buffer);
      dv.setUint32(saltBytes.length, b, false);
      let u = hmacSha256Bytes(passBytes, saltBlock);
      const t = new Uint8Array(u);
      for (let i = 1; i < iterations; i++) {
        u = hmacSha256Bytes(passBytes, u);
        for (let j = 0; j < 32; j++) t[j] ^= u[j];
      }
      out.set(t, (b - 1) * 32);
    }
    return out.slice(0, keyLen);
  }

  function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  function xorStream(encKey, iv, inputBytes) {
    const out = new Uint8Array(inputBytes.length);
    let offset = 0;
    let counter = 0;
    while (offset < inputBytes.length) {
      const ctrInput = new Uint8Array(iv.length + 4);
      ctrInput.set(iv);
      new DataView(ctrInput.buffer).setUint32(iv.length, counter++, false);
      const block = hmacSha256Bytes(encKey, ctrInput);
      const take = Math.min(32, inputBytes.length - offset);
      for (let i = 0; i < take; i++) {
        out[offset + i] = inputBytes[offset + i] ^ block[i];
      }
      offset += take;
    }
    return out;
  }

  // Encrypt-then-MAC using PBKDF2-HMAC-SHA256 + CTR + HMAC-SHA256
  function encryptObjectWithPin(obj, pin, iterations = 10000) {
    const salt = randomBytes(16);
    const iv = randomBytes(16);
    const keys = pbkdf2Sha256(String(pin), salt, iterations, 64);
    const encKey = keys.slice(0, 32);
    const macKey = keys.slice(32, 64);
    const plain = strToBytes(JSON.stringify(obj));
    const cipher = xorStream(encKey, iv, plain);

    const macInput = new Uint8Array(16 + 16 + cipher.length);
    macInput.set(salt, 0);
    macInput.set(iv, 16);
    macInput.set(cipher, 32);
    const tag = hmacSha256Bytes(macKey, macInput);

    return {
      v: 1,
      iter: iterations,
      salt: bytesToHex(salt),
      iv: bytesToHex(iv),
      cipher: bytesToHex(cipher),
      tag: bytesToHex(tag)
    };
  }

  function decryptObjectWithPin(envelope, pin) {
    if (!envelope || envelope.v !== 1) throw new Error('Invalid encrypted vault format.');
    const salt = hexToBytes(envelope.salt);
    const iv = hexToBytes(envelope.iv);
    const cipher = hexToBytes(envelope.cipher);
    const expectedTag = hexToBytes(envelope.tag);
    const keys = pbkdf2Sha256(String(pin), salt, envelope.iter || 10000, 64);
    const encKey = keys.slice(0, 32);
    const macKey = keys.slice(32, 64);

    const macInput = new Uint8Array(16 + 16 + cipher.length);
    macInput.set(salt, 0);
    macInput.set(iv, 16);
    macInput.set(cipher, 32);
    const actualTag = hmacSha256Bytes(macKey, macInput);

    if (!constantTimeEqual(actualTag, expectedTag)) {
      throw new Error('Incorrect PIN or corrupted data.');
    }
    const plain = xorStream(encKey, iv, cipher);
    return JSON.parse(bytesToStr(plain));
  }

  // Drive Protector Core Protocol (matches C# DriveProtector.Core)
  const OTP_CONFIGS = [
    { id: '0', ttl: 2, access: 10 },
    { id: '1', ttl: 2, access: 15 },
    { id: '2', ttl: 5, access: 10 },
    { id: '3', ttl: 5, access: 15 }
  ];

  function generateMasterKeyHex() {
    return bytesToHex(randomBytes(32));
  }

  function normalizePcId(pcId) {
    return String(pcId || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  }

  function derivePcSecret(masterKeyHex, pcId) {
    const cleanId = normalizePcId(pcId);
    return hmacSha256Hex(masterKeyHex, `PC_KEY:${cleanId}`).slice(0, 32);
  }

  function buildSetupPackage(masterKeyHex, pcId) {
    const cleanId = normalizePcId(pcId);
    const pcSecret = derivePcSecret(masterKeyHex, cleanId);
    const chk = bytesToHex(sha256Bytes(strToBytes(`DP1_CHK|${cleanId}|${pcSecret}`))).slice(0, 4);
    const groups = pcSecret.match(/.{1,4}/g).join('-');
    return `DP1-${groups}-${chk}`;
  }

  function parseAndVerifySetupPackage(pcId, rawSetupKey) {
    const cleanId = normalizePcId(pcId);
    const cleanKey = String(rawSetupKey || '').trim().toUpperCase().replace(/^DP1-/, '').replace(/[^A-Z0-9]/g, '');
    if (cleanKey.length !== 36) return null;
    const pcSecret = cleanKey.slice(0, 32);
    const chk = cleanKey.slice(32, 36);
    const expectedChk = bytesToHex(sha256Bytes(strToBytes(`DP1_CHK|${cleanId}|${pcSecret}`))).slice(0, 4);
    return chk === expectedChk ? pcSecret : null;
  }

  function generate8DigitOtp(pcSecret, pcId, slot2s, cfgId) {
    const cleanId = normalizePcId(pcId);
    const digest = hmacSha256Bytes(pcSecret, `${cleanId}|${slot2s}|${cfgId}|numeric`);
    const num = ((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0;
    return String(num % 100000000).padStart(8, '0');
  }

  function generateRecoveryCode(pcSecret, pcId, refCode) {
    const cleanId = normalizePcId(pcId);
    const cleanRef = String(refCode || '').replace(/\D/g, '');
    const digest = hmacSha256Bytes(pcSecret, `SOS|${cleanId}|${cleanRef}`);
    const num = ((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0;
    return String(num % 100000000).padStart(8, '0');
  }

  global.DPCrypto = {
    OTP_CONFIGS,
    generateMasterKeyHex,
    normalizePcId,
    derivePcSecret,
    buildSetupPackage,
    parseAndVerifySetupPackage,
    generate8DigitOtp,
    generateRecoveryCode,
    encryptObjectWithPin,
    decryptObjectWithPin
  };
})(typeof window !== 'undefined' ? window : globalThis);
