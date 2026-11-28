/*
 * hybrid.js - AES-256-GCM + RSA-OAEP (SHA-256) menggunakan Web Crypto API.
 * Format kontainer HCS1 identik dengan app/hybrid_crypto.py.
 * Berjalan di browser (window.HybridCrypto) maupun Node >= 20 (module.exports).
 */
(function (root) {
  "use strict";
  const subtle = (root.crypto || require("node:crypto").webcrypto).subtle;
  const getRandom = (a) => (root.crypto || require("node:crypto").webcrypto).getRandomValues(a);

  const MAGIC = new Uint8Array([0x48, 0x43, 0x53, 0x31]); // "HCS1"
  const IV_BYTES = 12, TAG_BYTES = 16;
  const RSA = { name: "RSA-OAEP", hash: "SHA-256" };

  // ---------- util PEM / base64
  const b64 = (buf) => {
    const u = new Uint8Array(buf); let s = "";
    for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
    return btoa(s);
  };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const toPem = (buf, label) =>
    `-----BEGIN ${label}-----\n${b64(buf).match(/.{1,64}/g).join("\n")}\n-----END ${label}-----\n`;
  const fromPem = (pem) => unb64(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""));

  // ---------- kunci RSA
  async function generateKeyPair(bits = 2048) {
    const kp = await subtle.generateKey(
      { ...RSA, modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]) },
      true, ["encrypt", "decrypt"]);
    return {
      publicPem: toPem(await subtle.exportKey("spki", kp.publicKey), "PUBLIC KEY"),
      privatePem: toPem(await subtle.exportKey("pkcs8", kp.privateKey), "PRIVATE KEY"),
      publicKey: kp.publicKey, privateKey: kp.privateKey,
    };
  }
  const importPublic = (pem) => subtle.importKey("spki", fromPem(pem), RSA, false, ["encrypt"]);
  const importPrivate = (pem) => subtle.importKey("pkcs8", fromPem(pem), RSA, false, ["decrypt"]);

  // ---------- enkripsi
  async function encrypt(data, publicKey) {
    const aesKey = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
    const raw = await subtle.exportKey("raw", aesKey);
    const wrapped = new Uint8Array(await subtle.encrypt({ name: "RSA-OAEP" }, publicKey, raw));
    const header = new Uint8Array(6 + wrapped.length);
    header.set(MAGIC, 0);
    header[4] = (wrapped.length >> 8) & 0xff; header[5] = wrapped.length & 0xff;
    header.set(wrapped, 6);
    const iv = getRandom(new Uint8Array(IV_BYTES));
    const ct = new Uint8Array(await subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: header, tagLength: 128 }, aesKey, data));
    const out = new Uint8Array(header.length + IV_BYTES + ct.length);
    out.set(header, 0); out.set(iv, header.length); out.set(ct, header.length + IV_BYTES);
    return out;
  }

  // ---------- dekripsi
  async function decrypt(blob, privateKey) {
    blob = new Uint8Array(blob);
    if (blob.length < 6 || MAGIC.some((b, i) => blob[i] !== b)) throw new Error("Bukan kontainer HCS1");
    const klen = (blob[4] << 8) | blob[5], hdrEnd = 6 + klen;
    if (blob.length < hdrEnd + IV_BYTES + TAG_BYTES) throw new Error("Kontainer terpotong");
    const header = blob.slice(0, hdrEnd), wrapped = blob.slice(6, hdrEnd);
    const iv = blob.slice(hdrEnd, hdrEnd + IV_BYTES), ct = blob.slice(hdrEnd + IV_BYTES);
    let raw;
    try { raw = await subtle.decrypt({ name: "RSA-OAEP" }, privateKey, wrapped); }
    catch { throw new Error("Kunci privat salah atau wrapped key rusak"); }
    const aesKey = await subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
    try {
      return new Uint8Array(await subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: header, tagLength: 128 }, aesKey, ct));
    } catch { throw new Error("Verifikasi GCM gagal: file dimodifikasi/rusak"); }
  }

  const api = { generateKeyPair, importPublic, importPrivate, encrypt, decrypt, toPem, fromPem };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HybridCrypto = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
