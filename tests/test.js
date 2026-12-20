"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const Enc = require("../js/anis-encoding.js");
const AES = require("../js/anis-aes.js");
const Classic = require("../js/classic.js");

const PASS = "correct horse battery staple";

/* ---------- encoding layer ---------- */
test("encoding: known tokens", () => {
  assert.equal(Enc.byteToToken(0), "B");      // Diff 1
  assert.equal(Enc.byteToToken(12), "Z");     // Diff 25, no overflow
  assert.equal(Enc.byteToToken(13), "B^B");   // Diff 27 = 1*26 + 1
  assert.equal(Enc.byteToToken(255), "R^BJ"); // Diff 511 = 19*26 + 17
});

test("encoding: all 256 bytes round-trip and tokens are unique", () => {
  const all = Uint8Array.from({ length: 256 }, (_, i) => i);
  const text = Enc.encode(all);
  assert.deepEqual(Array.from(Enc.decode(text)), Array.from(all));
  assert.equal(new Set(text.split(" ")).size, 256);
});

test("encoding: accepts any whitespace, rejects bad tokens", () => {
  assert.deepEqual(Array.from(Enc.decode("B\nB^B\t Z")), [0, 13, 12]);
  for (const bad of ["A", "C", "A^A", "B^", "b", "B^K", "1", "B^BBB", "A^CA", "R^BK"]) {
    assert.throws(() => Enc.decode(bad), bad);
  }
});

/* ---------- AES layer ---------- */
test("aes: round-trip text, unicode, empty and long messages", async () => {
  for (const msg of ["HELLO", "I AM A BAD BOY", "হ্যালো বিশ্ব 🔐 ünïcode", "", "x".repeat(5000)]) {
    const c = await AES.encrypt(msg, PASS);
    assert.equal(await AES.decrypt(c, PASS), msg);
  }
});

test("aes: output only uses the Anis alphabet", async () => {
  const c = await AES.encrypt("CAT CAT CAT", PASS);
  assert.match(c, /^[A-Z^ ]+$/);
  assert.equal(c.split(" ")[0], "D"); // version byte 1 -> Diff 3 -> "D"
});

test("aes: same message encrypts differently every time (random salt + nonce)", async () => {
  const a = await AES.encrypt("AAAAAAAAAAAA", PASS);
  const b = await AES.encrypt("AAAAAAAAAAAA", PASS);
  assert.notEqual(a, b);
});

test("aes: wrong passphrase is rejected", async () => {
  const c = await AES.encrypt("secret", PASS);
  await assert.rejects(AES.decrypt(c, PASS + "x"), /Wrong passphrase/);
});

test("aes: any modified byte is detected (GCM)", async () => {
  const c = await AES.encrypt("tamper test", PASS);
  const bytes = Enc.decode(c);
  for (const i of [1, 5, 17, 28, bytes.length - 1]) { // salt, nonce, body and tag regions
    const t = bytes.slice();
    t[i] ^= 1;
    await assert.rejects(AES.decrypt(Enc.encode(t), PASS), /Wrong passphrase|changed/, "byte " + i);
  }
});

test("aes: truncated / wrong-version / garbage input", async () => {
  const c = await AES.encrypt("x", PASS);
  const bytes = Enc.decode(c);
  await assert.rejects(AES.decrypt(Enc.encode(bytes.slice(0, 20)), PASS), /too short/);
  const v = bytes.slice(); v[0] = 9;
  await assert.rejects(AES.decrypt(Enc.encode(v), PASS), /version/);
  await assert.rejects(AES.decrypt("hello world", PASS));
});

test("aes: weak passphrase refused on encrypt", async () => {
  await assert.rejects(AES.encrypt("x", "short"), /at least 8/);
});

test("aes: passphrase generator and hint", () => {
  const p = AES.generatePassphrase(24);
  assert.equal(p.length, 24);
  assert.notEqual(p, AES.generatePassphrase(24));
  assert.equal(AES.passphraseHint(p).label, "strong");
  assert.equal(AES.passphraseHint("abc").label, "weak");
});

/* ---------- classic cipher (your original algorithm) ---------- */
test("classic: reproduces your earlier outputs (key 63)", () => {
  assert.equal(Classic.encrypt("CAT", 63), "R^J A B^JC");
  assert.equal(Classic.encrypt("DOG", 63), "N^BE V^GH B^CJ");
});

test("classic: your first ciphertext decodes with key 3", () => {
  assert.equal(Classic.decrypt("V^B  A T^C  A  F A R  F F^D N^F", 3), "I AM A BAD BOY");
});

test("classic: round-trip", () => {
  for (const key of [3, 7, 63]) {
    assert.equal(Classic.decrypt(Classic.encrypt("THE QUICK BROWN FOX", key), key), "THE QUICK BROWN FOX");
  }
});
