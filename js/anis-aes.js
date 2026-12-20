/**
 * AES-256-GCM encryption with Anis-style output.
 *
 * Security design
 *   - Key derivation : PBKDF2-HMAC-SHA-256, 600,000 iterations, random 16-byte salt
 *   - Cipher         : AES-256-GCM (confidentiality + tamper detection)
 *   - Nonce          : random 12 bytes, fresh for every message
 *   - AAD            : the version byte (so it can't be altered undetected)
 *   - Output         : version | salt | nonce | ciphertext+tag, written as Anis tokens
 *
 * Uses only the standard Web Crypto API (browser and Node 18+). No custom crypto.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory(
      require("./anis-encoding.js"),
      globalThis.crypto || require("node:crypto").webcrypto
    );
  } else {
    root.AnisAES = factory(root.AnisEncoding, root.crypto);
  }
})(typeof self !== "undefined" ? self : this, function (Encoding, webcrypto) {
  "use strict";

  const VERSION = 1;
  const SALT_LEN = 16;
  const IV_LEN = 12;
  const TAG_LEN = 16;
  const PBKDF2_ITERATIONS = 600000;
  const MIN_PASSPHRASE_LEN = 8;
  const HEADER_LEN = 1;

  const subtle = webcrypto && webcrypto.subtle;
  const enc = new TextEncoder();

  function requireSubtle() {
    if (!subtle) {
      throw new Error(
        "Web Crypto is unavailable. Open this page over https:// or http://localhost."
      );
    }
  }

  function randomBytes(n) {
    return webcrypto.getRandomValues(new Uint8Array(n));
  }

  async function deriveKey(passphrase, salt, usages) {
    const material = await subtle.importKey(
      "raw",
      enc.encode(passphrase.normalize("NFKC")),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      usages
    );
  }

  /** Encrypt a text message. Returns Anis-style ciphertext. */
  async function encrypt(plaintext, passphrase) {
    requireSubtle();
    if (typeof passphrase !== "string" || passphrase.length < MIN_PASSPHRASE_LEN) {
      throw new Error("Passphrase must be at least " + MIN_PASSPHRASE_LEN + " characters.");
    }
    const header = Uint8Array.of(VERSION);
    const salt = randomBytes(SALT_LEN);
    const iv = randomBytes(IV_LEN);
    const key = await deriveKey(passphrase, salt, ["encrypt"]);
    const body = new Uint8Array(
      await subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: header, tagLength: TAG_LEN * 8 },
        key,
        enc.encode(plaintext)
      )
    );
    const blob = new Uint8Array(HEADER_LEN + SALT_LEN + IV_LEN + body.length);
    blob.set(header, 0);
    blob.set(salt, HEADER_LEN);
    blob.set(iv, HEADER_LEN + SALT_LEN);
    blob.set(body, HEADER_LEN + SALT_LEN + IV_LEN);
    return Encoding.encode(blob);
  }

  /** Decrypt Anis-style ciphertext. Throws on wrong passphrase or tampering. */
  async function decrypt(cipherText, passphrase) {
    requireSubtle();
    if (typeof passphrase !== "string" || passphrase.length === 0) {
      throw new Error("Enter the passphrase.");
    }
    const blob = Encoding.decode(cipherText); // throws on malformed tokens
    if (blob.length < HEADER_LEN + SALT_LEN + IV_LEN + TAG_LEN) {
      throw new Error("Ciphertext is too short or incomplete.");
    }
    if (blob[0] !== VERSION) {
      throw new Error("Unsupported ciphertext version " + blob[0] + ".");
    }
    const header = blob.slice(0, HEADER_LEN);
    const salt = blob.slice(HEADER_LEN, HEADER_LEN + SALT_LEN);
    const iv = blob.slice(HEADER_LEN + SALT_LEN, HEADER_LEN + SALT_LEN + IV_LEN);
    const body = blob.slice(HEADER_LEN + SALT_LEN + IV_LEN);
    const key = await deriveKey(passphrase, salt, ["decrypt"]);
    let plain;
    try {
      plain = await subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: header, tagLength: TAG_LEN * 8 },
        key,
        body
      );
    } catch (e) {
      throw new Error("Wrong passphrase, or the ciphertext was changed or damaged.");
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(plain);
  }

  /** Random passphrase: 64-symbol alphabet x 24 chars = 144 bits, no modulo bias. */
  function generatePassphrase(length) {
    const alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const bytes = randomBytes(length || 24);
    return Array.from(bytes, (b) => alphabet[b & 63]).join("");
  }

  /** Rough upper-bound estimate from length and character classes. */
  function passphraseHint(passphrase) {
    let pool = 0;
    if (/[a-z]/.test(passphrase)) pool += 26;
    if (/[A-Z]/.test(passphrase)) pool += 26;
    if (/[0-9]/.test(passphrase)) pool += 10;
    if (/[^A-Za-z0-9]/.test(passphrase)) pool += 33;
    const bits = pool ? Math.round(passphrase.length * Math.log2(pool)) : 0;
    const label = bits < 40 ? "weak" : bits < 60 ? "fair" : bits < 80 ? "good" : "strong";
    return { bits, label };
  }

  return {
    encrypt,
    decrypt,
    generatePassphrase,
    passphraseHint,
    constants: { VERSION, SALT_LEN, IV_LEN, TAG_LEN, PBKDF2_ITERATIONS, MIN_PASSPHRASE_LEN },
  };
});
