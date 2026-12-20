/**
 * Anis encoding layer
 * -------------------
 * Writes raw bytes in the style of the Anis cipher (Consecutive Square
 * Differences, Md. Anisur Rahman, UIU).
 *
 * For a byte n (0-255):
 *     Pk   = n + 1
 *     Diff = Pk^2 - (Pk-1)^2 = 2n + 1            (always odd, 1..511)
 *     remainder = Diff mod 26,  quotient = floor(Diff / 26)
 *     token = LETTER(remainder)                      when quotient = 0
 *           = LETTER(remainder) ^ DIGITS(quotient)   otherwise
 * where LETTER(0..25) = A..Z and DIGITS uses A..J for 0..9.
 *
 * IMPORTANT: this layer has NO secret. It is a public, reversible text
 * format (like Base64 with a different look). All secrecy comes from the
 * AES-256-GCM layer in anis-aes.js.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.AnisEncoding = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const DELIMITER = "^";
  const BASE = 26;
  const MAX_DIFF = 2 * 255 + 1; // 511

  const toLetter = (n) => String.fromCharCode(65 + n);
  const toNum = (c) => c.charCodeAt(0) - 65;

  function byteToToken(n) {
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      throw new RangeError("Byte value must be an integer 0-255");
    }
    const pk = n + 1;
    const diff = pk * pk - (pk - 1) * (pk - 1); // consecutive square difference
    const quotient = Math.floor(diff / BASE);
    const remainder = diff % BASE;
    if (quotient === 0) return toLetter(remainder);
    const power = String(quotient)
      .split("")
      .map((d) => toLetter(Number(d)))
      .join("");
    return toLetter(remainder) + DELIMITER + power;
  }

  function tokenToByte(token) {
    const m = /^([A-Z])(?:\^([A-J]{1,2}))?$/.exec(token);
    if (!m) throw new Error('Invalid token "' + token + '"');
    const remainder = toNum(m[1]);
    const quotient =
      m[2] === undefined
        ? 0
        : parseInt(m[2].split("").map((c) => String(toNum(c))).join(""), 10);
    const diff = quotient * BASE + remainder;
    if (diff % 2 === 0 || diff > MAX_DIFF) {
      throw new Error('Token "' + token + '" is not a valid Anis symbol');
    }
    const n = (diff - 1) / 2;
    if (byteToToken(n) !== token) {
      throw new Error('Token "' + token + '" is not in canonical form');
    }
    return n;
  }

  /** Uint8Array -> "R^J A B^JC ..." (tokens separated by one space). */
  function encode(bytes, opts) {
    const perLine = (opts && opts.perLine) || 0;
    const tokens = Array.from(bytes, byteToToken);
    if (!perLine) return tokens.join(" ");
    const lines = [];
    for (let i = 0; i < tokens.length; i += perLine) {
      lines.push(tokens.slice(i, i + perLine).join(" "));
    }
    return lines.join("\n");
  }

  /** "R^J A B^JC ..." -> Uint8Array. Any whitespace may separate tokens. */
  function decode(text) {
    const tokens = String(text).split(/\s+/).filter(Boolean);
    return Uint8Array.from(tokens, tokenToByte);
  }

  return { encode, decode, byteToToken, tokenToByte };
});
