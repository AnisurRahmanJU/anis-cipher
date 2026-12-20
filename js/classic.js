/**
 * Classic Anis Cipher (original algorithm, kept for study and comparison).
 * Consecutive Square Differences Cryptography - Md. Anisur Rahman (UIU).
 *
 * WARNING: this is an educational cipher. It is a monoalphabetic substitution
 * (same letter -> same token) and is NOT secure. Use the AES-256 mode for real data.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.AnisClassic = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const DELIMITER = "^";

  function mapToNum(char) {
    return char.charCodeAt(0) - 65;
  }
  function mapToChar(num) {
    if (num < 0) num = 0;
    return String.fromCharCode((num % 26) + 65);
  }

  /** Algorithm 1 */
  function encrypt(plaintext, key) {
    if (!plaintext || isNaN(key) || key <= 0) return "Please enter valid text and a positive key.";
    const upperText = plaintext.toUpperCase();
    const tokens = [];
    for (let i = 0; i < upperText.length; i++) {
      const char = upperText[i];
      if (char < "A" || char > "Z") {
        tokens.push(char === " " ? "" : char);
        continue;
      }
      const P = mapToNum(char);
      const Pk = P * key;
      const Diff = Math.pow(Pk, 2) - Math.pow(Pk - 1, 2);
      if (Diff < 26) {
        tokens.push(mapToChar(Diff));
      } else {
        const remainder = Diff % 26;
        const quotient = Math.floor(Diff / 26);
        let power = "";
        for (const digit of quotient.toString()) power += mapToChar(parseInt(digit, 10));
        tokens.push(mapToChar(remainder) + DELIMITER + power);
      }
    }
    return tokens.join(" ");
  }

  /** Algorithm 2 */
  function decrypt(ciphertext, key) {
    if (!ciphertext || isNaN(key) || key <= 0) return "Please enter valid text and a positive key.";
    const tokens = ciphertext.split(" ");
    let recovered = "";
    let prevSpace = false;
    for (const token of tokens) {
      if (token === "") {
        if (!prevSpace) {
          recovered += " ";
          prevSpace = true;
        }
        continue;
      }
      prevSpace = false;
      if (token.length === 1 && (token < "A" || token > "Z")) {
        recovered += token;
        continue;
      }
      let Diff;
      if (token.includes(DELIMITER) && token.length > 1) {
        const [valChar, power] = token.split(DELIMITER);
        let quotientStr = "";
        for (const c of power) quotientStr += mapToNum(c).toString();
        Diff = 26 * parseInt(quotientStr, 10) + mapToNum(valChar);
      } else {
        Diff = mapToNum(token);
      }
      const Pk = (Diff + 1) / 2;
      recovered += mapToChar(Math.round(Pk / key));
    }
    return recovered.trim();
  }

  return { encrypt, decrypt };
});
