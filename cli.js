#!/usr/bin/env node
/* Command-line interface for the Anis Cipher (AES-256 edition). */
"use strict";
const AES = require("./js/anis-aes.js");
const Classic = require("./js/classic.js");

const USAGE = `Anis Cipher CLI

  node cli.js encrypt [text]        AES-256-GCM encrypt (text from argument or stdin)
  node cli.js decrypt [ciphertext]  AES-256-GCM decrypt
  node cli.js gen                   print a random 144-bit passphrase
  node cli.js classic-encrypt <text> <key>   original cipher (NOT secure)
  node cli.js classic-decrypt <text> <key>

Passphrase: set ANIS_PASSPHRASE, or you will be prompted (input hidden).
Avoid putting the passphrase on the command line; it ends up in shell history.`;

function readStdin() {
  return new Promise((resolve) => {
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (c) => (data += c));
    process.stdin.on("end", () => resolve(data.replace(/\r?\n$/, "")));
  });
}

function promptHidden(question) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) return reject(new Error("No TTY: set ANIS_PASSPHRASE instead."));
    process.stderr.write(question);
    const stdin = process.stdin;
    let value = "";
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    const onData = (ch) => {
      for (const c of ch) {
        if (c === "\r" || c === "\n") {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.removeListener("data", onData);
          process.stderr.write("\n");
          return resolve(value);
        }
        if (c === "\u0003") process.exit(130); // Ctrl-C
        if (c === "\u007f" || c === "\b") value = value.slice(0, -1);
        else value += c;
      }
    };
    stdin.on("data", onData);
  });
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  switch (cmd) {
    case "gen":
      console.log(AES.generatePassphrase(24));
      return;
    case "classic-encrypt":
    case "classic-decrypt": {
      const key = parseInt(rest[1], 10);
      const fn = cmd === "classic-encrypt" ? Classic.encrypt : Classic.decrypt;
      console.log(fn(rest[0] || "", key));
      return;
    }
    case "encrypt":
    case "decrypt": {
      const text = rest.length ? rest.join(" ") : await readStdin();
      const pass = process.env.ANIS_PASSPHRASE || (await promptHidden("Passphrase: "));
      const fn = cmd === "encrypt" ? AES.encrypt : AES.decrypt;
      console.log(await fn(text, pass));
      return;
    }
    default:
      console.log(USAGE);
  }
}

main().catch((e) => {
  console.error("Error: " + e.message);
  process.exit(1);
});
