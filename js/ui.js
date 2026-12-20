/* UI controller: mode switch, keyboard, key wheel, encrypt / decrypt, copy. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const app = $("app");
  const messageInput = $("messageInput");
  const keyInput = $("keyInput");
  const passInput = $("passInput");
  const passHint = $("passHint");
  const output = $("outputMessage");
  const encryptBtn = $("encryptBtn");
  const decryptBtn = $("decryptBtn");
  const copyBtn = $("copyBtn");

  let mode = "aes";

  /* ---------------- output helpers ---------------- */
  function show(text, kind) {
    output.textContent = text;
    output.classList.toggle("placeholder-text", kind === "placeholder");
    output.classList.toggle("error", kind === "error");
  }
  function clearOutput() {
    show("", "placeholder");
  }

  /* ---------------- mode switch ---------------- */
  function setMode(next) {
    mode = next;
    const aes = mode === "aes";
    app.classList.toggle("mode-aes", aes);
    app.classList.toggle("mode-classic", !aes);
    $("modeAes").classList.toggle("active", aes);
    $("modeClassic").classList.toggle("active", !aes);
    $("modeAes").setAttribute("aria-selected", String(aes));
    $("modeClassic").setAttribute("aria-selected", String(!aes));
    $("aesNote").classList.toggle("hidden", !aes);
    $("classicNote").classList.toggle("hidden", aes);
    $("passGroup").classList.toggle("hidden", !aes);
    $("wheelGroup").classList.toggle("hidden", aes);
    clearOutput();
  }
  $("modeAes").addEventListener("click", () => setMode("aes"));
  $("modeClassic").addEventListener("click", () => setMode("classic"));

  /* ---------------- passphrase controls ---------------- */
  function updateHint() {
    const p = passInput.value;
    if (!p) {
      passHint.className = "pass-hint";
      passHint.innerHTML = "&nbsp;";
      return;
    }
    const h = window.AnisAES.passphraseHint(p);
    passHint.className = "pass-hint " + h.label;
    passHint.textContent = "Length score: " + h.label + " (up to ~" + h.bits + " bits if truly random; common words score far lower)";
  }
  passInput.addEventListener("input", updateHint);
  $("togglePass").addEventListener("click", () => {
    const hidden = passInput.type === "password";
    passInput.type = hidden ? "text" : "password";
    $("togglePass").textContent = hidden ? "Hide" : "Show";
  });
  $("genPass").addEventListener("click", () => {
    passInput.value = window.AnisAES.generatePassphrase(24);
    passInput.type = "text";
    $("togglePass").textContent = "Hide";
    updateHint();
    show("New passphrase generated. Save it somewhere safe: without it, nothing can be decrypted.", "placeholder");
  });

  /* ---------------- encrypt / decrypt ---------------- */
  function setBusy(busy) {
    encryptBtn.disabled = busy;
    decryptBtn.disabled = busy;
  }

  async function run(action) {
    const text = messageInput.value;
    if (!text.trim()) {
      show("Type a message first.", "error");
      return;
    }
    setBusy(true);
    try {
      if (mode === "classic") {
        const key = parseInt(keyInput.value, 10);
        const fn = action === "encrypt" ? window.AnisClassic.encrypt : window.AnisClassic.decrypt;
        show(fn(text, key), "ok");
      } else {
        show("Working...", "placeholder");
        await new Promise((r) => setTimeout(r, 20)); // let the browser paint
        const fn = action === "encrypt" ? window.AnisAES.encrypt : window.AnisAES.decrypt;
        show(await fn(action === "encrypt" ? text : text.trim(), passInput.value), "ok");
      }
    } catch (err) {
      show(err.message || String(err), "error");
    } finally {
      setBusy(false);
    }
  }
  encryptBtn.addEventListener("click", () => run("encrypt"));
  decryptBtn.addEventListener("click", () => run("decrypt"));

  /* ---------------- virtual keyboard ---------------- */
  const keyMap = new Map();
  document.querySelectorAll(".key[data-key]").forEach((k) => keyMap.set(k.dataset.key, k));

  document.querySelector(".enigma-keyboard-panel").addEventListener("click", (e) => {
    const key = e.target.closest(".key");
    if (!key) return;
    if (key.id === "clearBtn") {
      messageInput.value = "";
      clearOutput();
    } else if (key.dataset.key !== undefined) {
      messageInput.value += key.dataset.key;
    }
    messageInput.focus();
  });

  function physicalKey(e) {
    const t = e.target;
    if (t === passInput || t === keyInput) return null; // never mirror secrets
    return keyMap.get(e.key.toUpperCase()) || null;
  }
  document.addEventListener("keydown", (e) => {
    const k = physicalKey(e);
    if (k) k.classList.add("pressed");
  });
  document.addEventListener("keyup", (e) => {
    const k = physicalKey(e);
    if (k) k.classList.remove("pressed");
  });

  /* ---------------- classic key wheel ---------------- */
  (function wheelController() {
    const wheel = document.querySelector(".mechanical-wheel");
    if (!wheel || !keyInput) return;
    const MIN = 3;
    let active = false;
    let startY = 0;
    let startValue = MIN;

    function setValue(v) {
      v = Math.max(MIN, v);
      keyInput.value = v;
      wheel.style.transform = "rotate(" + ((v * 15) % 360) + "deg)";
    }
    setValue(parseInt(keyInput.value, 10) || MIN);

    function move(y) {
      if (!active) return;
      setValue(startValue + Math.floor((startY - y) / 8));
    }
    function begin(y) {
      active = true;
      startY = y;
      startValue = parseInt(keyInput.value, 10) || MIN;
    }
    wheel.addEventListener("mousedown", (e) => begin(e.clientY));
    document.addEventListener("mousemove", (e) => move(e.clientY));
    document.addEventListener("mouseup", () => (active = false));
    wheel.addEventListener("touchstart", (e) => begin(e.touches[0].clientY), { passive: true });
    document.addEventListener(
      "touchmove",
      (e) => {
        if (!active) return;
        move(e.touches[0].clientY);
        if (e.cancelable) e.preventDefault();
      },
      { passive: false }
    );
    document.addEventListener("touchend", () => (active = false));
    wheel.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        setValue((parseInt(keyInput.value, 10) || MIN) + (e.deltaY < 0 ? 1 : -1));
      },
      { passive: false }
    );
    keyInput.addEventListener("change", () => setValue(parseInt(keyInput.value, 10) || MIN));
  })();

  /* ---------------- copy ---------------- */
  copyBtn.addEventListener("click", async () => {
    if (output.classList.contains("placeholder-text") || output.classList.contains("error")) return;
    const text = output.textContent.trim();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const area = document.createElement("textarea");
      area.value = text;
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      document.body.removeChild(area);
    }
    copyBtn.textContent = "Copied";
    setTimeout(() => (copyBtn.textContent = "Copy"), 1200);
  });

  /* ---------------- startup check ---------------- */
  if (!(window.crypto && window.crypto.subtle)) {
    show("Web Crypto is unavailable here. Open via https:// or http://localhost to use AES mode.", "error");
  }
})();
