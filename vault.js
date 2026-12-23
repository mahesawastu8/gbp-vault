(() => {
  "use strict";

  const MAGIC = "GBPV";
  const DB_NAME = "gbp_vault_keystore_v1";
  const STORE = "keys";
  const KEY_ID = "master";

  const form = document.getElementById("unlockForm");
  const passInput = document.getElementById("passInput");
  const rememberBox = document.getElementById("rememberDevice");
  const unlockBtn = document.getElementById("unlockBtn");
  const statusEl = document.getElementById("gateStatus");
  const togglePass = document.getElementById("togglePass");

  const setStatus = (msg, isErr = false) => {
    if (!statusEl) return;
    statusEl.textContent = msg;
    statusEl.className = isErr ? "status err" : "status";
  };

  if (togglePass && passInput) {
    togglePass.addEventListener("click", () => {
      const show = passInput.type === "password";
      passInput.type = show ? "text" : "password";
      togglePass.textContent = show ? "Tutup" : "Lihat";
      togglePass.setAttribute("aria-pressed", show ? "true" : "false");
      togglePass.setAttribute("aria-label", show ? "Sembunyikan kunci akses" : "Tampilkan kunci akses");
    });
  }

  function openKeyDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function saveDeviceKey(keyObj, saltB64) {
    const db = await openKeyDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).put({ key: keyObj, saltB64 }, KEY_ID);
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); reject(tx.error); };
    });
  }

  async function loadDeviceKey() {
    try {
      const db = await openKeyDb();
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly");
        const req = tx.objectStore(STORE).get(KEY_ID);
        req.onsuccess = () => { db.close(); resolve(req.result || null); };
        req.onerror = () => { db.close(); reject(req.error); };
      });
    } catch {
      return null;
    }
  }

  async function clearDeviceKey() {
    try {
      const db = await openKeyDb();
      await new Promise((resolve) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).delete(KEY_ID);
        tx.oncomplete = () => { db.close(); resolve(); };
        tx.onerror = () => { db.close(); resolve(); };
      });
    } catch {}
  }

  const b64 = (bytes) => btoa(String.fromCharCode(...bytes));

  function parseEnvelope(buf) {
    const bytes = new Uint8Array(buf);
    if (bytes.length < 4 + 1 + 4 + 16 + 12 + 16) throw new Error("Format vault tidak valid.");
    const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
    if (magic !== MAGIC || bytes[4] !== 1) throw new Error("Versi vault tidak dikenal.");
    const dv = new DataView(buf);
    const iterations = dv.getUint32(5, false);
    const salt = bytes.slice(9, 25);
    const iv = bytes.slice(25, 37);
    const ciphertext = bytes.slice(37);
    return { iterations, salt, iv, ciphertext };
  }

  async function deriveKey(password, salt, iterations) {
    const baseKey = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  }

  async function gunzipToJson(bytes) {
    const ds = new DecompressionStream("gzip");
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    const text = await new Response(stream).text();
    return JSON.parse(text);
  }

  async function decryptEnvelope(buf, key) {
    const { iv, ciphertext } = parseEnvelope(buf);
    const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    return gunzipToJson(new Uint8Array(plainBuf));
  }

  async function encryptJson(obj, key, salt, iterations) {
    const cs = new CompressionStream("gzip");
    const stream = new Blob([JSON.stringify(obj)]).stream().pipeThrough(cs);
    const gz = new Uint8Array(await new Response(stream).arrayBuffer());
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, gz));
    const out = new Uint8Array(4 + 1 + 4 + 16 + 12 + ct.length);
    out.set([71, 66, 80, 86, 1], 0);
    new DataView(out.buffer).setUint32(5, iterations, false);
    out.set(salt, 9);
    out.set(iv, 25);
    out.set(ct, 37);
    return out;
  }

  let cachedCoreBuf = null;
  async function fetchCoreBuf() {
    if (cachedCoreBuf) return cachedCoreBuf;
    const r = await fetch("./vault-core.bin", { cache: "no-cache" });
    if (!r.ok) throw new Error(`Gagal mengunduh vault (${r.status}).`);
    cachedCoreBuf = await r.arrayBuffer();
    return cachedCoreBuf;
  }

  function bootApp(core, ctx) {
    window.__GBP_VAULT__ = ctx;
    const runtimeFn = new Function("core", "ctx", core.runtime_js);
    runtimeFn(core, ctx);
  }

  async function unlockWithKey(key, env, buf, saveKey) {
    const core = await decryptEnvelope(buf, key);
    if (saveKey) await saveDeviceKey(key, b64(env.salt));
    const ctx = {
      key,
      salt: env.salt,
      iterations: env.iterations,
      decryptEnvelope: (b) => decryptEnvelope(b, key),
      encryptJson: (obj) => encryptJson(obj, key, env.salt, env.iterations),
      lock: async (forgetDevice = true) => {
        if (forgetDevice) await clearDeviceKey();
        location.reload();
      },
    };
    bootApp(core, ctx);
  }

  async function tryAutoUnlock() {
    const saved = await loadDeviceKey();
    if (!saved || !saved.key) return;
    setStatus("Membuka ruang kerja tersimpan...");
    if (unlockBtn) unlockBtn.disabled = true;
    try {
      const buf = await fetchCoreBuf();
      const env = parseEnvelope(buf);
      if (b64(env.salt) !== saved.saltB64) {
        await clearDeviceKey();
        setStatus("Kunci akses telah diperbarui. Silakan masukkan kunci akses baru.");
        if (unlockBtn) unlockBtn.disabled = false;
        return;
      }
      await unlockWithKey(saved.key, env, buf, false);
    } catch {
      await clearDeviceKey();
      setStatus("Sesi perangkat kedaluwarsa. Masukkan kunci akses kembali.");
      if (unlockBtn) unlockBtn.disabled = false;
    }
  }

  if (form) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = (passInput?.value || "").trim();
      if (!pw) return;
      if (unlockBtn) unlockBtn.disabled = true;
      setStatus("Memverifikasi kunci akses...");
      try {
        const buf = await fetchCoreBuf();
        const env = parseEnvelope(buf);
        const key = await deriveKey(pw, env.salt, env.iterations);
        await unlockWithKey(key, env, buf, Boolean(rememberBox?.checked));
      } catch (err) {
        const msg = err && err.name === "OperationError"
          ? "Kunci akses salah. Periksa kembali dan coba lagi."
          : (err && err.message) || "Gagal membuka ruang kerja.";
        setStatus(msg, true);
        if (unlockBtn) unlockBtn.disabled = false;
        passInput?.focus();
        passInput?.select();
      }
    });
  }

  if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  }

  tryAutoUnlock();
})();
