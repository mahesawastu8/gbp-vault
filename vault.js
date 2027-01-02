(() => {
  "use strict";

  const MAGIC = "GBPV";
  const DB_NAME = "gbp_vault_keystore_v1";
  const STORE = "keys";
  const KEY_ID = "master";
  const MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024;
  const LOCK_SESSION_KEY = "gbp_vault_manual_locked";
  const FAIL_COUNT_KEY = "gbp_vault_fail_count";
  const BACKOFF_MS = [0, 0, 1000, 2000, 5000, 15000];

  const form = document.getElementById("unlockForm");
  const passInput = document.getElementById("passInput");
  const rememberBox = document.getElementById("rememberDevice");
  const unlockBtn = document.getElementById("unlockBtn");
  const statusEl = document.getElementById("gateStatus");
  const togglePass = document.getElementById("togglePass");
  const origBtnLabel = unlockBtn ? unlockBtn.textContent : "Buka Ruang Kerja";

  let isUnlocking = false;
  let cooldownTimer = null;

  const setStatus = (msg, isErr = false) => {
    if (!statusEl) return;
    statusEl.setAttribute("role", isErr ? "alert" : "status");
    statusEl.textContent = msg;
    statusEl.className = isErr ? "status err" : "status";
  };

  const setBusy = (busy, label = null) => {
    if (unlockBtn) {
      unlockBtn.disabled = busy;
      if (busy) unlockBtn.setAttribute("aria-busy", "true");
      else unlockBtn.removeAttribute("aria-busy");
      unlockBtn.textContent = busy && label ? label : origBtnLabel;
    }
    if (passInput) passInput.disabled = busy;
    if (togglePass) togglePass.disabled = busy;
  };

  const nextFrame = () => new Promise((r) => requestAnimationFrame(() => r()));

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
    if (typeof indexedDB === "undefined") {
      return Promise.reject(new Error("IndexedDB tidak tersedia di browser ini."));
    }
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          reject(new Error("Penyimpanan kunci lokal timeout."));
        }
      }, 2500);
      const done = (fn, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fn(val);
      };
      let req;
      try {
        req = indexedDB.open(DB_NAME, 1);
      } catch (err) {
        done(reject, err);
        return;
      }
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
      };
      req.onblocked = () => done(reject, new Error("Penyimpanan kunci lokal sedang terkunci tab lain."));
      req.onsuccess = () => {
        const db = req.result;
        db.onversionchange = () => {
          try { db.close(); } catch {}
        };
        done(resolve, db);
      };
      req.onerror = () => done(reject, req.error || new Error("Gagal membuka penyimpanan kunci."));
    });
  }

  async function saveDeviceKey(keyObj, saltB64) {
    const db = await openKeyDb();
    return new Promise((resolve, reject) => {
      let tx;
      try {
        tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).put({ key: keyObj, saltB64 }, KEY_ID);
      } catch (err) {
        try { db.close(); } catch {}
        reject(err);
        return;
      }
      tx.oncomplete = () => { try { db.close(); } catch {} resolve(); };
      tx.onerror = () => { try { db.close(); } catch {} reject(tx.error || new Error("Gagal menyimpan kunci.")); };
      tx.onabort = () => { try { db.close(); } catch {} reject(tx.error || new Error("Penyimpanan kunci dibatalkan.")); };
    });
  }

  async function loadDeviceKey() {
    try {
      const db = await openKeyDb();
      return await new Promise((resolve, reject) => {
        let tx;
        let req;
        try {
          tx = db.transaction(STORE, "readonly");
          req = tx.objectStore(STORE).get(KEY_ID);
        } catch (err) {
          try { db.close(); } catch {}
          reject(err);
          return;
        }
        req.onsuccess = () => { try { db.close(); } catch {} resolve(req.result || null); };
        req.onerror = () => { try { db.close(); } catch {} reject(req.error); };
        tx.onabort = () => { try { db.close(); } catch {} reject(tx.error); };
      });
    } catch {
      return null;
    }
  }

  function deleteKeyDatabase() {
    if (typeof indexedDB === "undefined") return Promise.resolve(true);
    return new Promise((resolve) => {
      let settled = false;
      const timer = setTimeout(() => { if (!settled) { settled = true; resolve(false); } }, 2500);
      const finish = (ok) => { if (!settled) { settled = true; clearTimeout(timer); resolve(ok); } };
      try {
        const req = indexedDB.deleteDatabase(DB_NAME);
        req.onsuccess = () => finish(true);
        req.onerror = () => finish(false);
        req.onblocked = () => finish(false);
      } catch {
        finish(false);
      }
    });
  }

  async function clearDeviceKey() {
    try {
      const db = await openKeyDb();
      const cleared = await new Promise((resolve, reject) => {
        let tx;
        try {
          tx = db.transaction(STORE, "readwrite");
          tx.objectStore(STORE).delete(KEY_ID);
        } catch (err) {
          try { db.close(); } catch {}
          reject(err);
          return;
        }
        tx.oncomplete = () => { try { db.close(); } catch {} resolve(true); };
        tx.onerror = () => { try { db.close(); } catch {} reject(tx.error); };
        tx.onabort = () => { try { db.close(); } catch {} reject(tx.error); };
      });
      if (cleared) return true;
    } catch {}
    return deleteKeyDatabase();
  }

  const b64 = (bytes) => {
    let bin = "";
    const step = 0x8000;
    for (let i = 0; i < bytes.length; i += step) {
      bin += String.fromCharCode(...bytes.subarray(i, i + step));
    }
    return btoa(bin);
  };

  function parseEnvelope(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    if (bytes.length < 4 + 1 + 4 + 16 + 12 + 16) throw new Error("Format vault tidak valid.");
    const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
    const version = bytes[4];
    if (magic !== MAGIC || (version !== 1 && version !== 2)) throw new Error("Versi vault tidak dikenal.");
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const iterations = dv.getUint32(5, false);
    if (iterations < 600000 || iterations > 2000000) {
      throw new Error("Parameter keamanan vault tidak valid.");
    }
    const aad = version >= 2 ? bytes.slice(0, 25) : null;
    const salt = bytes.slice(9, 25);
    const iv = bytes.slice(25, 37);
    const ciphertext = bytes.slice(37);
    return { version, iterations, aad, salt, iv, ciphertext };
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
    if (typeof DecompressionStream === "undefined") {
      throw new Error("Browser ini belum mendukung dekompresi vault.");
    }
    try {
      const ds = new DecompressionStream("gzip");
      const reader = new Blob([bytes]).stream().pipeThrough(ds).getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_DECOMPRESSED_BYTES) {
          try { await reader.cancel(); } catch {}
          throw new Error("Ukuran payload vault melebihi batas aman.");
        }
        chunks.push(value);
      }
      const out = new Uint8Array(total);
      let off = 0;
      for (const ch of chunks) {
        out.set(ch, off);
        off += ch.byteLength;
      }
      const text = new TextDecoder("utf-8", { fatal: true }).decode(out);
      return JSON.parse(text);
    } catch {
      throw new Error("Payload vault rusak atau tidak didukung.");
    }
  }

  async function decryptEnvelope(buf, key) {
    const { aad, iv, ciphertext } = parseEnvelope(buf);
    const alg = aad ? { name: "AES-GCM", iv, additionalData: aad } : { name: "AES-GCM", iv };
    const plainBuf = await crypto.subtle.decrypt(alg, key, ciphertext);
    return gunzipToJson(new Uint8Array(plainBuf));
  }

  async function encryptJson(obj, key, salt, iterations) {
    if (typeof CompressionStream === "undefined") {
      throw new Error("Browser ini belum mendukung kompresi vault.");
    }
    if (!(salt instanceof Uint8Array) || salt.length !== 16) {
      throw new Error("Salt enkripsi tidak valid.");
    }
    if (!Number.isInteger(iterations) || iterations < 600000 || iterations > 2000000) {
      throw new Error("Iterasi KDF tidak valid.");
    }
    const cs = new CompressionStream("gzip");
    const stream = new Blob([JSON.stringify(obj)]).stream().pipeThrough(cs);
    const gz = new Uint8Array(await new Response(stream).arrayBuffer());
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const header = new Uint8Array(25);
    header.set([71, 66, 80, 86, 2], 0);
    new DataView(header.buffer).setUint32(5, iterations, false);
    header.set(salt, 9);
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: header }, key, gz),
    );
    const out = new Uint8Array(25 + 12 + ct.length);
    out.set(header, 0);
    out.set(iv, 25);
    out.set(ct, 37);
    return out;
  }

  let cachedCoreBuf = null;
  let cachedCoreAt = 0;
  async function fetchCoreBuf(forceFresh = false) {
    if (!forceFresh && cachedCoreBuf && Date.now() - cachedCoreAt < 60000) return cachedCoreBuf;
    const r = await fetch("./vault-core.bin", { cache: "no-cache" });
    if (!r.ok) throw new Error(`Gagal mengunduh ruang kerja (HTTP ${r.status}).`);
    cachedCoreBuf = await r.arrayBuffer();
    cachedCoreAt = Date.now();
    return cachedCoreBuf;
  }

  function purgeSensitiveLocalStorage() {
    try {
      const toRemove = [];
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && k !== "gbp_theme" && (k.startsWith("gbp_") || k.startsWith("gbp-"))) {
          toRemove.push(k);
        }
      }
      toRemove.forEach((k) => localStorage.removeItem(k));
    } catch (err) {
      console.warn("Gagal membersihkan localStorage:", err);
    }
    try {
      const sessRemove = [];
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (k && k !== LOCK_SESSION_KEY && (k.startsWith("gbp_") || k.startsWith("gbp-"))) {
          sessRemove.push(k);
        }
      }
      sessRemove.forEach((k) => sessionStorage.removeItem(k));
    } catch {}
  }

  function randomBootKey() {
    if (crypto.randomUUID) return "__gbpBoot_" + crypto.randomUUID().replace(/-/g, "");
    const rnd = crypto.getRandomValues(new Uint8Array(12));
    return "__gbpBoot_" + Array.from(rnd, (x) => x.toString(16).padStart(2, "0")).join("");
  }

  function bootApp(core, ctx) {
    if (!core || typeof core.runtime_js !== "string" || !core.runtime_js.trim()) {
      return Promise.reject(new Error("Modul runtime ruang kerja tidak valid."));
    }
    return new Promise((resolve, reject) => {
      const bootKey = randomBootKey();
      const qrSrc = core.qrcode_js ? `${core.qrcode_js};\n` : "";
      const blob = new Blob(
        [`window[${JSON.stringify(bootKey)}] = function(core, ctx) {\n${qrSrc}${core.runtime_js}\n};`],
        { type: "text/javascript" },
      );
      const url = URL.createObjectURL(blob);
      const script = document.createElement("script");
      const cleanup = () => {
        URL.revokeObjectURL(url);
        script.remove();
        delete window[bootKey];
      };
      script.src = url;
      script.onload = () => {
        const fn = window[bootKey];
        cleanup();
        if (typeof fn !== "function") {
          reject(new Error("Gagal memuat modul aplikasi."));
          return;
        }
        try {
          Object.defineProperty(window, "__GBP_VAULT__", {
            value: Object.freeze({ active: true }),
            writable: false,
            configurable: true,
          });
        } catch {
          window.__GBP_VAULT__ = Object.freeze({ active: true });
        }
        Promise.resolve()
          .then(() => fn(core, ctx))
          .then(resolve, (err) => {
            try { delete window.__GBP_VAULT__; } catch {}
            reject(err);
          });
      };
      script.onerror = () => {
        cleanup();
        try { delete window.__GBP_VAULT__; } catch {}
        reject(new Error("Gagal menjalankan modul aplikasi."));
      };
      try {
        document.head.appendChild(script);
      } catch (err) {
        cleanup();
        reject(err);
      }
    });
  }

  async function unlockWithKey(key, env, buf, saveKey) {
    const core = await decryptEnvelope(buf, key);
    let isLocked = false;
    const ctx = {
      key,
      salt: env.salt,
      iterations: env.iterations,
      isLocked: () => isLocked,
      decryptEnvelope: (b) => decryptEnvelope(b, key),
      encryptJson: (obj) => {
        if (isLocked) return Promise.reject(new Error("Vault terkunci."));
        return encryptJson(obj, key, env.salt, env.iterations);
      },
      lock: async (forgetDevice = true) => {
        isLocked = true;
        let clearedOk = true;
        try {
          if (forgetDevice) {
            clearedOk = await clearDeviceKey();
            try { sessionStorage.removeItem(LOCK_SESSION_KEY); } catch {}
          } else {
            try { sessionStorage.setItem(LOCK_SESSION_KEY, "1"); } catch {}
          }
        } finally {
          purgeSensitiveLocalStorage();
        }
        if (forgetDevice && !clearedOk) {
          alert("Peringatan: Kunci perangkat di browser gagal dihapus penuh. Tutup tab lain lalu hapus data situs untuk keamanan maksimal.");
        }
        location.reload();
      },
    };
    await bootApp(core, ctx);
    if (saveKey) {
      try {
        await saveDeviceKey(key, b64(env.salt));
      } catch {
        console.warn("Kunci perangkat tidak dapat disimpan di browser ini (mode privat / kuota penuh).");
      }
    }
    if (passInput) passInput.value = "";
    try {
      sessionStorage.removeItem(FAIL_COUNT_KEY);
      sessionStorage.removeItem(LOCK_SESSION_KEY);
    } catch {}
  }

  function isBadCryptoKeyErr(err) {
    const n = err && err.name;
    return n === "OperationError" || n === "InvalidAccessError" || n === "DataError" || n === "TypeError";
  }

  function formatUnlockError(err) {
    if (err && err.name === "OperationError") {
      return "Kunci akses salah. Periksa kembali dan coba lagi.";
    }
    if (typeof navigator !== "undefined" && !navigator.onLine) {
      return "Perangkat sedang offline dan data ruang kerja belum tersimpan di cache.";
    }
    if (err && err.name === "TypeError") {
      return "Koneksi ke server terputus. Periksa jaringan lalu coba lagi.";
    }
    return (err && err.message) || "Gagal membuka ruang kerja.";
  }

  function startFailCooldown() {
    let fails = 0;
    try {
      fails = Number(sessionStorage.getItem(FAIL_COUNT_KEY) || "0") + 1;
      sessionStorage.setItem(FAIL_COUNT_KEY, String(fails));
    } catch {
      fails = 1;
    }
    const waitMs = BACKOFF_MS[Math.min(fails - 1, BACKOFF_MS.length - 1)] || 0;
    if (waitMs <= 0) return;
    clearInterval(cooldownTimer);
    let rem = Math.ceil(waitMs / 1000);
    setBusy(true, `Tunggu ${rem} dtk...`);
    cooldownTimer = setInterval(() => {
      rem -= 1;
      if (rem <= 0) {
        clearInterval(cooldownTimer);
        cooldownTimer = null;
        setBusy(false);
        passInput?.focus();
      } else if (unlockBtn) {
        unlockBtn.textContent = `Tunggu ${rem} dtk...`;
      }
    }, 1000);
  }

  async function tryAutoUnlock() {
    if (isUnlocking) return;
    try {
      if (sessionStorage.getItem(LOCK_SESSION_KEY) === "1") {
        setStatus("Ruang kerja terkunci. Masukkan kunci akses untuk membuka kembali.");
        return;
      }
    } catch {}
    const saved = await loadDeviceKey();
    if (!saved || !saved.key || typeof saved.saltB64 !== "string" || !saved.saltB64) {
      if (saved) await clearDeviceKey();
      if (passInput && window.matchMedia?.("(pointer: fine)").matches) passInput.focus();
      return;
    }
    isUnlocking = true;
    setStatus("Membuka ruang kerja tersimpan...");
    setBusy(true, "Membuka...");
    try {
      const buf = await fetchCoreBuf();
      const env = parseEnvelope(buf);
      if (b64(env.salt) !== saved.saltB64) {
        await clearDeviceKey();
        setStatus("Kunci akses telah diperbarui. Silakan masukkan kunci akses baru.", true);
        setBusy(false);
        passInput?.focus();
        return;
      }
      await unlockWithKey(saved.key, env, buf, false);
    } catch (err) {
      if (isBadCryptoKeyErr(err)) {
        await clearDeviceKey();
        setStatus("Sesi perangkat kedaluwarsa. Masukkan kunci akses kembali.", true);
      } else {
        setStatus("Koneksi terputus atau server belum merespons. Kunci perangkat tetap tersimpan — coba muat ulang saat online.", true);
      }
      setBusy(false);
      passInput?.focus();
    } finally {
      isUnlocking = false;
    }
  }

  if (form) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (isUnlocking || cooldownTimer) return;
      const pw = passInput?.value || "";
      if (!pw) {
        setStatus("Masukkan kunci akses terlebih dahulu.", true);
        passInput?.focus();
        return;
      }
      isUnlocking = true;
      setBusy(true, "Mengunduh...");
      setStatus("Mengunduh ruang kerja...");
      let failedWrongKey = false;
      try {
        const buf = await fetchCoreBuf();
        const env = parseEnvelope(buf);
        setStatus("Mendekripsi kunci akses...");
        setBusy(true, "Mendekripsi...");
        await nextFrame();
        const key = await deriveKey(pw, env.salt, env.iterations);
        await unlockWithKey(key, env, buf, Boolean(rememberBox?.checked));
      } catch (err) {
        failedWrongKey = Boolean(err && err.name === "OperationError");
        setStatus(formatUnlockError(err), true);
      } finally {
        isUnlocking = false;
        if (failedWrongKey) {
          startFailCooldown();
        }
        if (!cooldownTimer) {
          setBusy(false);
          if (failedWrongKey) {
            passInput?.focus();
            passInput?.select();
          }
        }
      }
    });
  }

  if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
    let hasController = Boolean(navigator.serviceWorker.controller);
    const signalUpdate = (reg) => {
      window.__gbpVaultUpdatedPending = true;
      window.__gbpApplySwUpdate = () => {
        if (reg && reg.waiting) {
          reg.waiting.postMessage({ type: "SKIP_WAITING" });
        } else {
          location.reload();
        }
      };
      window.dispatchEvent(new CustomEvent("gbp-vault-updated"));
    };
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (hasController) {
        if (window.__gbpUserRequestedReload && !window.__gbpSwReloaded) {
          window.__gbpSwReloaded = true;
          location.reload();
        } else {
          window.__gbpVaultUpdatedPending = true;
          window.dispatchEvent(new CustomEvent("gbp-vault-updated"));
        }
      } else {
        hasController = true;
      }
    });
    navigator.serviceWorker
      .register("./sw.js", { updateViaCache: "none" })
      .then((reg) => {
        if (reg.waiting && navigator.serviceWorker.controller) {
          signalUpdate(reg);
        }
        reg.addEventListener("updatefound", () => {
          const nw = reg.installing;
          if (!nw) return;
          nw.addEventListener("statechange", () => {
            if (nw.state === "installed" && navigator.serviceWorker.controller) {
              signalUpdate(reg);
            }
          });
        });
      })
      .catch((err) => console.warn("SW register gagal:", err));
  }

  tryAutoUnlock();
})();
