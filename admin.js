/*
  admin.js (Halaman Admin)
  - Login password sederhana (hash SHA-256 di localStorage)
  - Kelola anggota (tambah, import/export CSV)
  - Kelola jadwal piket (harian, kalender mingguan, import/export CSV)
  - Generate QR dinamis setiap 5 menit (token berbasis windowTime)
  - Pantau dashboard real-time (auto-refresh 10 detik)
  - Rekap harian/mingguan/bulanan
  - Pengaturan: lokasi sekretariat, radius, jam batas terlambat, secret key

  Batasan keamanan:
  Tanpa backend, rahasia tidak benar-benar bisa disembunyikan dari pengguna.
  Sistem ini meningkatkan hambatan manipulasi (token berumur pendek + GPS),
  namun tidak bisa menjamin anti manipulasi 100%.
*/

(function () {
  "use strict";

  // ===== Konstanta =====

  const CHANNEL_NAME = "absensi-sekre";

  // LocalStorage keys
  const KEY_SETTINGS = "sekre_settings";
  const KEY_ANGGOTA = "sekre_anggota";
  const KEY_JADWAL = "sekre_jadwal_piket";

  // ===== Util DOM =====

  function $(id) { return document.getElementById(id); }

  function pad2(n) { return String(n).padStart(2, "0"); }

  function formatDateYYYYMMDD(d) {
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  }

  function formatTimeHHMMSS(d) {
    return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  }

  function formatDateIndo(d) {
    const hari = ["Minggu", "Senin", "Selasa", "Rabu", "Kamis", "Jumat", "Sabtu"][d.getDay()];
    const bulan = [
      "Januari", "Februari", "Maret", "April", "Mei", "Juni",
      "Juli", "Agustus", "September", "Oktober", "November", "Desember",
    ][d.getMonth()];
    return `${hari}, ${d.getDate()} ${bulan} ${d.getFullYear()}`;
  }

  function unixSecNow() { return Math.floor(Date.now() / 1000); }

  function secondsUntil(tsSec) {
    return Math.max(0, Math.floor(tsSec - unixSecNow()));
  }

  function showToast(message, type = "success") {
    const toast = $("toast");
    if (!toast) return;
    toast.textContent = message;
    toast.style.borderLeftColor = type === "error" ? "var(--red)" : "var(--primary)";
    toast.classList.add("show");
    window.setTimeout(() => toast.classList.remove("show"), 3000);
  }

  function downloadText(filename, text, mime = "text/plain") {
    const blob = new Blob([text], { type: `${mime};charset=utf-8` });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function downloadJSON(filename, obj) {
    downloadText(filename, JSON.stringify(obj, null, 2), "application/json");
  }

  function escapeCsvCell(v) {
    const s = String(v ?? "");
    if (s.includes(",") || s.includes("\n") || s.includes('"')) {
      return `"${s.replace(/"/g, '""')}"`;
    }
    return s;
  }

  function toCSV(rows) {
    return rows.map((r) => r.map(escapeCsvCell).join(",")).join("\n") + "\n";
  }

  function parseCSV(text) {
    // Parser CSV sederhana (tanpa dukungan quote kompleks).
    // Untuk kebutuhan internal: format data import yang terkontrol.
    const lines = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    return lines.map((l) => l.split(",").map((c) => c.trim()));
  }

  function getISOWeek(date) {
    const d = new Date(Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()));
    const dayNum = d.getUTCDay() || 7;
    d.setUTCDate(d.getUTCDate() + 4 - dayNum);
    const yearStart = new Date(Date.UTC(d.getUTCFullYear(), 0, 1));
    const weekNo = Math.ceil((((d - yearStart) / 86400000) + 1) / 7);
    return { year: d.getUTCFullYear(), week: weekNo };
  }

  // ===== Storage =====

  function getSettings() {
    try {
      const raw = localStorage.getItem(KEY_SETTINGS);
      if (!raw) return null;
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }

  function saveSettings(s) {
    localStorage.setItem(KEY_SETTINGS, JSON.stringify(s));
  }

  function getAnggota() {
    try {
      const raw = localStorage.getItem(KEY_ANGGOTA);
      const arr = raw ? JSON.parse(raw) : [];
      return Array.isArray(arr) ? arr : [];
    } catch {
      return [];
    }
  }

  function saveAnggota(arr) {
    localStorage.setItem(KEY_ANGGOTA, JSON.stringify(arr));
  }

  function getJadwal() {
    try {
      const raw = localStorage.getItem(KEY_JADWAL);
      const obj = raw ? JSON.parse(raw) : {};
      return obj && typeof obj === "object" ? obj : {};
    } catch {
      return {};
    }
  }

  function saveJadwal(obj) {
    localStorage.setItem(KEY_JADWAL, JSON.stringify(obj));
  }

  function logKey(dateStr) {
    return `sekre_log_${dateStr}`;
  }

  function getLog(dateStr) {
    try {
      const raw = localStorage.getItem(logKey(dateStr));
      const arr = raw ? JSON.parse(raw) : [];
      return Array.isArray(arr) ? arr : [];
    } catch {
      return [];
    }
  }

  function saveLog(dateStr, arr) {
    localStorage.setItem(logKey(dateStr), JSON.stringify(arr));
  }

  function getAllLogDates() {
    return Object.keys(localStorage)
      .filter((k) => k.startsWith("sekre_log_"))
      .map((k) => k.replace("sekre_log_", ""))
      .sort();
  }

  // ===== Crypto =====

  async function sha256Hex(text) {
    const normalized = String(text ?? "");
    if (globalThis.crypto && crypto.subtle) {
      const enc = new TextEncoder();
      const data = enc.encode(normalized);
      const hashBuf = await crypto.subtle.digest("SHA-256", data);
      const bytes = new Uint8Array(hashBuf);
      return Array.from(bytes)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    }

    // Fallback untuk browser yang tidak menyediakan SubtleCrypto.
    // Tidak seaman SHA-256, namun menjaga aplikasi tetap berjalan.
    let h = 2166136261;
    for (let i = 0; i < normalized.length; i++) {
      h ^= normalized.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    const hex8 = (h >>> 0).toString(16).padStart(8, "0");
    return hex8.repeat(8);
  }

  function randomSecret(len = 8) {
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const buf = new Uint8Array(len);
    crypto.getRandomValues(buf);
    return Array.from(buf).map((b) => chars[b % chars.length]).join("");
  }

  function randomNonce(len = 4) {
    // Nonce pendek agar payload QR tetap kecil
    return randomSecret(len);
  }

  // ===== Token generator sesuai spesifikasi =====

  function generateToken(type, dateStr, secretKey, nonce = randomNonce()) {
    const iat = unixSecNow();
    // Token = btoa(type + ":" + dateStr + ":" + iat + ":" + SECRET_KEY + ":" + nonce)
    // iat (issued-at) membuat expiry selalu 5 menit dari saat generate.
    return btoa(`${type}:${dateStr}:${iat}:${secretKey}:${nonce}`);
  }

  async function getSecretHash(secretKey) {
    return sha256Hex(secretKey);
  }

  // ===== Login =====

  async function ensureDefaultSettings() {
    const existing = getSettings();

    const defaultPassword = "admin123";
    const defaultHash = await sha256Hex(defaultPassword);

    // Jika sudah ada settings, pastikan field wajib ada.
    if (existing && typeof existing === "object") {
      const repaired = { ...existing };
      if (!repaired.nama_org) repaired.nama_org = "ABSENSI HMTE FT UNP";
      if (!repaired.secret_key) repaired.secret_key = randomSecret(8);
      if (!repaired.password_hash) repaired.password_hash = defaultHash;
      if (!Number.isFinite(Number(repaired.sekre_lat))) repaired.sekre_lat = -0.9492;
      if (!Number.isFinite(Number(repaired.sekre_lng))) repaired.sekre_lng = 100.3543;
      if (!Number.isFinite(Number(repaired.radius_meter))) repaired.radius_meter = 100;
      if (!repaired.jam_batas_terlambat) repaired.jam_batas_terlambat = "08:00";

      saveSettings(repaired);
      return repaired;
    }

    const fresh = {
      nama_org: "ABSENSI HMTE FT UNP",
      secret_key: randomSecret(8),
      password_hash: defaultHash,
      sekre_lat: -0.9492,
      sekre_lng: 100.3543,
      radius_meter: 100,
      jam_batas_terlambat: "08:00",
    };

    saveSettings(fresh);
    return fresh;
  }

  async function checkPassword(input) {
    const s = getSettings();
    if (!s?.password_hash) return false;
    const normalized = String(input ?? "").trim();
    const hash = await sha256Hex(normalized);
    return hash === s.password_hash;
  }

  async function resetPasswordToDefault() {
    const ok = confirm("Reset password admin menjadi admin123?");
    if (!ok) return;
    const key = prompt("Ketik RESET untuk konfirmasi:");
    if (key !== "RESET") {
      showToast("Dibatalkan.", "error");
      return;
    }

    const s = await ensureDefaultSettings();
    s.password_hash = await sha256Hex("admin123");
    saveSettings(s);
    showToast("Password direset ke admin123.");
  }

  function setLoggedIn(v) {
    sessionStorage.setItem("sekre_admin_logged_in", v ? "1" : "0");
  }

  function isLoggedIn() {
    return sessionStorage.getItem("sekre_admin_logged_in") === "1";
  }

  // ===== UI Tabs =====

  function switchAdminTab(name) {
    document.querySelectorAll(".admin-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === name);
    });
    document.querySelectorAll(".admin-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${name}`);
    });

    // Generate ulang QR ketika panel QR dibuka (lebih stabil)
    if (name === "qr") {
      // Tidak await: biar UI tetap responsif
      renderQr();
    }
  }

  // ===== QR Code library load =====

  function loadQRCodeLib() {
    return new Promise((resolve) => {
      if (typeof QRCode !== "undefined") {
        resolve();
        return;
      }
      const s = document.createElement("script");
      s.src = "https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js";
      s.async = true;
      s.onload = () => resolve();
      s.onerror = () => {
        showToast("Gagal memuat library QR. Pastikan file vendor/qrcode.min.js ada atau koneksi internet aktif.", "error");
        resolve();
      };
      document.head.appendChild(s);
    });
  }

  // ===== QR Generator state =====

  const qrState = {
    expiresAtSec: null,
    timer: null,
    lastUrl: null,
    lastToken: null,
    lastLabel: null,
  };

  async function renderQr() {
    try {
      const settings = getSettings();
      const dateStr = $("qr-date").value;
      const type = $("qr-type").value;

    if (!dateStr) {
      showToast("Tanggal belum diisi.", "error");
      return;
    }

    // Untuk piket: simpan jadwal dari checklist
    if (type === "piket") {
      const ids = getCheckedIds("piket-checklist");
      const jadwal = getJadwal();
      jadwal[dateStr] = ids;
      saveJadwal(jadwal);
    }

      await loadQRCodeLib();

      if (typeof QRCode === "undefined") {
        showToast("Library QR tidak tersedia. QR tidak bisa ditampilkan.", "error");
        return;
      }

      if (location.protocol === "file:") {
        showToast("Agar QR stabil, jalankan via server lokal (http://localhost) atau hosting HTTPS.", "error");
      }

      const token = generateToken(type, dateStr, settings.secret_key);

      // Expiry token: 5 menit dari generate
      const expiresAtSec = unixSecNow() + 300;
      qrState.expiresAtSec = expiresAtSec;

      // Buat URL index.html relatif dari admin.html (lebih stabil untuk berbagai base path hosting)
      const url = new URL("index.html", window.location.href);
      // Param dibuat singkat agar QR tidak kepanjangan
      url.searchParams.set("t", token);
      url.searchParams.set("a", Number(settings.sekre_lat).toFixed(5));
      url.searchParams.set("o", Number(settings.sekre_lng).toFixed(5));
      url.searchParams.set("r", String(Number(settings.radius_meter) || 100));

    const labelType = type === "piket" ? "QR PIKET" : "QR HADIR BEBAS";

      // Render canvas
      const container = $("qr-canvas");
      if (!container) throw new Error("Elemen qr-canvas tidak ditemukan.");
      container.innerHTML = "";
      new QRCode(container, {
        text: url.toString(),
        width: 300,
        height: 300,
        colorDark: "#000000",
        colorLight: "#ffffff",
        correctLevel: QRCode.CorrectLevel.M,
      });

      // Print area
      const print = $("print-qr");
      if (!print) throw new Error("Elemen print-qr tidak ditemukan.");
      print.innerHTML = "";
      new QRCode(print, {
        text: url.toString(),
        width: 320,
        height: 320,
        colorDark: "#000000",
        colorLight: "#ffffff",
        correctLevel: QRCode.CorrectLevel.M,
      });

    const now = new Date();
    const validUntil = new Date(expiresAtSec * 1000);
    const hhmm = `${pad2(validUntil.getHours())}:${pad2(validUntil.getMinutes())}`;
    const remNow = secondsUntil(expiresAtSec);

    $("qr-label").textContent = `${labelType} - ${dateStr} - Berlaku hingga ${hhmm}`;
    $("qr-valid-until").textContent = hhmm;
    $("qr-remaining").textContent = `${pad2(Math.floor(remNow / 60))}:${pad2(remNow % 60)}`;
    $("qr-url").textContent = url.toString();
    $("qr-token").textContent = token;

    $("print-title").textContent = labelType;
    $("print-meta").textContent = `${dateStr} - Berlaku hingga ${hhmm}`;

    qrState.lastUrl = url.toString();
    qrState.lastToken = token;
    qrState.lastLabel = $("qr-label").textContent;

      showToast("QR dibuat.");
    } catch (err) {
      const msg = err && typeof err === "object" && "message" in err ? String(err.message) : "Gagal membuat QR.";
      showToast(`${msg} Coba reload halaman.`, "error");
    }
  }

  function startQrAutoRefresh() {
    if (qrState.timer) window.clearInterval(qrState.timer);

    const tick = async () => {
      const rem = qrState.expiresAtSec ? secondsUntil(qrState.expiresAtSec) : 0;
      $("qr-remaining").textContent = `${pad2(Math.floor(rem / 60))}:${pad2(rem % 60)}`;

      // Jika sudah habis, buat QR baru otomatis
      if (rem === 0 && $("tab-qr").classList.contains("active")) {
        await renderQr();
      }
    };

    tick();
    qrState.timer = window.setInterval(tick, 1000);
  }

  // ===== Anggota =====

  function nextAnggotaId(arr) {
    const max = arr.reduce((m, a) => Math.max(m, Number(a.id) || 0), 0);
    return max + 1;
  }

  function renderAnggotaTable() {
    const q = $("anggota-search").value.trim().toLowerCase();
    const anggota = getAnggota();

    const filtered = anggota.filter((a) => {
      if (!q) return true;
      return (
        String(a.nama).toLowerCase().includes(q) ||
        String(a.nim).toLowerCase().includes(q) ||
        String(a.divisi).toLowerCase().includes(q)
      );
    });

    const tbody = $("tbody-anggota");
    tbody.innerHTML = filtered
      .map((a) => {
        return `
          <tr>
            <td class="mono">${a.id}</td>
            <td>${a.nama}</td>
            <td>${a.nim}</td>
            <td>${a.divisi}</td>
            <td class="mono">${a.nohp}</td>
            <td>
              <button class="btn btn--ghost" data-del-anggota="${a.id}" type="button">Hapus</button>
            </td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll("[data-del-anggota]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = Number(btn.getAttribute("data-del-anggota"));
        if (!confirm("Hapus anggota ini?")) return;
        const arr = getAnggota().filter((x) => Number(x.id) !== id);
        saveAnggota(arr);
        renderAnggotaTable();
        renderAllChecklists();
        showToast("Anggota dihapus.");
      });
    });
  }

  function exportAnggotaCSV() {
    const anggota = getAnggota();
    const rows = [["nama", "nim", "divisi", "nohp"]];
    anggota.forEach((a) => rows.push([a.nama, a.nim, a.divisi, a.nohp]));
    downloadText(`anggota_${formatDateYYYYMMDD(new Date())}.csv`, toCSV(rows), "text/csv");
  }

  function importAnggotaCSV(file) {
    const reader = new FileReader();
    reader.onload = () => {
      const rows = parseCSV(String(reader.result || ""));
      if (!rows.length) {
        showToast("File CSV kosong.", "error");
        return;
      }

      // Jika ada header, lewati.
      const start = rows[0][0]?.toLowerCase() === "nama" ? 1 : 0;

      const anggota = getAnggota();
      let id = nextAnggotaId(anggota);
      let added = 0;

      for (let i = start; i < rows.length; i++) {
        const [nama, nim, divisi, nohp] = rows[i];
        if (!nama || !nim) continue;
        anggota.push({ id, nama, nim, divisi: divisi || "-", nohp: nohp || "-" });
        id++;
        added++;
      }

      saveAnggota(anggota);
      renderAnggotaTable();
      renderAllChecklists();
      showToast(`Impor selesai. Ditambahkan: ${added}.`);
    };
    reader.readAsText(file);
  }

  // ===== Checklist helper (piket/jadwal) =====

  function renderChecklist(containerId, filterInputId, selectedIds) {
    const anggota = getAnggota();
    const q = (filterInputId ? $(filterInputId).value.trim().toLowerCase() : "");

    const items = anggota.filter((a) => {
      if (!q) return true;
      return String(a.nama).toLowerCase().includes(q) || String(a.divisi).toLowerCase().includes(q);
    });

    const container = $(containerId);
    container.innerHTML = items
      .map((a) => {
        const checked = selectedIds.includes(Number(a.id)) ? "checked" : "";
        return `
          <label class="checkitem">
            <input type="checkbox" value="${a.id}" ${checked} />
            <span>${a.nama}</span>
            <span class="muted small">(${a.divisi})</span>
          </label>
        `;
      })
      .join("");
  }

  function getCheckedIds(containerId) {
    const container = $(containerId);
    const ids = [];
    container.querySelectorAll("input[type=checkbox]:checked").forEach((cb) => {
      const id = Number.parseInt(cb.value, 10);
      if (Number.isFinite(id)) ids.push(id);
    });
    return ids;
  }

  function renderAllChecklists() {
    const type = $("qr-type").value;
    if (type === "piket") {
      const date = $("qr-date").value;
      const jadwal = getJadwal();
      const selected = Array.isArray(jadwal[date]) ? jadwal[date] : [];
      renderChecklist("piket-checklist", "piket-filter", selected);
    }

    const date2 = $("jadwal-date").value;
    const jadwal2 = getJadwal();
    const selected2 = Array.isArray(jadwal2[date2]) ? jadwal2[date2] : [];
    renderChecklist("jadwal-checklist", "jadwal-filter", selected2);
  }

  // ===== Jadwal piket =====

  function mondayOfWeek(d) {
    const date = new Date(d);
    const day = (date.getDay() + 6) % 7; // Senin=0
    date.setDate(date.getDate() - day);
    date.setHours(0, 0, 0, 0);
    return date;
  }

  function addDays(d, n) {
    const x = new Date(d);
    x.setDate(x.getDate() + n);
    return x;
  }

  const weekState = { base: mondayOfWeek(new Date()) };

  function renderWeekCalendar() {
    const jadwal = getJadwal();
    const anggota = getAnggota();

    const start = weekState.base;
    const end = addDays(start, 6);

    $("week-range").textContent = `${formatDateYYYYMMDD(start)} s/d ${formatDateYYYYMMDD(end)}`;

    const tbody = $("tbody-week");
    tbody.innerHTML = "";

    for (let i = 0; i < 7; i++) {
      const date = formatDateYYYYMMDD(addDays(start, i));
      const ids = Array.isArray(jadwal[date]) ? jadwal[date] : [];
      const names = ids
        .map((id) => anggota.find((a) => Number(a.id) === Number(id))?.nama)
        .filter(Boolean);

      tbody.innerHTML += `
        <tr>
          <td class="mono">${date}</td>
          <td class="mono">${ids.length}</td>
          <td>${names.join(", ") || "-"}</td>
        </tr>
      `;
    }
  }

  function exportJadwalBulananCSV() {
    const jadwal = getJadwal();
    const anggota = getAnggota();

    const month = new Date().toISOString().slice(0, 7);
    const dates = Object.keys(jadwal).filter((d) => d.startsWith(month)).sort();

    const rows = [["tanggal", "nama"]];
    dates.forEach((d) => {
      const ids = Array.isArray(jadwal[d]) ? jadwal[d] : [];
      const names = ids
        .map((id) => anggota.find((a) => Number(a.id) === Number(id))?.nama)
        .filter(Boolean);
      rows.push([d, ...names]);
    });

    downloadText(`jadwal_${month}.csv`, toCSV(rows), "text/csv");
  }

  function importJadwalCSV(file) {
    const reader = new FileReader();
    reader.onload = () => {
      const rows = parseCSV(String(reader.result || ""));
      if (!rows.length) {
        showToast("File CSV kosong.", "error");
        return;
      }

      const anggota = getAnggota();
      const byName = new Map(anggota.map((a) => [String(a.nama).toLowerCase(), Number(a.id)]));
      const jadwal = getJadwal();

      const start = rows[0][0]?.toLowerCase() === "tanggal" ? 1 : 0;
      let changed = 0;

      for (let i = start; i < rows.length; i++) {
        const [tanggal, ...names] = rows[i];
        if (!tanggal) continue;

        const ids = names
          .map((n) => byName.get(String(n).toLowerCase()))
          .filter((x) => Number.isFinite(x));

        jadwal[tanggal] = ids;
        changed++;
      }

      saveJadwal(jadwal);
      renderAllChecklists();
      renderWeekCalendar();
      showToast(`Impor jadwal selesai. Baris diproses: ${changed}.`);
    };
    reader.readAsText(file);
  }

  // ===== Dashboard =====

  function buildStatusForToday(dateStr) {
    const settings = getSettings();
    const anggota = getAnggota();
    const jadwal = getJadwal();
    const log = getLog(dateStr);

    const dutyIds = new Set((jadwal[dateStr] || []).map((x) => Number(x)));

    // Map: id_anggota -> entry terakhir
    const byId = new Map();
    log.forEach((e) => {
      if (e.id_anggota == null) return;
      byId.set(Number(e.id_anggota), e);
    });

    const rows = anggota.map((a) => {
      const id = Number(a.id);
      const entry = byId.get(id) || null;
      const scheduled = dutyIds.has(id);

      let statusKey = "belum";
      let badge = "badge--belum";
      let statusText = "Belum Absen";

      if (!scheduled && !entry) {
        statusKey = "noduty";
        badge = "badge--noduty";
        statusText = "Tidak Dijadwal";
      } else if (entry) {
        if (entry.tipe === "piket") {
          statusKey = "piket";
          badge = "badge--piket";
          statusText = "Hadir Piket";
        } else {
          statusKey = "bebas";
          badge = "badge--bebas";
          statusText = "Hadir Bebas";
        }
      }

      return {
        anggota: a,
        entry,
        scheduled,
        statusKey,
        badge,
        statusText,
      };
    });

    const totalJadwal = dutyIds.size;
    const sudahPiket = log.filter((e) => e.tipe === "piket").length;
    const sudahBebas = log.filter((e) => e.tipe === "bebas").length;

    // Belum absen: anggota yang dijadwal tapi belum punya entry
    const belum = rows.filter((r) => r.scheduled && !r.entry).length;

    return {
      rows,
      stats: { totalJadwal, sudahPiket, sudahBebas, belum },
      settings,
    };
  }

  function renderDashboard() {
    const today = formatDateYYYYMMDD(new Date());
    $("dash-date").textContent = formatDateIndo(new Date());

    const { rows, stats } = buildStatusForToday(today);

    $("stat-jadwal").textContent = String(stats.totalJadwal);
    $("stat-piket").textContent = String(stats.sudahPiket);
    $("stat-bebas").textContent = String(stats.sudahBebas);
    $("stat-belum").textContent = String(stats.belum);

    const q = $("dash-search").value.trim().toLowerCase();
    const filtered = rows.filter((r) => {
      if (!q) return true;
      const a = r.anggota;
      return (
        String(a.nama).toLowerCase().includes(q) ||
        String(a.divisi).toLowerCase().includes(q) ||
        String(a.nim).toLowerCase().includes(q)
      );
    });

    const tbody = $("tbody-dash");
    tbody.innerHTML = filtered
      .map((r, idx) => {
        const e = r.entry;
        return `
          <tr>
            <td class="mono">${idx + 1}</td>
            <td>${r.anggota.nama}</td>
            <td class="mono">${r.anggota.nim}</td>
            <td>${r.anggota.divisi}</td>
            <td><span class="badge ${r.badge}">${r.statusText}</span></td>
            <td class="mono">${e?.waktu || "-"}</td>
            <td class="mono">${Number.isFinite(e?.jarak_meter) ? `${e.jarak_meter} m` : "-"}</td>
          </tr>
        `;
      })
      .join("");

    $("dash-empty").style.display = filtered.length ? "none" : "block";
  }

  function exportDashboardCSV() {
    const today = formatDateYYYYMMDD(new Date());
    const { rows } = buildStatusForToday(today);

    const out = [["nama", "nim", "divisi", "status", "tipe", "waktu", "jarak_meter"]];
    rows.forEach((r) => {
      out.push([
        r.anggota.nama,
        r.anggota.nim,
        r.anggota.divisi,
        r.statusText,
        r.entry?.tipe || "-",
        r.entry?.waktu || "-",
        r.entry?.jarak_meter ?? "-",
      ]);
    });

    downloadText(`dashboard_${today}.csv`, toCSV(out), "text/csv");
  }

  // ===== Rekap =====

  function weekStartFromYearWeek(year, week) {
    // ISO week (perkiraan sederhana)
    const jan4 = new Date(year, 0, 4);
    const day = jan4.getDay() || 7;
    const monday = new Date(jan4);
    monday.setDate(jan4.getDate() - day + 1 + (week - 1) * 7);
    monday.setHours(0, 0, 0, 0);
    return monday;
  }

  function renderRekapHarian() {
    const date = $("r-date").value;
    const log = getLog(date);

    const tbody = $("tbody-r-harian");
    tbody.innerHTML = log
      .map((e, idx) => {
        return `
          <tr>
            <td class="mono">${idx + 1}</td>
            <td>${e.nama}</td>
            <td class="mono">${e.tipe}</td>
            <td class="mono">${e.waktu}</td>
            <td class="mono">${Number.isFinite(e.jarak_meter) ? `${e.jarak_meter} m` : "-"}</td>
            <td class="mono">${e.terlambat ? "YA" : "TIDAK"}</td>
          </tr>
        `;
      })
      .join("");
  }

  function exportRekapHarianCSV() {
    const date = $("r-date").value;
    const log = getLog(date);
    const rows = [["nama", "nim", "divisi", "tipe", "waktu", "jarak_meter", "terlambat"]];
    log.forEach((e) => rows.push([e.nama, e.nim, e.divisi, e.tipe, e.waktu, e.jarak_meter ?? "-", e.terlambat ? "YA" : "TIDAK"]));
    downloadText(`rekap_harian_${date}.csv`, toCSV(rows), "text/csv");
  }

  function renderRekapMingguan() {
    const val = $("r-week").value;
    if (!val) return;

    const [y, w] = val.split("W");
    const year = Number.parseInt(y, 10);
    const week = Number.parseInt(w, 10);

    const start = weekStartFromYearWeek(year, week);
    const days = Array.from({ length: 7 }, (_, i) => {
      const d = new Date(start);
      d.setDate(start.getDate() + i);
      return formatDateYYYYMMDD(d);
    });

    const anggota = getAnggota();

    // Header
    const head = $("thead-r-week");
    head.innerHTML = `
      <tr>
        <th>Nama</th>
        ${days.map((d) => `<th class="mono">${d.slice(5)}</th>`).join("")}
        <th>Total</th>
      </tr>
    `;

    const body = $("tbody-r-week");
    let html = "";

    anggota.forEach((a) => {
      let total = 0;
      let row = `<tr><td>${a.nama}</td>`;
      days.forEach((d) => {
        const log = getLog(d);
        const hadir = log.some((e) => Number(e.id_anggota) === Number(a.id));
        if (hadir) { total++; row += `<td class="mono">H</td>`; }
        else { row += `<td class="mono">-</td>`; }
      });
      row += `<td class="mono">${total}</td></tr>`;
      html += row;
    });

    body.innerHTML = html;
  }

  function exportRekapMingguanCSV() {
    const val = $("r-week").value;
    if (!val) return;
    const [y, w] = val.split("W");
    const year = Number.parseInt(y, 10);
    const week = Number.parseInt(w, 10);

    const start = weekStartFromYearWeek(year, week);
    const days = Array.from({ length: 7 }, (_, i) => {
      const d = new Date(start);
      d.setDate(start.getDate() + i);
      return formatDateYYYYMMDD(d);
    });

    const anggota = getAnggota();
    const rows = [["nama", ...days, "total"]];

    anggota.forEach((a) => {
      let total = 0;
      const row = [a.nama];
      days.forEach((d) => {
        const log = getLog(d);
        const hadir = log.some((e) => Number(e.id_anggota) === Number(a.id));
        row.push(hadir ? "H" : "-");
        if (hadir) total++;
      });
      row.push(String(total));
      rows.push(row);
    });

    downloadText(`rekap_mingguan_${val}.csv`, toCSV(rows), "text/csv");
  }

  function renderRekapBulanan() {
    const month = $("r-month").value;
    if (!month) return;

    const dates = getAllLogDates().filter((d) => d.startsWith(month));
    const anggota = getAnggota();

    const totalHari = dates.length;
    const tbody = $("tbody-r-month");

    // Hitung max hadir untuk lebar bar
    let max = 0;
    const counts = new Map();

    anggota.forEach((a) => {
      let hadir = 0;
      dates.forEach((d) => {
        const log = getLog(d);
        if (log.some((e) => Number(e.id_anggota) === Number(a.id))) hadir++;
      });
      counts.set(Number(a.id), hadir);
      if (hadir > max) max = hadir;
    });

    tbody.innerHTML = anggota
      .map((a) => {
        const hadir = counts.get(Number(a.id)) || 0;
        const pct = totalHari ? Math.round((hadir / totalHari) * 100) : 0;
        const w = max ? Math.round((hadir / max) * 100) : 0;
        return `
          <tr>
            <td>${a.nama}</td>
            <td>${a.divisi}</td>
            <td class="mono">${hadir}</td>
            <td class="mono">${totalHari}</td>
            <td class="mono">${pct}%</td>
            <td>
              <div style="display:flex; align-items:center; gap:0.5rem;">
                <div style="height: 18px; width:${w}%; min-width:18px; background: var(--primary); border-radius: 6px; transition: width 0.4s ease;"></div>
                <span class="mono">${hadir}</span>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  function exportRekapBulananCSV() {
    const month = $("r-month").value;
    if (!month) return;

    const dates = getAllLogDates().filter((d) => d.startsWith(month));
    const anggota = getAnggota();
    const totalHari = dates.length;

    const rows = [["nama", "divisi", "total_hadir", "total_hari", "persentase"]];
    anggota.forEach((a) => {
      let hadir = 0;
      dates.forEach((d) => {
        const log = getLog(d);
        if (log.some((e) => Number(e.id_anggota) === Number(a.id))) hadir++;
      });
      const pct = totalHari ? Math.round((hadir / totalHari) * 100) : 0;
      rows.push([a.nama, a.divisi, String(hadir), String(totalHari), String(pct)]);
    });

    downloadText(`rekap_bulanan_${month}.csv`, toCSV(rows), "text/csv");
  }

  // ===== Pengaturan =====

  async function updateSettingsUI() {
    const s = getSettings();
    $("admin-org-name").textContent = s.nama_org;

    $("s-org").value = s.nama_org;
    $("s-lat").value = String(s.sekre_lat);
    $("s-lng").value = String(s.sekre_lng);
    $("s-radius").value = String(s.radius_meter);
    $("s-jam").value = s.jam_batas_terlambat;

    $("s-secret").textContent = s.secret_key;
    $("s-sk").textContent = await getSecretHash(s.secret_key);
  }

  function wipeAllData() {
    const ok1 = confirm("Hapus semua data? Ini tidak bisa dibatalkan.");
    if (!ok1) return;
    const confirm2 = prompt("Ketik HAPUS untuk konfirmasi:");
    if (confirm2 !== "HAPUS") {
      showToast("Dibatalkan.", "error");
      return;
    }

    Object.keys(localStorage).forEach((k) => {
      if (k.startsWith("sekre_")) localStorage.removeItem(k);
      if (k.startsWith("sekre_log_")) localStorage.removeItem(k);
    });

    sessionStorage.removeItem("sekre_admin_logged_in");
    location.reload();
  }

  function useMyLocation() {
    if (!navigator.geolocation) {
      showToast("GPS tidak tersedia.", "error");
      return;
    }

    navigator.geolocation.getCurrentPosition(
      (pos) => {
        $("s-lat").value = String(pos.coords.latitude);
        $("s-lng").value = String(pos.coords.longitude);
        showToast("Lokasi berhasil diambil.");
      },
      () => showToast("Lokasi tidak bisa diambil.", "error"),
      { enableHighAccuracy: true, timeout: 10000, maximumAge: 0 }
    );
  }

  async function changePassword(newPass) {
    if (!newPass || newPass.length < 6) {
      showToast("Password minimal 6 karakter.", "error");
      return;
    }

    const s = getSettings();
    s.password_hash = await sha256Hex(newPass);
    saveSettings(s);
    showToast("Password disimpan.");
  }

  async function regenerateSecret() {
    const ok = confirm("Regenerate secret key? QR lama akan menjadi tidak valid.");
    if (!ok) return;

    const s = getSettings();
    s.secret_key = randomSecret(8);
    saveSettings(s);
    await updateSettingsUI();

    // Refresh QR jika sedang terbuka
    if ($("tab-qr").classList.contains("active")) {
      await renderQr();
    }

    showToast("Secret key diperbarui.");
  }

  function exportAllDataJSON() {
    const data = {
      settings: getSettings(),
      anggota: getAnggota(),
      jadwal: getJadwal(),
      logs: getAllLogDates().reduce((acc, d) => {
        acc[d] = getLog(d);
        return acc;
      }, {}),
    };

    downloadJSON(`backup_absensi_${formatDateYYYYMMDD(new Date())}.json`, data);
  }

  function importAllDataJSON(file) {
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const data = JSON.parse(String(reader.result || "{}"));
        const ok = confirm("Impor data akan menimpa data yang ada. Lanjutkan?");
        if (!ok) return;

        if (data.settings) saveSettings(data.settings);
        if (Array.isArray(data.anggota)) saveAnggota(data.anggota);
        if (data.jadwal && typeof data.jadwal === "object") saveJadwal(data.jadwal);
        if (data.logs && typeof data.logs === "object") {
          Object.keys(data.logs).forEach((d) => {
            if (Array.isArray(data.logs[d])) saveLog(d, data.logs[d]);
          });
        }

        showToast("Impor berhasil.");
        location.reload();
      } catch {
        showToast("File JSON tidak valid.", "error");
      }
    };
    reader.readAsText(file);
  }

  // ===== BroadcastChannel listener =====

  function initChannel() {
    try {
      const ch = new BroadcastChannel(CHANNEL_NAME);
      ch.onmessage = (ev) => {
        const msg = ev.data;
        if (!msg || msg.type !== "absen") return;
        const { date, entry } = msg.payload || {};
        if (!date || !entry) return;

        // Merge ke log admin
        const log = getLog(date);
        const exists = log.some((e) => e.timestamp === entry.timestamp);
        if (!exists) {
          log.push(entry);
          saveLog(date, log);
          renderDashboard();
        }
      };
    } catch {
      // Abaikan
    }
  }

  // ===== Jam header =====

  function updateClock() {
    const now = new Date();
    $("admin-now-time").textContent = formatTimeHHMMSS(now);
    $("admin-now-date").textContent = formatDateIndo(now);
  }

  // ===== Bind event =====

  function bindAdminUI() {
    // Tabs
    document.querySelectorAll(".admin-tab").forEach((b) => {
      b.addEventListener("click", () => switchAdminTab(b.dataset.tab));
    });

    $("btn-logout").addEventListener("click", () => {
      setLoggedIn(false);
      location.reload();
    });

    // Dashboard
    $("dash-search").addEventListener("input", renderDashboard);
    $("btn-dash-refresh").addEventListener("click", renderDashboard);
    $("btn-dash-export").addEventListener("click", exportDashboardCSV);

    // QR
    $("qr-type").addEventListener("change", () => {
      $("row-qr-piket").style.display = $("qr-type").value === "piket" ? "block" : "none";
      renderAllChecklists();
    });
    $("piket-filter").addEventListener("input", renderAllChecklists);

    $("form-qr").addEventListener("submit", async (e) => {
      e.preventDefault();
      await renderQr();
    });

    $("btn-qr-refresh").addEventListener("click", async () => {
      await renderQr();
    });

    // Jadwal
    $("jadwal-filter").addEventListener("input", renderAllChecklists);
    $("form-jadwal").addEventListener("submit", (e) => {
      e.preventDefault();
      const date = $("jadwal-date").value;
      const ids = getCheckedIds("jadwal-checklist");
      const jadwal = getJadwal();
      jadwal[date] = ids;
      saveJadwal(jadwal);
      renderWeekCalendar();
      showToast("Jadwal tersimpan.");
    });

    $("btn-week-prev").addEventListener("click", () => {
      weekState.base = new Date(weekState.base);
      weekState.base.setDate(weekState.base.getDate() - 7);
      renderWeekCalendar();
    });

    $("btn-week-next").addEventListener("click", () => {
      weekState.base = new Date(weekState.base);
      weekState.base.setDate(weekState.base.getDate() + 7);
      renderWeekCalendar();
    });

    $("btn-jadwal-export").addEventListener("click", exportJadwalBulananCSV);
    $("btn-jadwal-import").addEventListener("click", () => $("file-jadwal").click());
    $("file-jadwal").addEventListener("change", (e) => {
      const f = e.target.files?.[0];
      if (f) importJadwalCSV(f);
      e.target.value = "";
    });

    // Anggota
    $("anggota-search").addEventListener("input", renderAnggotaTable);
    $("form-anggota").addEventListener("submit", (e) => {
      e.preventDefault();
      const arr = getAnggota();
      const id = nextAnggotaId(arr);
      arr.push({
        id,
        nama: $("a-nama").value.trim(),
        nim: $("a-nim").value.trim(),
        divisi: $("a-divisi").value.trim(),
        nohp: $("a-nohp").value.trim(),
      });
      saveAnggota(arr);
      e.target.reset();
      renderAnggotaTable();
      renderAllChecklists();
      showToast("Anggota ditambahkan.");
    });

    $("btn-anggota-export").addEventListener("click", exportAnggotaCSV);
    $("btn-anggota-import").addEventListener("click", () => $("file-anggota").click());
    $("file-anggota").addEventListener("change", (e) => {
      const f = e.target.files?.[0];
      if (f) importAnggotaCSV(f);
      e.target.value = "";
    });

    // Rekap mode
    document.querySelectorAll(".segmented__btn").forEach((b) => {
      b.addEventListener("click", () => {
        document.querySelectorAll(".segmented__btn").forEach((x) => x.classList.remove("active"));
        b.classList.add("active");

        const mode = b.dataset.mode;
        $("rekap-harian").style.display = mode === "harian" ? "block" : "none";
        $("rekap-mingguan").style.display = mode === "mingguan" ? "block" : "none";
        $("rekap-bulanan").style.display = mode === "bulanan" ? "block" : "none";
      });
    });

    $("r-date").addEventListener("change", renderRekapHarian);
    $("btn-r-export").addEventListener("click", exportRekapHarianCSV);

    $("r-week").addEventListener("change", renderRekapMingguan);
    $("btn-r-week-export").addEventListener("click", exportRekapMingguanCSV);

    $("r-month").addEventListener("change", renderRekapBulanan);
    $("btn-r-month-export").addEventListener("click", exportRekapBulananCSV);

    // Settings
    $("form-settings").addEventListener("submit", (e) => {
      e.preventDefault();
      const s = getSettings();
      s.nama_org = $("s-org").value.trim() || s.nama_org;
      s.sekre_lat = Number($("s-lat").value);
      s.sekre_lng = Number($("s-lng").value);
      s.radius_meter = Number($("s-radius").value) || 100;
      s.jam_batas_terlambat = $("s-jam").value || "08:00";
      saveSettings(s);
      updateSettingsUI();
      showToast("Pengaturan disimpan.");
    });

    $("btn-use-my-location").addEventListener("click", useMyLocation);
    $("btn-secret-regenerate").addEventListener("click", regenerateSecret);

    $("form-password").addEventListener("submit", async (e) => {
      e.preventDefault();
      const p = $("p-new").value;
      await changePassword(p);
      $("p-new").value = "";
    });

    $("btn-export-json").addEventListener("click", exportAllDataJSON);
    $("btn-import-json").addEventListener("click", () => $("file-json").click());
    $("file-json").addEventListener("change", (e) => {
      const f = e.target.files?.[0];
      if (f) importAllDataJSON(f);
      e.target.value = "";
    });

    $("btn-wipe").addEventListener("click", wipeAllData);

    $("btn-print-qr").addEventListener("click", () => {
      // Print mode (hanya print-area)
      window.print();
    });
  }

  // ===== Init =====

  async function init() {
    await ensureDefaultSettings();

    // Clock
    updateClock();
    window.setInterval(updateClock, 1000);

    // Prepare default inputs
    const today = formatDateYYYYMMDD(new Date());
    $("qr-date").value = today;
    $("jadwal-date").value = today;
    $("r-date").value = today;

    // Default week/month (ISO week)
    const now = new Date();
    const iso = getISOWeek(now);
    $("r-week").value = `${iso.year}W${pad2(iso.week)}`;
    $("r-month").value = now.toISOString().slice(0, 7);

    // Login gating
    if (!isLoggedIn()) {
      $("panel-login").style.display = "block";
      $("panel-dashboard").style.display = "none";

      const btnReset = $("btn-reset-password");
      if (btnReset) {
        btnReset.addEventListener("click", async () => {
          try {
            await resetPasswordToDefault();
          } catch {
            showToast("Reset gagal.", "error");
          }
        });
      }

      $("form-login").addEventListener("submit", async (e) => {
        e.preventDefault();
        const pass = $("input-password").value;
        const ok = await checkPassword(pass);
        if (!ok) {
          showToast("Password salah.", "error");
          return;
        }
        setLoggedIn(true);
        location.reload();
      });

      return;
    }

    // Show dashboard
    $("panel-login").style.display = "none";
    $("panel-dashboard").style.display = "block";

    bindAdminUI();
    initChannel();

    await updateSettingsUI();

    // Initial renders
    renderAnggotaTable();
    renderAllChecklists();
    renderWeekCalendar();

    // QR
    $("row-qr-piket").style.display = $("qr-type").value === "piket" ? "block" : "none";
    await renderQr();
    startQrAutoRefresh();

    // Dashboard auto-refresh
    renderDashboard();
    window.setInterval(() => {
      // Refresh hanya jika tab dashboard aktif
      if ($("tab-dash").classList.contains("active")) {
        renderDashboard();
      }
    }, 10000);

    // Rekap initial
    renderRekapHarian();
    renderRekapMingguan();
    renderRekapBulanan();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
