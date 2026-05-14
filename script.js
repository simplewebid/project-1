/*
  script.js (Halaman Anggota)
  - Validasi token QR dinamis (window 5 menit)
  - Validasi GPS radius dari sekretariat
  - Simpan log absensi di localStorage (perangkat anggota)
  - Kirim event via BroadcastChannel (berguna bila admin membuka dashboard pada perangkat yang sama)

  Catatan penting:
  Tanpa backend, sinkronisasi lintas perangkat tidak bisa dijamin.
*/

(function () {
  "use strict";

  // ===== Konstanta dan state =====

  const CHANNEL_NAME = "absensi-sekre";
  const STORAGE_PREFIX = "sekre_";

  // Daftar fallback (100 anggota) bila admin belum mengisi data anggota.
  // Nama asli sebaiknya dikelola via admin.html.
  const FALLBACK_MEMBERS = Array.from({ length: 100 }, (_, i) => {
    const n = String(i + 1).padStart(3, "0");
    return { id: i + 1, nama: `Anggota ${n}`, nim: "-", divisi: "-" };
  });

  const state = {
    token: null,
    type: "bebas",
    date: null,
    windowTime: null,
    expiresAtSec: null,
    sk: null,
    sekre: { lat: null, lng: null, radius: 100 },
    gps: { lat: null, lng: null, accuracy: null, distance: null },
    remainingSec: 0,
    countdownTimer: null,
    channel: null,
    anggota: [],
  };

  // ===== Util dasar =====

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(message, type = "success") {
    const toast = $("toast");
    if (!toast) return;
    toast.textContent = message;
    toast.style.borderLeftColor = type === "error" ? "var(--red)" : "var(--primary)";
    toast.classList.add("show");
    window.setTimeout(() => toast.classList.remove("show"), 3000);
  }

  function pad2(n) {
    return String(n).padStart(2, "0");
  }

  function formatDateYYYYMMDD(d) {
    const yyyy = d.getFullYear();
    const mm = pad2(d.getMonth() + 1);
    const dd = pad2(d.getDate());
    return `${yyyy}-${mm}-${dd}`;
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

  function unixSecNow() {
    return Math.floor(Date.now() / 1000);
  }

  function windowTimeNow() {
    return Math.floor(unixSecNow() / 300);
  }

  function windowEndSecNow() {
    const now = unixSecNow();
    return (Math.floor(now / 300) + 1) * 300;
  }

  function secondsUntilNextWindow() {
    const now = unixSecNow();
    const next = (Math.floor(now / 300) + 1) * 300;
    return Math.max(0, next - now);
  }

  function toNumberOrNull(v) {
    const n = Number(v);
    return Number.isFinite(n) ? n : null;
  }

  // ===== Crypto hash (untuk sk) =====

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

    let h = 2166136261;
    for (let i = 0; i < normalized.length; i++) {
      h ^= normalized.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    const hex8 = (h >>> 0).toString(16).padStart(8, "0");
    return hex8.repeat(8);
  }

  // ===== Token =====

  function decodeToken(token) {
    try {
      const raw = atob(token);
      // Format lama: type:date:windowTime:secret
      // Format baru: type:date:windowTime:secret:nonce
      const parts = raw.split(":");
      if (parts.length < 4) return null;
      const [type, dateStr, wtStr, secret] = parts;
      const third = Number.parseInt(wtStr, 10);
      if (!type || !dateStr || !Number.isFinite(third) || !secret) return null;
      const nonce = parts.slice(4).join(":") || null;

      // Jika angka besar, anggap iat (unix seconds). Jika kecil, anggap windowTime.
      const isIat = third >= 1_000_000_000;
      return {
        type,
        date: dateStr,
        windowTime: isIat ? null : third,
        iatSec: isIat ? third : null,
        secret,
        nonce,
      };
    } catch {
      return null;
    }
  }

  async function validateTokenFromUrl() {
    const params = new URLSearchParams(window.location.search);
    const token = params.get("t") || params.get("token");
    const lat = params.get("a") || params.get("lat");
    const lng = params.get("o") || params.get("lng");
    const r = params.get("r");

    state.token = token;
    state.sekre.lat = toNumberOrNull(lat);
    state.sekre.lng = toNumberOrNull(lng);
    state.sekre.radius = toNumberOrNull(r) ?? 100;

    if (!token) {
      return { valid: false, missingToken: true, error: "Tautan tidak memiliki token." };
    }

    const decoded = decodeToken(token);
    if (!decoded) {
      return { valid: false, error: "Token tidak bisa dibaca." };
    }

    state.type = decoded.type || "bebas";

    // Expiry:
    // - Token baru (iatSec): berlaku 5 menit dari iat
    // - Token lama (windowTime): berlaku sampai pergantian window
    const nowSec = unixSecNow();
    let expiresAtSec = null;

    if (Number.isFinite(decoded.iatSec)) {
      expiresAtSec = decoded.iatSec + 300;
    } else {
      const wtNow = windowTimeNow();
      if (decoded.windowTime !== wtNow) {
        const sec = secondsUntilNextWindow();
        return {
          valid: false,
          expired: true,
          nextInSec: sec,
          error: "QR sudah kedaluwarsa. Minta QR terbaru dari admin.",
        };
      }
      expiresAtSec = windowEndSecNow();
    }

    if (!Number.isFinite(expiresAtSec) || nowSec >= expiresAtSec) {
      const sec = secondsUntilNextWindow();
      return {
        valid: false,
        expired: true,
        nextInSec: sec,
        error: "QR sudah kedaluwarsa. Minta QR terbaru dari admin.",
      };
    }

    // Lokasi sekretariat wajib ada di URL
    if (state.sekre.lat === null || state.sekre.lng === null) {
      return { valid: false, error: "Koordinat sekretariat tidak tersedia di QR." };
    }

    state.date = decoded.date;
    state.windowTime = decoded.windowTime;
    state.expiresAtSec = expiresAtSec;

    return { valid: true, type: decoded.type, date: decoded.date };
  }

  // ===== GPS =====

  function haversineMeter(lat1, lon1, lat2, lon2) {
    const R = 6371000;
    const dLat = (lat2 - lat1) * Math.PI / 180;
    const dLon = (lon2 - lon1) * Math.PI / 180;
    const a =
      Math.sin(dLat / 2) * Math.sin(dLat / 2) +
      Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *
      Math.sin(dLon / 2) * Math.sin(dLon / 2);
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  }

  function getGpsPosition(timeoutMs = 10000) {
    return new Promise((resolve, reject) => {
      if (!navigator.geolocation) {
        reject(new Error("GPS tidak tersedia di perangkat ini."));
        return;
      }

      navigator.geolocation.getCurrentPosition(
        (pos) => resolve(pos),
        (err) => reject(err),
        {
          enableHighAccuracy: true,
          timeout: timeoutMs,
          maximumAge: 0,
        }
      );
    });
  }

  async function cekLokasi() {
    try {
      if (!window.isSecureContext && location.hostname !== "localhost") {
        return {
          ok: false,
          error: "Lokasi hanya bisa diakses lewat HTTPS. Hosting di Netlify atau gunakan HTTPS.",
        };
      }

      $("gps-status").textContent = "Meminta akses lokasi.";
      const pos = await getGpsPosition(10000);
      const lat = pos.coords.latitude;
      const lng = pos.coords.longitude;
      const accuracy = pos.coords.accuracy;

      state.gps.lat = lat;
      state.gps.lng = lng;
      state.gps.accuracy = accuracy;

      const dist = haversineMeter(lat, lng, state.sekre.lat, state.sekre.lng);
      state.gps.distance = dist;

      $("gps-info").style.display = "block";
      $("gps-distance").textContent = `${Math.round(dist)} m`;
      $("gps-radius").textContent = `${Math.round(state.sekre.radius)} m`;
      $("gps-accuracy").textContent = `${Math.round(accuracy)} m`;

      // Jika akurasi terlalu buruk, tolak agar tidak ada absen dari jauh.
      if (Number.isFinite(accuracy) && accuracy > Math.max(150, state.sekre.radius)) {
        return {
          ok: false,
          error: `Akurasi GPS terlalu rendah (${Math.round(accuracy)} m). Coba nyalakan mode akurasi tinggi dan ulangi.`,
        };
      }

      if (dist > state.sekre.radius) {
        return {
          ok: false,
          error: `Kamu berada ${Math.round(dist)} meter dari sekretariat.`,
        };
      }

      return { ok: true };
    } catch (err) {
      // Error geolocation biasanya memiliki code
      const msg =
        err && typeof err === "object" && "message" in err
          ? String(err.message)
          : "Lokasi tidak bisa diambil.";

      return {
        ok: false,
        gpsDenied: true,
        error: msg.includes("denied") || msg.includes("Permission")
          ? "Aktifkan GPS dan izinkan akses lokasi untuk absen."
          : msg,
      };
    }
  }

  // ===== Data anggota dan log =====

  function getSettingsLocal() {
    // Index tidak menyimpan settings; hanya untuk tampilan.
    try {
      const raw = localStorage.getItem("sekre_settings");
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  function getAnggotaLocal() {
    try {
      const raw = localStorage.getItem("sekre_anggota");
      const parsed = raw ? JSON.parse(raw) : null;
      if (Array.isArray(parsed) && parsed.length) return parsed;
      return FALLBACK_MEMBERS;
    } catch {
      return FALLBACK_MEMBERS;
    }
  }

  function logKey(dateStr) {
    return `${STORAGE_PREFIX}log_${dateStr}`;
  }

  function getLog(dateStr) {
    try {
      const raw = localStorage.getItem(logKey(dateStr));
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveLog(dateStr, items) {
    localStorage.setItem(logKey(dateStr), JSON.stringify(items));
  }

  function timeToMinutes(hhmm) {
    const [hh, mm] = String(hhmm).split(":");
    const h = Number.parseInt(hh || "0", 10);
    const m = Number.parseInt(mm || "0", 10);
    return h * 60 + m;
  }

  function isLate(waktuHHMMSS, jamBatasHHMM) {
    const hhmm = String(waktuHHMMSS).slice(0, 5);
    return timeToMinutes(hhmm) > timeToMinutes(jamBatasHHMM);
  }

  // ===== UI Stepper =====

  function setStep(active) {
    const steps = [$("step-1"), $("step-2"), $("step-3"), $("step-4")];
    steps.forEach((el, idx) => {
      if (!el) return;
      el.classList.toggle("step--active", idx + 1 === active);
    });
  }

  function setHead(title, desc) {
    $("step-title").textContent = title;
    $("step-desc").textContent = desc;
  }

  function setResult(kind, title, sub, note, meta) {
    setStep(4);
    setHead("Selesai", sub);

    const panel = $("result-panel");
    panel.style.borderColor = "var(--border)";
    panel.style.background = "#fff";

    if (kind === "success") {
      panel.style.borderColor = "rgba(22,163,74,0.35)";
      panel.style.background = "rgba(220,252,231,0.45)";
    } else if (kind === "warning") {
      panel.style.borderColor = "rgba(217,119,6,0.35)";
      panel.style.background = "rgba(254,243,199,0.6)";
    } else {
      panel.style.borderColor = "rgba(220,38,38,0.35)";
      panel.style.background = "rgba(254,226,226,0.55)";
    }

    $("result-title").textContent = title;
    $("result-sub").textContent = sub;
    $("result-note").textContent = note;

    $("result-name").textContent = meta?.nama || "-";
    $("result-type").textContent = meta?.tipe || "-";
    $("result-time").textContent = meta?.waktu || "-";
  }

  // ===== Countdown QR (berdasarkan window 5 menit) =====

  function startQrCountdown() {
    if (state.countdownTimer) window.clearInterval(state.countdownTimer);

    const update = () => {
      const sec = state.expiresAtSec ? Math.max(0, state.expiresAtSec - unixSecNow()) : secondsUntilNextWindow();
      state.remainingSec = sec;
      const mm = pad2(Math.floor(sec / 60));
      const ss = pad2(sec % 60);
      $("qr-countdown").textContent = `${mm}:${ss}`;

      // Bila sudah mencapai window berikutnya, token saat ini dianggap expired.
      // Anggota harus scan QR terbaru.
      if (sec === 0) {
        showTokenExpiredUI();
      }
    };

    update();
    state.countdownTimer = window.setInterval(update, 1000);
  }

  function showTokenExpiredUI() {
    // Matikan tombol absen saat window berganti.
    const btn = $("btn-absen");
    if (btn) btn.disabled = true;

    $("token-error").style.display = "block";
    $("token-error-title").textContent = "QR sudah kedaluwarsa";
    $("token-error-msg").textContent = "Minta QR terbaru dari admin.";
    $("token-countdown").style.display = "block";

    const sec = secondsUntilNextWindow();
    const mm = pad2(Math.floor(sec / 60));
    const ss = pad2(sec % 60);
    $("countdown-token").textContent = `${mm}:${ss}`;
  }

  // ===== BroadcastChannel =====

  function initChannel() {
    try {
      state.channel = new BroadcastChannel(CHANNEL_NAME);
      $("hint-broadcast").style.display = "block";
    } catch {
      state.channel = null;
    }
  }

  function broadcastAttendance(payload) {
    if (!state.channel) return;
    state.channel.postMessage({ type: "absen", payload });
  }

  // ===== Kirim ke admin (Netlify Forms) =====

  function encodeFormBody(fields) {
    const params = new URLSearchParams();
    Object.entries(fields).forEach(([k, v]) => {
      if (v === undefined || v === null) return;
      params.append(k, String(v));
    });
    return params.toString();
  }

  async function sendToNetlifyForms(entry) {
    // Netlify Forms hanya akan bekerja saat situs sudah dideploy di Netlify.
    // Di localhost/offline, ini aman untuk di-skip.
    const isLocal = location.hostname === "localhost" || location.hostname === "127.0.0.1";
    if (isLocal) return { ok: false, skipped: true };

    const body = encodeFormBody({
      "form-name": "absensi",
      app: "absensi-sekre",
      tanggal: state.date,
      waktu: entry.waktu,
      nama: entry.nama,
      nim: entry.nim,
      divisi: entry.divisi,
      tipe: entry.tipe,
      status: entry.status,
      terlambat: entry.terlambat ? "ya" : "tidak",
      jarak_meter: entry.jarak_meter,
      lat_absen: entry.lat_absen,
      lng_absen: entry.lng_absen,
      akurasi_meter: state.gps.accuracy,
      device: navigator.userAgent,
    });

    try {
      const res = await fetch("/", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      });

      // Netlify biasanya mengembalikan 200/302. Kita anggap sukses jika bukan error jaringan.
      if (!res.ok && res.status !== 0) {
        return { ok: false, status: res.status };
      }
      return { ok: true };
    } catch (e) {
      return { ok: false, error: e instanceof Error ? e.message : String(e) };
    }
  }

  // ===== Inisialisasi UI =====

  function updateClock() {
    const now = new Date();
    $("now-time").textContent = formatTimeHHMMSS(now);
    $("now-date").textContent = formatDateIndo(now);
  }

  function fillMembers() {
    const select = $("select-anggota");
    const anggota = getAnggotaLocal();
    state.anggota = anggota;

    select.innerHTML = "";

    const opt0 = document.createElement("option");
    opt0.value = "";
    opt0.textContent = "Pilih nama";
    select.appendChild(opt0);

    anggota.forEach((a) => {
      const opt = document.createElement("option");
      opt.value = String(a.id);
      opt.textContent = a.nama;
      select.appendChild(opt);
    });

    const optOther = document.createElement("option");
    optOther.value = "other";
    optOther.textContent = "Lainnya";
    select.appendChild(optOther);

    select.addEventListener("change", () => {
      const show = select.value === "other";
      $("row-nama-manual").style.display = show ? "block" : "none";
      $("input-nama").required = show;
    });
  }

  function setTypeFromUrl() {
    $("chip-type").textContent = state.type.toUpperCase();

    const radios = document.querySelectorAll('input[name="tipe"]');
    radios.forEach((r) => {
      r.checked = r.value === state.type;
    });

    // Tipe absensi selalu mengikuti QR (dikunci)
    radios.forEach((r) => {
      r.disabled = true;
    });
  }

  // ===== Absensi submit =====

  function getSelectedName() {
    const select = $("select-anggota");
    if (select.value === "other") {
      return $("input-nama").value.trim();
    }

    const id = Number.parseInt(select.value, 10);
    const found = state.anggota.find((a) => a.id === id);
    return found ? found.nama : "";
  }

  function getSelectedMember() {
    const select = $("select-anggota");
    if (select.value === "other") return null;
    const id = Number.parseInt(select.value, 10);
    const found = state.anggota.find((a) => a.id === id);
    return found || null;
  }

  function getSelectedType() {
    return state.type;
  }

  function alreadyCheckedIn(log, idAnggota, nama, tipe) {
    // Untuk meminimalkan manipulasi, kita kunci per tanggal + id anggota.
    // Untuk mode manual (Lainnya), gunakan nama.
    return log.find((x) => {
      if (idAnggota != null) return x.id_anggota === idAnggota;
      return String(x.nama).toLowerCase() === String(nama).toLowerCase();
    });
  }

  async function onSubmitAbsen(e) {
    e.preventDefault();

    const nama = getSelectedName();
    if (!nama) {
      showToast("Nama belum dipilih.", "error");
      return;
    }

    // Pastikan token masih valid saat klik
    const tv = await validateTokenFromUrl();
    if (!tv.valid) {
      setStep(1);
      $("token-error").style.display = "block";
      $("token-error-title").textContent = tv.expired ? "QR sudah kedaluwarsa" : "QR tidak valid";
      $("token-error-msg").textContent = tv.error;
      if (tv.expired) {
        $("token-countdown").style.display = "block";
        const mm = pad2(Math.floor((tv.nextInSec || 0) / 60));
        const ss = pad2((tv.nextInSec || 0) % 60);
        $("countdown-token").textContent = `${mm}:${ss}`;
      }
      showToast(tv.error, "error");
      return;
    }

    const tanggal = state.date;
    const log = getLog(tanggal);
    const member = getSelectedMember();
    const tipe = getSelectedType();

    const existing = alreadyCheckedIn(log, member?.id ?? null, nama, tipe);
    if (existing) {
      setResult(
        "warning",
        "Sudah absen",
        "Absensi sudah tercatat.",
        `Kamu sudah absen pada ${existing.waktu}.`,
        { nama: existing.nama, tipe: existing.tipe, waktu: existing.waktu }
      );
      return;
    }

    const settings = getSettingsLocal();
    const jamBatas = settings?.jam_batas_terlambat || "08:00";

    const now = new Date();
    const waktu = formatTimeHHMMSS(now);
    const terlambat = isLate(waktu, jamBatas);

    const entry = {
      id_anggota: member?.id ?? null,
      nama,
      nim: member?.nim ?? "-",
      divisi: member?.divisi ?? "-",
      tipe,
      waktu,
      timestamp: Date.now(),
      status: "hadir",
      terlambat,
      lat_absen: state.gps.lat,
      lng_absen: state.gps.lng,
      jarak_meter: Math.round(state.gps.distance ?? 0),
      // Bukti minimal: windowTime token saat absen.
      window_time: state.windowTime,
    };

    log.push(entry);
    saveLog(tanggal, log);

    // Broadcast (berguna untuk 1 perangkat atau 1 browser)
    broadcastAttendance({ date: tanggal, entry });

    setResult(
      "success",
      "Berhasil",
      "Absensi berhasil.",
      terlambat ? "Status: terlambat." : "Status: tepat waktu.",
      { nama: entry.nama, tipe: entry.tipe, waktu: entry.waktu }
    );

    showToast("Absensi tersimpan.");

    const sent = await sendToNetlifyForms(entry);
    if (sent.ok) {
      showToast("Absensi terkirim ke admin.");
    } else if (sent.skipped) {
      showToast("Sinkronisasi online belum aktif. Data tersimpan di perangkat ini.");
    } else {
      showToast("Gagal mengirim ke admin. Data tetap tersimpan di perangkat ini.", "error");
    }
  }

  // ===== Alur utama =====

  async function run() {
    // Header jam
    updateClock();
    window.setInterval(updateClock, 1000);

    initChannel();
    fillMembers();

    // STEP 1
    setStep(1);
    setHead("Validasi", "Memeriksa QR.");

    const tv = await validateTokenFromUrl();
    $("absen-date").textContent = tv.date || "-";

    if (!tv.valid) {
      const tokenActions = $("token-actions");
      if (tokenActions) tokenActions.style.display = tv.missingToken ? "grid" : "none";

      $("token-error").style.display = "block";
      $("token-error-title").textContent = tv.expired ? "QR sudah kedaluwarsa" : "QR tidak valid";
      $("token-error-msg").textContent = tv.error;

      if (tv.expired) {
        $("token-countdown").style.display = "block";
        const sec = tv.nextInSec || secondsUntilNextWindow();
        const mm = pad2(Math.floor(sec / 60));
        const ss = pad2(sec % 60);
        $("countdown-token").textContent = `${mm}:${ss}`;
      }

      setHead("Gagal", tv.error);
      showToast(tv.error, "error");
      return;
    }

    setTypeFromUrl();
    startQrCountdown();

    // STEP 2
    setStep(2);
    setHead("Lokasi", "Memeriksa lokasi kamu.");

    const gps = await cekLokasi();
    if (!gps.ok) {
      $("gps-error").style.display = "block";
      $("gps-error-title").textContent = "Lokasi ditolak";
      $("gps-error-msg").textContent = gps.error;
      setHead("Lokasi gagal", gps.error);
      showToast(gps.error, "error");
      return;
    }

    // STEP 3
    setStep(3);
    setHead("Form", "Isi dan klik absen.");

    const form = $("form-absen");
    form.addEventListener("submit", onSubmitAbsen);

    // Nama organisasi untuk tampilan (jika ada)
    const localSettings = getSettingsLocal();
    if (localSettings?.nama_org) {
      $("org-name").textContent = localSettings.nama_org;
    }
  }

  document.addEventListener("DOMContentLoaded", run);
})();
