/* NetMon — interaksi dan animasi kecil yang dipakai di semua halaman.
   Semua efek menghormati prefers-reduced-motion. */
(function () {
  "use strict";
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var vt = document.documentElement.classList.contains("vt");

  /* Pilih tema disimpan di browser agar pilihan tetap sama setelah pindah halaman. */
  function applyTheme(theme) {
    var isLight = theme === "light";
    document.documentElement.dataset.theme = isLight ? "light" : "dark";
    document.querySelectorAll("[data-theme-toggle]").forEach(function (button) {
      var label = isLight ? "Aktifkan mode gelap" : "Aktifkan mode terang";
      button.setAttribute("aria-label", label);
      button.title = label;
    });
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.content = isLight ? "#f7f4fb" : "#08060b";
  }
  applyTheme(document.documentElement.dataset.theme || "dark");
  document.querySelectorAll("[data-theme-toggle]").forEach(function (button) {
    button.addEventListener("click", function () {
      var theme = document.documentElement.dataset.theme === "light" ? "dark" : "light";
      applyTheme(theme);
      try { localStorage.setItem("netmon-theme", theme); } catch (e) { /* tema tetap berubah untuk halaman ini */ }
    });
  });

  /* Angka metrik menghitung naik dari 0 saat halaman dibuka. */
  function countUp(el) {
    var raw = el.textContent.trim();
    if (!/^\d{1,6}$/.test(raw)) return;          // hanya bilangan bulat murni
    var target = parseInt(raw, 10);
    if (reduce || target === 0) return;
    var dur = Math.min(1200, 500 + target * 12), t0 = null;
    el.textContent = "0";
    function step(ts) {
      if (t0 === null) t0 = ts;
      var p = Math.min(1, (ts - t0) / dur);
      var eased = 1 - Math.pow(1 - p, 4);       // ease-out quart
      el.textContent = String(Math.round(target * eased));
      if (p < 1) requestAnimationFrame(step);
    }
    setTimeout(function () { requestAnimationFrame(step); }, vt ? 80 : 220);
  }
  document.querySelectorAll(".metric .v, .kv dd, .dbstats dd").forEach(countUp);

  /* Cahaya lembut mengikuti kursor di kartu metrik. */
  document.querySelectorAll("a.metric").forEach(function (card) {
    card.addEventListener("pointermove", function (e) {
      var r = card.getBoundingClientRect();
      card.style.setProperty("--mx", (e.clientX - r.left) + "px");
      card.style.setProperty("--my", (e.clientY - r.top) + "px");
    });
  });

  /* Tombol kirim berubah menjadi indikator memuat, agar jelas permintaan sedang diproses. */
  document.addEventListener("submit", function (e) {
    if (e.defaultPrevented) return;              // mis. konfirmasi hapus dibatalkan
    var form = e.target;
    if (form.method && form.method.toLowerCase() === "get") return;
    var btn = e.submitter || form.querySelector("button:not([type=button])");
    if (!btn || !btn.classList.contains("btn") || btn.hasAttribute("data-noload")) return;  // unduhan: halaman tidak berpindah
    // Tunda satu frame agar nilai name/value tombol tetap ikut terkirim.
    requestAnimationFrame(function () { btn.classList.add("loading"); btn.setAttribute("aria-busy", "true"); });
  });
  // Kembali lewat tombol Back (bfcache): pulihkan tombol.
  window.addEventListener("pageshow", function (e) {
    if (e.persisted) document.querySelectorAll(".btn.loading").forEach(function (b) {
      b.classList.remove("loading"); b.removeAttribute("aria-busy");
    });
  });

  /* Pesan berhasil menghilang sendiri; pesan galat tetap tampil sampai pengguna pergi. */
  document.querySelectorAll(".flash.ok").forEach(function (f) {
    setTimeout(function () {
      f.classList.add("leaving");
      setTimeout(function () { f.remove(); }, 450);
    }, 6000);
  });

  /* Titik "perangkat" pada radar: diletakkan sesuai sudut agar menyala tepat saat disapu. */
  document.querySelectorAll(".ring .radar[data-blips]").forEach(function (radar) {
    var n = parseInt(radar.dataset.blips, 10) || 0, period = 4;
    // Pseudo-acak deterministik agar posisi tidak meloncat tiap muat ulang.
    var seed = 7;
    function rnd() { seed = (seed * 9301 + 49297) % 233280; return seed / 233280; }
    for (var i = 0; i < Math.min(n, 14); i++) {
      var ang = rnd() * 360, dist = 18 + rnd() * 26;           // % dari radius
      var rad = (ang - 90) * Math.PI / 180;
      var b = document.createElement("i");
      b.className = "blip";
      b.style.left = (50 + Math.cos(rad) * dist) + "%";
      b.style.top = (50 + Math.sin(rad) * dist) + "%";
      // Sapuan mulai dari arah jam 12 dan berputar searah jarum jam.
      b.style.animationDelay = (-period + (ang / 360) * period) + "s";
      radar.appendChild(b);
    }
  });
})();
