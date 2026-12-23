/* GARDA-IoT · Laporan & Log (halaman di dalam Wazuh Dashboard). */
(function () {
  "use strict";
  var API = "/api/garda-reports/api/";
  var $ = function (id) { return document.getElementById(id); };

  var PERIODS = [
    { id: "1h", v: "1 jam", d: "tinjau insiden" },
    { id: "6h", v: "6 jam", d: "setengah shift" },
    { id: "8h", v: "8 jam", d: "serah terima shift" },
    { id: "24h", v: "24 jam", d: "laporan harian" },
    { id: "7d", v: "7 hari", d: "mingguan" },
    { id: "30d", v: "30 hari", d: "bulanan" }
  ];
  var MORE = [["3h", "3 jam"], ["12h", "12 jam"], ["14d", "14 hari"], ["custom", "Pilih tanggal"]];
  var CONTENT = [
    { id: "report", t: "Laporan ringkas", d: "KPI, waktu respons, daftar insiden, MITRE. Siap cetak ke PDF." },
    { id: "logs", t: "Log keamanan", d: "Insiden, deteksi, notifikasi, aksi operator, label uji (CSV)." },
    { id: "tel", t: "Telemetri ESP32", d: "RTT, jitter, packet rate, state IDS. Diringkas per menit (CSV)." },
    { id: "research", t: "Data riset", d: "Telemetri mentah per sampel + dataset ML + JSONL asli." }
  ];
  var SPLITS = [["auto", "Otomatis"], ["none", "Satu file"], ["1h", "Per jam"], ["8h", "Per shift"], ["24h", "Per hari"], ["7d", "Per minggu"]];
  var LOG_CATS = ["insiden", "deteksi", "notifikasi", "operator", "eksperimen", "sistem"];
  var SECONDS = { "1h": 3600, "3h": 10800, "6h": 21600, "8h": 28800, "12h": 43200, "24h": 86400, "7d": 604800, "14d": 1209600, "30d": 2592000 };
  var TEMPLATES = {
    shift: { period: "8h", content: ["report", "logs"] },
    harian: { period: "24h", content: ["report", "logs"] },
    mingguan: { period: "7d", content: ["report", "logs"] },
    bulanan: { period: "30d", content: ["report", "logs"] },
    riset: { period: "24h", content: ["report", "research"] }
  };

  var st = { period: "24h", content: { report: true, logs: true }, split: "auto", jsonl: false,
             info: null, preview: null, skew: 0, busy: false, endUnix: 0 };

  function el(tag, attrs) {
    var e = document.createElement(tag);
    for (var k in (attrs || {})) {
      if (k === "class") e.className = attrs[k];
      else if (k === "text") e.textContent = attrs[k];
      else e.setAttribute(k, attrs[k]);
    }
    for (var i = 2; i < arguments.length; i++) if (arguments[i] != null) e.append(arguments[i]);
    return e;
  }
  function pad(n) { return String(n).padStart(2, "0"); }
  function fmtBytes(n) {
    if (n == null) return "–";
    var u = ["B", "KB", "MB", "GB"], i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : Math.round(n)) + " " + u[i];
  }
  function fmtInt(n) { return n == null ? "–" : Number(n).toLocaleString("id-ID"); }
  function piNow() { return Date.now() / 1000 - st.skew; }
  function piLocal(unix) {
    var off = (st.info ? st.info.utc_offset : 7) * 3600, d = new Date((unix + off) * 1000);
    return d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()) + "T" + pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes());
  }
  function human(s) { return s.replace("T", " "); }

  function autoSplit() {
    if (st.split !== "auto") return st.split;
    var sec = st.period === "custom" ? customSeconds() : SECONDS[st.period];
    if (!sec) return "none";
    if (sec > 14 * 86400) return "7d";
    if (sec > 86400) return "24h";
    return "none";
  }
  function customSeconds() {
    var a = Date.parse($("fromIn").value), b = Date.parse($("toIn").value);
    return isNaN(a) || isNaN(b) ? 0 : (b - a) / 1000;
  }
  function selection() {
    var cats = [], fmts = [], tel = "60s";
    if (st.content.report) fmts.push("html");
    if (st.content.logs) { cats = cats.concat(LOG_CATS); fmts.push("csv"); }
    if (st.content.tel) { cats.push("telemetri"); fmts.push("csv"); }
    if (st.content.research) { cats.push("telemetri", "dataset"); fmts.push("csv", "jsonl"); tel = "raw"; }
    if (st.jsonl) fmts.push("jsonl");
    if (st.content.report && cats.length === 0) cats = ["insiden"];   // laporan butuh event; CSV tidak dibuat
    var uniq = function (a) { return a.filter(function (x, i) { return a.indexOf(x) === i; }); };
    fmts = uniq(fmts);
    if (st.content.report && !st.content.logs && !st.content.tel && !st.content.research) fmts = ["html"];
    return { cats: uniq(cats), fmts: fmts, tel: tel };
  }
  function query() {
    var q = new URLSearchParams();
    if (st.period === "custom") { q.set("preset", "custom"); q.set("from", $("fromIn").value); q.set("to", $("toIn").value); }
    else { q.set("preset", st.period); q.set("end_unix", String(Math.floor(st.endUnix))); }
    q.set("split", autoSplit());
    return q;
  }

  function pressed(b, on) { b.setAttribute("aria-pressed", String(!!on)); }
  function render() {
    var box = $("periods"); box.replaceChildren();
    PERIODS.forEach(function (p) {
      var b = el("button", { type: "button", class: "pt" }, el("span", { class: "v", text: p.v }), el("span", { class: "d", text: p.d }));
      pressed(b, st.period === p.id);
      b.addEventListener("click", function () { setPeriod(p.id); });
      box.append(b);
    });
    var more = $("more"); more.replaceChildren(el("span", { text: "Lainnya:" }));
    MORE.forEach(function (m) {
      var b = el("button", { type: "button", class: "chip", text: m[1] });
      pressed(b, st.period === m[0]);
      b.addEventListener("click", function () { setPeriod(m[0]); });
      more.append(b);
    });
    $("custom").classList.toggle("on", st.period === "custom");

    var c = $("content"); c.replaceChildren();
    CONTENT.forEach(function (x) {
      var b = el("button", { type: "button", class: "ct" }, el("span", { class: "box" }),
        el("span", {}, el("div", { class: "t", text: x.t }), el("div", { class: "d", text: x.d }), el("span", { class: "c", "data-c": x.id, text: countText(x.id) })));
      pressed(b, st.content[x.id]);
      b.addEventListener("click", function () { st.content[x.id] = !st.content[x.id]; render(); summary(); });
      c.append(b);
    });

    var sp = $("splitSeg"); sp.replaceChildren();
    SPLITS.forEach(function (s) {
      var b = el("button", { type: "button", text: s[1] });
      pressed(b, st.split === s[0]);
      b.addEventListener("click", function () { st.split = s[0]; render(); schedule(); });
      sp.append(b);
    });
    var ex = $("extraSeg"); ex.replaceChildren();
    var j = el("button", { type: "button", text: "JSONL asli" });
    pressed(j, st.jsonl);
    j.addEventListener("click", function () { st.jsonl = !st.jsonl; render(); summary(); });
    ex.append(j);
    summary();
  }
  function setPeriod(id) {
    st.period = id;
    if (id === "custom") {
      var now = st.info ? st.info.sekarang_unix : Date.now() / 1000;
      if (!$("toIn").value) $("toIn").value = piLocal(now);
      if (!$("fromIn").value) $("fromIn").value = piLocal(now - 86400);
    }
    render(); schedule();
  }
  function countText(id) {
    var p = st.preview; if (!p) return "";
    var ev = p.event_per_kategori || {};
    if (id === "logs") {
      var n = 0; LOG_CATS.forEach(function (k) { n += ev[k] || 0; });
      return fmtInt(n) + " event";
    }
    if (id === "report") return fmtInt(ev.insiden || 0) + " event insiden";
    if (id === "tel") return "≈ " + fmtInt(Math.ceil((p.telemetri_perkiraan || 0) / 90)) + " baris per menit";
    if (id === "research") return "≈ " + fmtInt(p.telemetri_perkiraan) + " sampel";
    return "";
  }

  var timer = null;
  function schedule() { clearTimeout(timer); timer = setTimeout(loadPreview, 200); }
  function loadPreview() {
    st.endUnix = piNow();
    return fetch(API + "preview?" + query().toString(), { credentials: "same-origin" })
      .then(function (r) { return r.json().then(function (j) { return [r, j]; }); })
      .then(function (rj) {
        if (!rj[0].ok) { st.preview = null; setStatus(rj[1].error || "gagal", true); summary(); return; }
        st.preview = rj[1]; setStatus("");
        document.querySelectorAll("[data-c]").forEach(function (e) { e.textContent = countText(e.getAttribute("data-c")); });
        summary();
      })
      .catch(function () { setStatus("Tidak bisa menghubungi Pi lewat Wazuh.", true); });
  }

  function estimate() {
    var p = st.preview; if (!p) return null;
    var s = selection(), ev = p.event_per_kategori || {}, bytes = 0;
    s.cats.forEach(function (c) { if (ev[c] != null) bytes += ev[c] * 420 * (s.fmts.indexOf("csv") >= 0 ? 1 : 0); });
    if (s.cats.indexOf("telemetri") >= 0) bytes += s.tel === "raw" ? p.telemetri_bytes_perkiraan * 0.45 : p.telemetri_bytes_perkiraan * 0.005;
    if (s.cats.indexOf("dataset") >= 0) bytes += p.dataset_perkiraan * 85;
    if (s.fmts.indexOf("jsonl") >= 0) bytes += p.telemetri_bytes_perkiraan * (s.cats.indexOf("telemetri") >= 0 ? 1 : 0);
    return bytes;
  }
  function periodLabel() {
    if (st.period === "custom") return "rentang pilihan";
    var p = PERIODS.filter(function (x) { return x.id === st.period; })[0];
    var m = MORE.filter(function (x) { return x[0] === st.period; })[0];
    return (p ? p.v : m ? m[1] : st.period) + " terakhir";
  }
  function summary() {
    var p = st.preview, s = selection(), any = st.content.report || st.content.logs || st.content.tel || st.content.research;
    var parts = p ? p.bagian : 1;
    var names = CONTENT.filter(function (x) { return st.content[x.id]; }).map(function (x) { return x.t.toLowerCase(); });
    var w = $("what");
    w.replaceChildren(document.createTextNode(any ? (names.join(" + ").replace(/^./, function (c) { return c.toUpperCase(); }) + " · " + periodLabel()) : "Pilih isi paket"));
    if (p) w.append(el("small", { text: human(p.dari) + " → " + human(p.sampai) + " " + (st.info ? st.info.zona : "") +
      (parts > 1 ? " · " + parts + " bagian" : "") + " · ≈ " + fmtBytes(estimate()) }));
    var warn = [];
    if (p && st.info && st.info.sumber && st.info.sumber.telemetri.mulai_unix && st.period !== "custom" &&
        st.endUnix - (SECONDS[st.period] || 0) < st.info.sumber.telemetri.mulai_unix - 60)
      warn.push("Data baru ada sejak " + p.data_mulai + "; bagian sebelumnya kosong.");
    if (p && st.content.research && p.telemetri_perkiraan > 400000) warn.push("Data riset sebesar ini butuh beberapa menit untuk disiapkan.");
    $("warn").textContent = warn.join(" ");
    $("dl").disabled = st.busy || !p || !any;
    $("dlTxt").textContent = st.busy ? "Menyiapkan…" : (parts > 1 ? "Unduh " + parts + " bagian" : "Unduh");
  }
  function setStatus(t, err, ok) { var s = $("status"); s.textContent = t || ""; s.className = "status" + (err ? " err" : "") + (ok ? " ok" : ""); }

  function download() {
    if (st.busy) return;
    st.busy = true; summary();
    var s = selection(), q = query();
    q.set("cats", s.cats.join(",")); q.set("fmt", s.fmts.join(",")); q.set("tel", s.tel);
    q.set("label", "Laporan " + periodLabel());
    var prog = $("prog"); prog.classList.add("on", "ind"); prog.firstElementChild.style.width = "";
    setStatus("Menyiapkan paket di Raspberry Pi…");
    var t0 = performance.now(), fname = "GARDA_laporan.zip", got = 0;
    fetch(API + "export?" + q.toString(), { credentials: "same-origin" })
      .then(function (r) {
        if (!r.ok) return r.json().catch(function () { return {}; }).then(function (j) { throw new Error(j.error || ("gagal (" + r.status + ")")); });
        var total = Number(r.headers.get("Content-Length")) || 0;
        var m = (r.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/);
        if (m) fname = m[1];
        prog.classList.remove("ind");
        var reader = r.body.getReader(), chunks = [];
        function pump() {
          return reader.read().then(function (x) {
            if (x.done) return new Blob(chunks, { type: "application/zip" });
            chunks.push(x.value); got += x.value.length;
            if (total) prog.firstElementChild.style.width = (100 * got / total).toFixed(1) + "%";
            setStatus("Mengunduh " + fmtBytes(got) + (total ? " / " + fmtBytes(total) : ""));
            return pump();
          });
        }
        return pump();
      })
      .then(function (blob) {
        var a = el("a", { href: URL.createObjectURL(blob), download: fname });
        document.body.append(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(a.href); }, 30000);
        setStatus("Selesai · " + fname + " · " + fmtBytes(got) + " · " + ((performance.now() - t0) / 1000).toFixed(1) + " s", false, true);
        pushHist({ name: fname, size: got, at: new Date().toLocaleString("id-ID"), st: { period: st.period, content: st.content, split: st.split, jsonl: st.jsonl } });
      })
      .catch(function (e) { setStatus(String(e.message || e), true); })
      .then(function () { st.busy = false; prog.classList.remove("on", "ind"); summary(); });
  }

  function hist() { try { return JSON.parse(localStorage.getItem("gardaWzHist") || "[]"); } catch (e) { return []; } }
  function pushHist(h) { var a = hist(); a.unshift(h); localStorage.setItem("gardaWzHist", JSON.stringify(a.slice(0, 6))); renderHist(); }
  function renderHist() {
    var ol = $("hist"), a = hist(); ol.replaceChildren();
    if (!a.length) { ol.append(el("li", { class: "empty", text: "Belum ada unduhan dari perangkat ini." })); return; }
    a.forEach(function (h) {
      var again = el("button", { class: "link", type: "button", text: "unduh lagi" });
      again.addEventListener("click", function () {
        st.period = h.st.period; st.content = h.st.content; st.split = h.st.split; st.jsonl = h.st.jsonl;
        render(); loadPreview().then(download);
      });
      ol.append(el("li", {}, el("div", { style: "min-width:0" }, el("div", { class: "hn", text: h.name, title: h.name }),
        el("div", { class: "hm", text: h.at + " · " + fmtBytes(h.size) })), again));
    });
  }

  function init() {
    render(); renderHist();
    fetch(API + "info", { credentials: "same-origin" })
      .then(function (r) { return r.json().then(function (j) { return [r, j]; }); })
      .then(function (rj) {
        if (!rj[0].ok) throw new Error(rj[1].error || "gagal");
        st.info = rj[1]; st.skew = Date.now() / 1000 - st.info.sekarang_unix;
        $("dot").className = "dot"; $("link").textContent = "Pi terhubung";
        var s = st.info.sumber, t = s.telemetri.mulai ? s.telemetri : s.events;
        $("avail").textContent = t.mulai ? "Data tersedia " + t.mulai.slice(0, 16) + " → " + (t.akhir || "").slice(0, 16) : "";
        setInterval(function () { var t = piLocal(piNow()); $("clock").textContent = t.slice(11) + ":" + pad(Math.floor(piNow()) % 60) + " " + st.info.zona; }, 1000);
        var tpl = TEMPLATES[new URLSearchParams(location.search).get("tpl") || ""];
        if (tpl) { st.period = tpl.period; st.content = {}; tpl.content.forEach(function (k) { st.content[k] = true; }); render(); }
        return loadPreview();
      })
      .catch(function (e) {
        $("dot").className = "dot off"; $("link").textContent = "Pi tidak terhubung";
        setStatus(String(e.message || e), true);
      });
    $("dl").addEventListener("click", download);
    $("fromIn").addEventListener("change", schedule);
    $("toIn").addEventListener("change", schedule);
  }
  init();
})();
