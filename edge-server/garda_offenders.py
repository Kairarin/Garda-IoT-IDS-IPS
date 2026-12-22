#!/usr/bin/env python3
"""
GARDA-IoT · buku catatan pelaku berulang (durasi blokir bertingkat)
====================================================================
Setiap blokir BARU (bukan perpanjangan) untuk sebuah IP dihitung sebagai satu
"pelanggaran" (strike). Durasi blokir naik mengikuti tangga
GARDA_BLOCK_LADDER (default 60 s -> 10 menit -> 1 jam) bila IP yang sama
diblokir lagi dalam GARDA_OFFENDER_WINDOW_SECONDS (default 24 jam).

Tujuan: menutup celah serangan putus-sambung (pulsing). Dengan blokir tetap
60 s, penyerang yang diam > 60 s lalu menyerang lagi selalu mendapat
beberapa detik dampak sebelum diblokir ulang. Dengan tangga, jeda yang
dibutuhkan penyerang naik menjadi > 10 menit, lalu > 1 jam.

Catatan dibuat persisten (JSON, ditulis atomik) agar restart server tidak
menghapus riwayat pelanggaran. Tangga "60" (satu anak tangga) sama persis
dengan perilaku lama (untuk eksperimen ablation).
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
from typing import Callable

DEFAULT_LADDER = (60, 600, 3600)
DEFAULT_WINDOW_SECONDS = 86400
MAX_STRIKES_KEPT = 50          # per IP, cukup untuk audit
MAX_BLOCK_SECONDS = 7 * 86400  # batas aman satu anak tangga


def parse_ladder(text, fallback=DEFAULT_LADDER) -> tuple[int, ...]:
    """'60,600,3600' -> (60, 600, 3600). Nilai harus bilangan bulat > 0;
    anak tangga dipaksa tidak menurun. Input tidak valid -> fallback."""
    if text is None or str(text).strip() == "":
        return tuple(fallback)
    try:
        values = [int(float(x)) for x in str(text).replace(";", ",").split(",") if x.strip()]
    except ValueError:
        return tuple(fallback)
    if not values or any(v <= 0 for v in values):
        return tuple(fallback)
    out = []
    for v in values:
        v = min(v, MAX_BLOCK_SECONDS)
        out.append(max(v, out[-1]) if out else v)
    return tuple(out)


def human_duration(seconds) -> str:
    """60 -> '60 detik', 600 -> '10 menit', 3600 -> '1 jam', 5400 -> '1 jam 30 menit'."""
    try:
        s = int(round(float(seconds)))
    except (TypeError, ValueError):
        return "?"
    if s < 120:
        return f"{s} detik"
    if s < 3600:
        m, r = divmod(s, 60)
        return f"{m} menit" + (f" {r} detik" if r else "")
    h, r = divmod(s, 3600)
    m = r // 60
    return f"{h} jam" + (f" {m} menit" if m else "")


class OffenderLedger:
    """Thread-safe. Semua waktu dalam detik unix (time.time())."""

    def __init__(self, path: str | None, ladder=DEFAULT_LADDER,
                 window_seconds: float = DEFAULT_WINDOW_SECONDS,
                 clock: Callable[[], float] = time.time):
        self.path = path
        self.ladder = tuple(ladder) if ladder else DEFAULT_LADDER
        self.window = float(window_seconds) if window_seconds and window_seconds > 0 else DEFAULT_WINDOW_SECONDS
        self.clock = clock
        self.lock = threading.Lock()
        self.data: dict[str, dict] = {}
        self.load_error: str | None = None
        self._load()

    # ------------------------------------------------------------ persist
    def _load(self) -> None:
        if not self.path:
            return
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            offenders = raw.get("offenders", {}) if isinstance(raw, dict) else {}
            for ip, rec in offenders.items():
                strikes = []
                for s in (rec or {}).get("strikes", []):
                    try:
                        strikes.append({"t": float(s["t"]), "seconds": int(s["seconds"])})
                    except (KeyError, TypeError, ValueError):
                        continue
                if strikes:
                    self.data[str(ip)] = {"strikes": strikes[-MAX_STRIKES_KEPT:]}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, AttributeError) as exc:
            # File rusak: mulai dari kosong (blokir tetap berjalan), simpan
            # salinan untuk diperiksa.
            self.load_error = f"{type(exc).__name__}: {exc}"
            logging.error("[IPS] Catatan pelaku %s tidak terbaca (%s); mulai kosong.",
                          self.path, self.load_error)
            try:
                os.replace(self.path, f"{self.path}.corrupt-{int(self.clock())}")
            except OSError:
                pass

    def _save(self) -> None:
        if not self.path:
            return
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)
        payload = {
            "version": 1,
            "ladder": list(self.ladder),
            "window_seconds": self.window,
            "updated_unix": round(self.clock(), 3),
            "offenders": self.data,
        }
        fd, tmp = tempfile.mkstemp(prefix=".offenders.", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o664)
            os.replace(tmp, self.path)
        finally:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass

    # ------------------------------------------------------------ helpers
    def _recent(self, ip: str, now: float) -> list[dict]:
        rec = self.data.get(ip)
        if not rec:
            return []
        return [s for s in rec["strikes"] if now - s["t"] <= self.window]

    def _seconds_for(self, strike_no: int) -> int:
        idx = min(max(strike_no, 1), len(self.ladder)) - 1
        return int(self.ladder[idx])

    # ------------------------------------------------------------ API
    def strikes(self, ip: str, now: float | None = None) -> int:
        now = self.clock() if now is None else now
        with self.lock:
            return len(self._recent(str(ip), now))

    def next_block(self, ip: str, now: float | None = None) -> tuple[int, int]:
        """(nomor pelanggaran berikutnya, durasi detik) tanpa mencatat apa pun."""
        now = self.clock() if now is None else now
        with self.lock:
            n = len(self._recent(str(ip), now)) + 1
        return n, self._seconds_for(n)

    def current_block(self, ip: str, now: float | None = None) -> tuple[int, int]:
        """(nomor pelanggaran terakhir, durasinya) untuk perpanjangan blokir
        yang sedang berjalan. Belum ada catatan -> (0, anak tangga pertama)."""
        now = self.clock() if now is None else now
        with self.lock:
            recent = self._recent(str(ip), now)
            if not recent:
                return 0, int(self.ladder[0])
            return len(recent), int(recent[-1]["seconds"])

    def record_block(self, ip: str, seconds: int, now: float | None = None) -> int:
        """Catat blokir baru; kembalikan nomor pelanggarannya."""
        now = self.clock() if now is None else now
        ip = str(ip)
        with self.lock:
            recent = self._recent(ip, now)
            recent.append({"t": round(now, 3), "seconds": int(seconds)})
            self.data[ip] = {"strikes": recent[-MAX_STRIKES_KEPT:]}
            n = len(recent)
            try:
                self._save()
            except OSError:
                logging.exception("[IPS] Gagal menyimpan catatan pelaku")
            return n

    def reset(self, ip: str) -> int:
        """Hapus riwayat pelanggaran IP; kembalikan jumlah yang dihapus."""
        ip = str(ip)
        with self.lock:
            now = self.clock()
            removed = len(self._recent(ip, now))
            if ip in self.data:
                del self.data[ip]
                try:
                    self._save()
                except OSError:
                    logging.exception("[IPS] Gagal menyimpan catatan pelaku")
            return removed

    def ladder_text(self) -> str:
        return ",".join(str(v) for v in self.ladder)

    def snapshot(self, now: float | None = None) -> dict:
        now = self.clock() if now is None else now
        with self.lock:
            offenders = {}
            for ip in list(self.data):
                recent = self._recent(ip, now)
                if not recent:
                    continue
                n = len(recent)
                offenders[ip] = {
                    "strikes": n,
                    "last_block_unix": recent[-1]["t"],
                    "last_block_seconds": recent[-1]["seconds"],
                    "next_block_seconds": self._seconds_for(n + 1),
                    # pelanggaran tertua keluar dari jendela pada waktu ini
                    "oldest_strike_expires_unix": round(recent[0]["t"] + self.window, 3),
                }
        return {
            "ladder": list(self.ladder),
            "window_seconds": self.window,
            "offenders": offenders,
        }
