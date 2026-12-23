"""
GARDA-IoT · penjaga nomor urut telemetri (fitur 4: anti-replay).

Firmware v7 mengirim ``boot`` (id acak per boot dari RNG perangkat keras) dan
``seq`` (naik 1 per sampel sejak boot). Bersama HMAC, Pi bisa menolak:
  - sampel lama yang diputar ulang (seq lebih kecil dari yang terakhir);
  - sampel dari boot lama (boot yang pernah dipakai sebelum boot sekarang).
Sampel dengan seq sama dengan terakhir dianggap DUPLIKAT (percobaan ulang
POST ESP32 setelah balasan hilang): diterima dengan 200 tetapi tidak diproses
lagi, supaya satu pengukuran tidak tercatat dua kali.

Putusan ``check``:
  ok          diterima; ``gap`` = sampel yang hilang sejak sampel sebelumnya
  new_boot    diterima; perangkat baru menyala (``gap`` None)
  no_seq      diterima; firmware lama tanpa seq (kecuali require_seq)
  duplicate   tidak diproses (200)
  replay      ditolak (409)
  stale_boot  ditolak (409)
  missing_seq ditolak (400) bila require_seq aktif
Status disimpan ke file JSON kecil agar tetap berlaku setelah server restart.
Hanya pustaka standar.
"""
from __future__ import annotations

import json
import os
import threading
from typing import Any

ACCEPT = ("ok", "new_boot", "no_seq")


class SeqGuard:
    def __init__(self, path: str | None = None, require_seq: bool = False,
                 max_boots: int = 64, save_every: int = 20):
        self.path = path
        self.require_seq = bool(require_seq)
        self.max_boots = int(max_boots)
        self.save_every = max(1, int(save_every))
        self._lock = threading.Lock()
        self._dev: dict[str, dict[str, Any]] = {}
        self.counts: dict[str, int] = {k: 0 for k in
                                       ("ok", "new_boot", "no_seq", "duplicate", "replay", "stale_boot", "missing_seq")}
        self._since_save = 0
        self._load()

    def _load(self) -> None:
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            for dev, st in (data.get("devices") or {}).items():
                self._dev[str(dev)] = {"boot": str(st.get("boot")), "seq": int(st.get("seq", 0)),
                                       "old": [str(b) for b in st.get("old", [])][-self.max_boots:]}
        except Exception:
            self._dev = {}

    def _save(self) -> None:
        if not self.path:
            return
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"devices": self._dev}, f)
            os.replace(tmp, self.path)
        except Exception:
            pass

    @staticmethod
    def _norm(boot: Any, seq: Any) -> tuple[str | None, int | None]:
        if boot is None or seq is None:
            return None, None
        try:
            s = int(seq)
        except (TypeError, ValueError):
            return None, None
        b = str(boot).strip().lower()
        if not b or s < 0:
            return None, None
        return b, s

    def check(self, device: str, boot: Any, seq: Any) -> tuple[str, int | None]:
        b, s = self._norm(boot, seq)
        with self._lock:
            if b is None:
                verdict = "missing_seq" if self.require_seq else "no_seq"
                self.counts[verdict] += 1
                return verdict, None
            st = self._dev.get(device)
            if st is None or st.get("boot") != b:
                if st is not None and b in st.get("old", []):
                    self.counts["stale_boot"] += 1
                    return "stale_boot", None
                old = list(st.get("old", [])) if st else []
                if st and st.get("boot") and st["boot"] != "None":
                    old.append(st["boot"])
                self._dev[device] = {"boot": b, "seq": s, "old": old[-self.max_boots:]}
                self.counts["new_boot"] += 1
                self._save()
                self._since_save = 0
                return "new_boot", None
            last = int(st.get("seq", 0))
            if s == last:
                self.counts["duplicate"] += 1
                return "duplicate", None
            if s < last:
                self.counts["replay"] += 1
                return "replay", None
            st["seq"] = s
            self.counts["ok"] += 1
            self._since_save += 1
            if self._since_save >= self.save_every:
                self._since_save = 0
                self._save()
            return "ok", s - last - 1

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {"require_seq": self.require_seq, "counts": dict(self.counts),
                    "devices": {d: {"boot": st.get("boot"), "seq": st.get("seq"), "old_boots": len(st.get("old", []))}
                                for d, st in self._dev.items()}}

    def flush(self) -> None:
        with self._lock:
            self._save()
