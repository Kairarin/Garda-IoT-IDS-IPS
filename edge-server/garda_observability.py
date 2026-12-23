#!/usr/bin/env python3
"""GARDA-IoT persistent observability helpers (JSONL, case correlation, nftables)."""
from __future__ import annotations

import fcntl
import json
import os
import re
import subprocess
import tempfile
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

LOG_DIR = Path('/var/log/garda-iot')
STATE_DIR = Path('/var/lib/garda-iot')
EVENTS_FILE = LOG_DIR / 'events.jsonl'
TELEMETRY_FILE = LOG_DIR / 'telemetry.jsonl'
CASE_DATA_DIR = LOG_DIR / 'cases'
STATE_FILE = STATE_DIR / 'state.json'
LOCK_FILE = STATE_DIR / 'state.lock'
MANAGER_HEALTH_FILE = STATE_DIR / 'manager_health.json'

IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
EXPIRES_RE = re.compile(r'\bexpires\s+(\d+(?:\.\d+)?)([smhd])\b', re.I)
CASE_RE = re.compile(r'\bcase=([^\s]+)')
IP_KV_RE = re.compile(r'\bip=([^\s]+)')
ACTION_RE = re.compile(r'\baction=([^\s]+)')
MESSAGE_RE = re.compile(r'\bmessage=(\d+)')

PRODUCER = 'garda-iot'
SCHEMA_VERSION = 2
_POLL_ERROR_LAST = 0.0
_POLL_ERROR_SUPPRESSED = 0
POLL_ERROR_MIN_INTERVAL = 60.0

_SUMMARY_CACHE_MTIME: int | None = None
_SUMMARY_CACHE_VALUE: dict[str, Any] | None = None


def _now() -> tuple[str, float]:
    now = datetime.now().astimezone()
    return now.isoformat(timespec='milliseconds'), now.timestamp()


def _ensure_dirs() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    CASE_DATA_DIR.mkdir(parents=True, exist_ok=True)


def _case_data_path(case_id: str, suffix: str) -> Path | None:
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,128}', str(case_id)):
        return None
    return CASE_DATA_DIR / f'{case_id}.{suffix}.jsonl'


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    _ensure_dirs()
    payload = (json.dumps(record, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')
    fd = os.open(str(path), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o664)
    try:
        if os.geteuid() == 0:
            # Proses root (Telegram controller / Active Response) tidak boleh
            # membuat file yang lalu tidak bisa ditulis server (user biasa).
            st = os.fstat(fd)
            if st.st_uid == 0:
                parent = os.stat(path.parent)
                os.fchown(fd, parent.st_uid, parent.st_gid)
        os.fchmod(fd, 0o664)
        os.write(fd, payload)
    finally:
        os.close(fd)


# Pemetaan MITRE ATT&CK untuk serangan yang diuji GARDA (HTTP flood
# multi-thread ke web server ESP32). ICS: perangkat kendali tidak dapat
# merespons (T0814). Enterprise: Endpoint DoS lewat Service Exhaustion
# Flood (T1499.002). Sumber: attack.mitre.org/techniques/T0814 dan
# attack.mitre.org/techniques/T1499/002. Disalin per event (dict baru).
def _mitre_dos() -> dict[str, Any]:
    return {
        'ics': {
            'id': 'T0814', 'technique': 'Denial of Service',
            'tactic': 'Inhibit Response Function', 'tactic_id': 'TA0107',
        },
        'enterprise': {
            'id': 'T1499.002', 'parent_id': 'T1499',
            'technique': 'Endpoint Denial of Service: Service Exhaustion Flood',
            'tactic': 'Impact', 'tactic_id': 'TA0040',
        },
    }


# Respons IPS dipetakan ke MITRE D3FEND (d3fend.mitre.org):
# D3-ITF Inbound Traffic Filtering, taktik Isolate.
def _d3fend_block() -> dict[str, Any]:
    return {'id': 'D3-ITF', 'technique': 'Inbound Traffic Filtering', 'tactic': 'Isolate'}


def emit_event(event_name: str, case_id: str | None = None, **fields: Any) -> dict[str, Any]:
    timestamp, ts_unix = _now()
    if event_name == 'DOS_CONFIRMED':
        fields.setdefault('mitre', _mitre_dos())
    elif event_name in {'AUTO_BLOCK', 'BLOCK_EXTENDED'}:
        fields.setdefault('d3fend', _d3fend_block())
    if event_name in {
        'DOS_CONFIRMED', 'AUTO_BLOCK', 'AUTO_BLOCK_FAILED', 'BLOCK_EXPIRED',
        'UNBLOCK_APPLIED', 'BLOCK_EXTENDED', 'BLOCK_NO_LONGER_ACTIVE',
        'TELEMETRY_AUTH_FAILED', 'TELEMETRY_REPLAY_REJECTED',
    }:
        category = 'security_event'
    elif event_name.startswith('TELEGRAM_'):
        category = 'notification_event'
    elif event_name == 'LABEL_CHANGED':
        category = 'experiment_event'
    elif (event_name.startswith('IGNORE')
          or event_name in {'EXPIRED_NO_ACTION', 'BLOCK_DISABLED', 'OFFENDER_RESET'}):
        category = 'operator_action'
    elif event_name == 'STATE_TRANSITION':
        category = 'state_transition'
    else:
        category = 'system_event'
    record = {
        'producer': PRODUCER,
        'schema_version': SCHEMA_VERSION,
        'timestamp': timestamp,
        'timestamp_unix': round(ts_unix, 3),
        'event_type': category,
        'event_name': event_name,
        'case_id': case_id,
        **fields,
    }
    _append_jsonl(EVENTS_FILE, record)
    if case_id:
        case_path = _case_data_path(case_id, 'events')
        if case_path is not None:
            _append_jsonl(case_path, record)
    return record


def _read_state() -> dict[str, Any]:
    try:
        return json.loads(STATE_FILE.read_text(encoding='utf-8'))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {
            'sequence_date': '', 'sequence': 0,
            'active_case_id': None, 'active_confirmed': False,
            'active_started_at': None, 'active_src_ip': None,
            'active_device_id': None, 'last_final_state': None,
            'last_ips_action': None, 'last_block_active': None,
            'last_block_seen_unix': None, 'last_telemetry_at': None,
            'last_telemetry_unix': None, 'last_pid': None,
        }


def _write_state(state: dict[str, Any]) -> None:
    _ensure_dirs()
    fd, temp_path = tempfile.mkstemp(prefix='state.', suffix='.tmp', dir=str(STATE_DIR))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp_path, 0o664)
        os.replace(temp_path, STATE_FILE)
    finally:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass


class GardaObservability:
    """Called by the GARDA Flask process; persists case lifecycle and telemetry."""

    def __init__(self) -> None:
        _ensure_dirs()
        self.pid = os.getpid()
        with open(LOCK_FILE, 'a+', encoding='utf-8') as lock:
            os.chmod(LOCK_FILE, 0o664)
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = _read_state()
            old_pid = state.get('last_pid')
            if state.get('active_case_id') and old_pid and old_pid != self.pid:
                emit_event(
                    'CASE_INTERRUPTED_BY_RESTART', state.get('active_case_id'),
                    previous_state=state.get('last_final_state'),
                    previous_process_id=old_pid,
                    note='Server process restarted before a recorded recovery completion.'
                )
                state['active_case_id'] = None
                state['active_confirmed'] = False
            state['last_pid'] = self.pid
            _write_state(state)
            fcntl.flock(lock, fcntl.LOCK_UN)

    def _new_case(self, state: dict[str, Any], src_ip: str, device_id: str, timestamp: str, ts_unix: float) -> str:
        day = datetime.now().astimezone().strftime('%Y%m%d')
        if state.get('sequence_date') != day:
            state['sequence_date'] = day
            state['sequence'] = 0
        state['sequence'] = int(state.get('sequence', 0)) + 1
        case_id = f'GARDA-{day}-{state["sequence"]:06d}'
        state.update({
            'active_case_id': case_id,
            'active_confirmed': False,
            'active_started_at': timestamp,
            'active_src_ip': src_ip,
            'active_device_id': device_id,
        })
        return case_id

    def observe_state(
        self, final_status: str, src_ip: str, device_id: str,
        rtt_ms: int, interval_ms: int, jitter_ms: int, packet_rate: float,
        rf_prediction: str, xgb_prediction: str,
        attack_counter: int, recovery_counter: int,
        explain: Callable[[], dict[str, Any]] | None = None,
    ) -> str | None:
        """explain (opsional): fungsi yang mengembalikan field penjelasan XAI.
        Hanya dipanggil bila event DOS_CONFIRMED benar-benar dibuat, dan
        sesudah lock file dilepas (perhitungan tidak menahan proses lain)."""
        timestamp, ts_unix = _now()
        event_records: list[dict[str, Any]] = []
        case_for_sample: str | None = None

        with open(LOCK_FILE, 'a+', encoding='utf-8') as lock:
            os.chmod(LOCK_FILE, 0o664)
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = _read_state()
            previous = state.get('last_final_state')
            case_id = state.get('active_case_id')

            if final_status == 'UNDER MONITORING' and not case_id:
                case_id = self._new_case(state, src_ip, device_id, timestamp, ts_unix)
                event_records.append({
                    'event_name': 'ANOMALY_DETECTED', 'case_id': case_id,
                    'src_ip': src_ip, 'device_id': device_id,
                    'detection_stage': 'UNDER_MONITORING',
                    'attack_counter': attack_counter,
                    'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                })

            if final_status == 'CONFIRMED DOS ATTACK':
                if not case_id:
                    case_id = self._new_case(state, src_ip, device_id, timestamp, ts_unix)
                    event_records.append({
                        'event_name': 'ANOMALY_DETECTED', 'case_id': case_id,
                        'src_ip': src_ip, 'device_id': device_id,
                        'detection_stage': 'CONFIRMATION_BOUNDARY',
                        'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                    })
                if not state.get('active_confirmed'):
                    event_records.append({
                        'event_name': 'DOS_CONFIRMED', 'case_id': case_id,
                        'src_ip': src_ip, 'device_id': device_id,
                        'rtt_ms': rtt_ms, 'rf_prediction': rf_prediction,
                        'xgb_prediction': xgb_prediction,
                        'attack_counter': attack_counter,
                        'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                    })
                state['active_confirmed'] = True

            if final_status == 'DOS ATTACK IN PROGRESS' and case_id and not state.get('active_confirmed'):
                event_records.append({
                    'event_name': 'DOS_CONFIRMED', 'case_id': case_id,
                    'src_ip': src_ip, 'device_id': device_id,
                    'rtt_ms': rtt_ms, 'rf_prediction': rf_prediction,
                    'xgb_prediction': xgb_prediction,
                    'attack_counter': attack_counter,
                    'confirmation_observed_late': True,
                    'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                })
                state['active_confirmed'] = True

            if case_id and final_status != previous:
                event_records.append({
                    'event_name': 'STATE_TRANSITION', 'case_id': case_id,
                    'from_state': previous or 'UNKNOWN', 'to_state': final_status,
                    'attack_counter': attack_counter,
                    'recovery_counter': recovery_counter,
                    'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                })

            if case_id and final_status in {'NORMAL', 'SUSPICIOUS'} and not state.get('active_confirmed'):
                event_records.append({
                    'event_name': 'ANOMALY_CLEARED', 'case_id': case_id,
                    'src_ip': state.get('active_src_ip'),
                    'clear_state': final_status,
                    'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                })
                state['active_case_id'] = None
                state['active_confirmed'] = False

            elif case_id and final_status == 'NORMAL' and state.get('active_confirmed') and previous == 'RECOVERY MONITORING':
                event_records.append({
                    'event_name': 'RECOVERY_COMPLETE', 'case_id': case_id,
                    'src_ip': state.get('active_src_ip'),
                    'device_id': state.get('active_device_id'),
                    'recovery_counter': max(recovery_counter, 5),
                    'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                })
                state['active_case_id'] = None
                state['active_confirmed'] = False

            state['last_final_state'] = final_status
            state['last_pid'] = self.pid
            case_for_sample = case_id
            _write_state(state)
            fcntl.flock(lock, fcntl.LOCK_UN)

        for item in event_records:
            name = item.pop('event_name')
            case = item.pop('case_id', None)
            if name == 'DOS_CONFIRMED' and explain is not None:
                try:
                    extra = explain() or {}
                except Exception as exc:  # penjelasan tidak boleh menggagalkan alert
                    extra = {'xai_reason': 'unavailable', 'xai_status': f'error:{type(exc).__name__}'}
                for key, value in extra.items():
                    item.setdefault(key, value)
            if name == 'DOS_CONFIRMED':
                item.setdefault('xai_reason', 'unavailable')
            emit_event(name, case, **item)
        return case_for_sample

    def write_telemetry(
        self, row: dict[str, Any], case_id: str | None, src_ip: str,
        ips_counter: int | None = None, ips_threshold: int = 20,
        ids_threshold: int = 10, recovery_threshold: int = 5,
        attribution: str | None = None, flow_pps: float | None = None,
        dropped_pps: float | None = None, ips_action: str | None = None,
        block_active: bool | None = None, label: str | None = None,
        run_id: str | None = None, scenario: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        timestamp, ts_unix = _now()
        record = {
            'producer': PRODUCER,
            'schema_version': SCHEMA_VERSION,
            'timestamp': timestamp,
            'timestamp_unix': row.get('timestamp_unix', ts_unix),
            'event_type': 'telemetry',
            'case_id': case_id,
            'device_id': row.get('device_id', 'unknown'),
            'src_ip': src_ip,
            'interval_ms': row.get('interval_ms'),
            'rtt_ms': row.get('rtt_ms'),
            'jitter_ms': row.get('jitter_ms'),
            'packet_rate_pps': row.get('packet_rate'),
            'rf_prediction': row.get('prediksi_rf'),
            'xgb_prediction': row.get('prediksi_xgb'),
            'temporary_status': row.get('temporary_status'),
            'final_state': row.get('final_status'),
            'attack_counter': row.get('attack_counter'),
            'attack_threshold': ids_threshold,
            'ips_counter': ips_counter,
            'ips_threshold': ips_threshold,
            'recovery_counter': row.get('recovery_counter'),
            'recovery_threshold': recovery_threshold,
            'esp32_heap_usage': row.get('esp32_heap_usage'),
            'esp32_cpu_load': row.get('esp32_cpu_load'),
            'pi_cpu': row.get('pi_cpu'),
            'pi_memory': row.get('pi_memory'),
            'http_success_rate': row.get('http_success_rate'),
            'communication_loss': row.get('communication_loss'),
            'timeout_rate': row.get('timeout_rate'),
            'network_health': row.get('network_health'),
            # v2: bukti atribusi + aksi IPS per sampel (untuk dashboard Wazuh)
            'attribution': attribution,
            'flow_pps': flow_pps,
            'dropped_pps': dropped_pps,
            'ips_action': ips_action,
            'block_active': block_active,
            'label': label,
            'run_id': run_id,
            'scenario': scenario,
        }
        if extra:
            # Dataset v2: kolom tambahan (firmware v7 + gerbang). Kolom lama tidak ditimpa.
            for key, value in extra.items():
                record.setdefault(key, value)
        _append_jsonl(TELEMETRY_FILE, record)
        if case_id:
            case_path = _case_data_path(case_id, 'telemetry')
            if case_path is not None:
                _append_jsonl(case_path, record)
        with open(LOCK_FILE, 'a+', encoding='utf-8') as lock:
            os.chmod(LOCK_FILE, 0o664)
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = _read_state()
            state['last_telemetry_at'] = timestamp
            state['last_telemetry_unix'] = ts_unix
            _write_state(state)
            fcntl.flock(lock, fcntl.LOCK_UN)

    def observe_ips_action(
        self, case_id: str | None, ips_counter: int, action: str,
        block_status: bool | None, cooldown_status: bool | None,
        block_seconds: int = 60, src_ip: str = '10.200.0.2',
        target_ip: str = '192.168.1.76',
        offender: dict[str, Any] | None = None,
    ) -> None:
        """offender (opsional): info tangga blokir dari server.py
        (offender_strike, next_block_seconds, block_ladder,
        offender_window_hours). block_seconds = durasi blokir yang berjalan."""
        timestamp, ts_unix = _now()
        to_emit: list[tuple[str, str | None, dict[str, Any]]] = []
        with open(LOCK_FILE, 'a+', encoding='utf-8') as lock:
            os.chmod(LOCK_FILE, 0o664)
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = _read_state()
            current_case_id = case_id
            owning_block_case_id = state.get('last_block_case_id')
            event_case_id = current_case_id or owning_block_case_id
            old_action = state.get('last_ips_action')
            old_block = state.get('last_block_active')

            if not event_case_id:
                # Still track real firewall state, but never attribute an
                # unowned/manual block to a future incident.
                if block_status is True and old_block is not True:
                    state['last_block_seen_unix'] = ts_unix
                state['last_block_active'] = block_status
                state['last_ips_action'] = action
                _write_state(state)
                fcntl.flock(lock, fcntl.LOCK_UN)
                return

            # A block is counted once per incident, and only when nftables
            # confirms that the attacker is actually present in the set.
            # Satu blokir = satu insiden. Kalau blokir milik case sebelumnya masih
            # aktif (ESP32 sudah pulih, lalu penyerang memicu case baru dan
            # blokir diperbarui), itu kelanjutan insiden yang sama: jangan
            # catat AUTO_BLOCK kedua; perpanjangan tetap milik case pemilik.
            block_owned_elsewhere = (
                old_block is True and owning_block_case_id
                and owning_block_case_id != current_case_id
            )
            if (
                current_case_id and action == 'BLOCKED' and block_status is True
                and state.get('last_auto_block_case_id') != current_case_id
                and not block_owned_elsewhere
            ):
                fields = {
                    'src_ip': src_ip, 'target_ip': target_ip,
                    'firewall': 'nftables', 'result': 'SUCCESS',
                    'block_duration_seconds': block_seconds,
                    'ips_counter': ips_counter,
                    'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                }
                if offender:
                    strike = int(offender.get('offender_strike') or 0)
                    fields.update({
                        'offender_strike': strike,
                        'escalated': strike > 1,
                        'next_block_seconds': offender.get('next_block_seconds'),
                        'block_ladder': offender.get('block_ladder'),
                        'offender_window_hours': offender.get('offender_window_hours'),
                    })
                to_emit.append(('AUTO_BLOCK', current_case_id, fields))
                state['last_auto_block_case_id'] = current_case_id
                state['last_block_case_id'] = current_case_id
                state['last_block_src_ip'] = src_ip
                state['last_block_duration_seconds'] = block_seconds
                owning_block_case_id = current_case_id
                event_case_id = current_case_id

            if current_case_id and action.startswith('ERROR_'):
                if state.get('last_block_failure_case_id') != current_case_id:
                    to_emit.append(('AUTO_BLOCK_FAILED', current_case_id, {
                        'src_ip': src_ip, 'result': 'FAILED', 'detail': action,
                        'ips_counter': ips_counter,
                        'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                    }))
                    state['last_block_failure_case_id'] = current_case_id

            if current_case_id and action == 'COOLDOWN_ACTIVE' and old_action != action:
                to_emit.append(('AUTO_BLOCK_SUPPRESSED_COOLDOWN', current_case_id, {
                    'src_ip': src_ip, 'cooldown_active': cooldown_status,
                    'ips_counter': ips_counter,
                    'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                }))

            if action != old_action:
                state['last_ips_action'] = action

            if old_block is True and block_status is False:
                # Expiry/unblock belongs to the incident that created the
                # block, not whichever IDS case happens to be active now.
                owner = owning_block_case_id
                if owner:
                    last_seen = state.get('last_block_seen_unix') or ts_unix
                    duration = max(0.0, ts_unix - float(last_seen))
                    # Durasi yang diharapkan = durasi blokir milik insiden ini
                    # (tangga pelaku berulang), bukan nilai default.
                    expected = state.get('last_block_duration_seconds') or block_seconds
                    if action.startswith('IGNORED'):
                        event_name = 'UNBLOCK_APPLIED'
                        reason = 'operator_ignore'
                    elif action.startswith('RESET'):
                        event_name = 'UNBLOCK_APPLIED'
                        reason = 'operator_reset'
                    elif duration >= max(1, float(expected) - 3):
                        event_name = 'BLOCK_EXPIRED'
                        reason = 'nftables_timeout_elapsed'
                    else:
                        event_name = 'BLOCK_NO_LONGER_ACTIVE'
                        reason = 'removed_or_expired_early; cause_not_proven'
                    # The attacker has usually stopped by now, so the live
                    # attribution says "unknown"; report the IP that was blocked.
                    blocked_ip = state.get('last_block_src_ip') or src_ip
                    to_emit.append((event_name, owner, {
                        'src_ip': blocked_ip, 'target_ip': target_ip,
                        'firewall': 'nftables', 'result': 'SUCCESS',
                        'reason': reason,
                        'observed_block_duration_seconds': round(duration, 2),
                        'configured_block_seconds': expected,
                        'timestamp': timestamp, 'timestamp_unix': round(ts_unix, 3),
                    }))
                state['last_block_case_id'] = None
                state['last_block_seen_unix'] = None
                state['last_block_src_ip'] = None
                state['last_block_duration_seconds'] = None

            if block_status is True and old_block is not True:
                state['last_block_seen_unix'] = ts_unix
            state['last_block_active'] = block_status
            _write_state(state)
            fcntl.flock(lock, fcntl.LOCK_UN)

        for event_name, event_case_id, fields in to_emit:
            emit_event(event_name, event_case_id, **fields)

    def block_case_id(self) -> str | None:
        """Case yang memiliki blokir aktif (dipakai event BLOCK_EXTENDED)."""
        state = _read_state()
        return state.get('last_block_case_id') or state.get('active_case_id')

    def status(self) -> dict[str, Any]:
        state = _read_state()
        age = None
        if state.get('last_telemetry_unix'):
            age = max(0.0, time.time() - float(state['last_telemetry_unix']))
        return {
            'active_case_id': state.get('active_case_id'),
            'last_telemetry_at': state.get('last_telemetry_at'),
            'last_telemetry_age_seconds': round(age, 2) if age is not None else None,
        }


def _read_jsonl(path: Path, case_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    if case_id:
        suffix = 'events' if path == EVENTS_FILE else 'telemetry'
        indexed = _case_data_path(case_id, suffix)
        if indexed is None:
            return []
        path = indexed
    if not path.exists():
        return []
    limit = max(1, min(int(limit), 5000))
    try:
        # Read only the tail, so dashboard polling does not rescan the full
        # telemetry history every five seconds. Case filters use sidecar files.
        with path.open('rb') as f:
            f.seek(0, os.SEEK_END)
            position = f.tell()
            data = b''
            while position > 0 and data.count(b'\n') <= limit:
                size = min(65536, position)
                position -= size
                f.seek(position)
                data = f.read(size) + data
        lines = data.splitlines()[-limit:]
    except OSError:
        return []

    found: list[dict[str, Any]] = []
    for line in lines:
        try:
            record = json.loads(line.decode('utf-8', errors='replace'))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if case_id and record.get('case_id') != case_id:
            continue
        found.append(record)
    return found


def read_events(case_id: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
    records = _read_jsonl(EVENTS_FILE, case_id, limit)
    return sorted(records, key=lambda x: x.get('timestamp_unix', 0))


def read_telemetry(case_id: str | None = None, limit: int = 1000) -> list[dict[str, Any]]:
    records = _read_jsonl(TELEMETRY_FILE, case_id, limit)
    return sorted(records, key=lambda x: x.get('timestamp_unix', 0))


def cases_snapshot(limit: int = 500, confirmed_only: bool = True) -> list[dict[str, Any]]:
    """Daftar insiden. Default hanya case yang mencapai DOS_CONFIRMED, supaya
    anomali singkat (UNDER MONITORING lalu normal) tidak membanjiri daftar."""
    events = read_events(limit=5000)
    cases: dict[str, dict[str, Any]] = {}
    for event in events:
        cid = event.get('case_id')
        if not cid:
            continue
        item = cases.setdefault(cid, {
            'case_id': cid, 'first_event_at': event.get('timestamp'),
            'last_event_at': event.get('timestamp'), 'events': [],
            'src_ip': event.get('src_ip'), 'device_id': event.get('device_id'),
        })
        item['last_event_at'] = event.get('timestamp')
        if event.get('src_ip'):
            item['src_ip'] = event['src_ip']
        if event.get('device_id'):
            item['device_id'] = event['device_id']
        item['events'].append(event.get('event_name'))
    items = list(cases.values())
    for item in items:
        names = set(item['events'])
        item['confirmed'] = 'DOS_CONFIRMED' in names
        item['blocked'] = 'AUTO_BLOCK' in names
        item['ignored'] = 'IGNORE_APPLIED' in names
        item['telegram_sent'] = 'TELEGRAM_ALERT_SENT' in names
        item['recovered'] = 'RECOVERY_COMPLETE' in names
    if confirmed_only:
        items = [x for x in items if x['confirmed']]
    return sorted(items, key=lambda x: x.get('first_event_at') or '', reverse=True)[:max(1, min(limit, 1000))]


def operator_audit_snapshot(case_id: str) -> dict[str, Any]:
    events = read_events(case_id=case_id, limit=2000)
    by_name: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        by_name.setdefault(event.get('event_name', ''), []).append(event)

    alert = next(iter(by_name.get('TELEGRAM_ALERT_SENT', [])), None)
    ignore_request = next(iter(by_name.get('IGNORE_REQUEST', [])), None)
    ignore_applied = next(iter(by_name.get('IGNORE_APPLIED', [])), None)
    ignore_failed = next(iter(by_name.get('IGNORE_FAILED', [])), None)
    timeout = next(iter(by_name.get('EXPIRED_NO_ACTION', [])), None)
    auto_block = next(iter(by_name.get('AUTO_BLOCK', [])), None)
    unblock = next(iter(by_name.get('UNBLOCK_APPLIED', [])), None)
    block_expired = next(iter(by_name.get('BLOCK_EXPIRED', [])), None)

    def ts(event: dict[str, Any] | None) -> float | None:
        return float(event.get('timestamp_unix')) if event and event.get('timestamp_unix') is not None else None

    alert_ts, request_ts, applied_ts = ts(alert), ts(ignore_request), ts(ignore_applied)
    failed_ts, timeout_ts, block_ts = ts(ignore_failed), ts(timeout), ts(auto_block)

    if not alert:
        override_status = 'AUDIT_INCOMPLETE'
        explanation = 'No verified Telegram alert-sent event exists for this case.'
    elif ignore_applied and (block_ts is None or applied_ts <= block_ts):
        override_status = 'OVERRIDE_APPLIED_BEFORE_AUTO_BLOCK'
        explanation = 'The IGNORE endpoint returned success before Auto Block.'
    elif ignore_applied and block_ts is not None and applied_ts > block_ts:
        override_status = 'OVERRIDE_APPLIED_AFTER_AUTO_BLOCK'
        explanation = 'IGNORE was applied after Auto Block; check the UNBLOCK_APPLIED event.'
    elif ignore_failed:
        override_status = 'OVERRIDE_REQUEST_FAILED'
        explanation = 'An IGNORE request was recorded but the endpoint did not confirm success.'
    elif (
        timeout and block_ts is not None and alert_ts is not None
        and alert_ts <= block_ts and timeout_ts >= block_ts
        and (request_ts is None or request_ts > block_ts)
    ):
        override_status = 'NO_OVERRIDE_RECORDED'
        explanation = (
            'Verified Telegram alert-sent event and decision-window expiry exist; '
            'no IGNORE request was recorded before Auto Block.'
        )
    else:
        override_status = 'UNKNOWN_INCOMPLETE'
        explanation = 'The event evidence is insufficient to determine whether an operator override occurred.'

    telemetry = read_telemetry(case_id=case_id, limit=1000)
    latest = telemetry[-1] if telemetry else {}
    block_event = auto_block or {}
    confirmed = next(iter(by_name.get('DOS_CONFIRMED', [])), None) or {}
    return {
        'xai_reason': confirmed.get('xai_reason'),
        'mitre': confirmed.get('mitre'),
        'offender_strike': block_event.get('offender_strike'),
        'd3fend': block_event.get('d3fend'),
        'case_id': case_id,
        'action': 'AUTO_BLOCK_EXECUTED' if auto_block else 'AUTO_BLOCK_NOT_CONFIRMED',
        'alert_sent': alert.get('timestamp') if alert else None,
        'operator_override_status': override_status,
        'operator_override_explanation': explanation,
        'ignore_request': ignore_request.get('timestamp') if ignore_request else None,
        'ignore_applied': ignore_applied.get('timestamp') if ignore_applied else None,
        'ignore_failed': ignore_failed.get('timestamp') if ignore_failed else None,
        'decision_window_expired': timeout.get('timestamp') if timeout else None,
        'unblock_applied': unblock.get('timestamp') if unblock else None,
        'block_expired': block_expired.get('timestamp') if block_expired else None,
        'ips_counter': block_event.get('ips_counter', latest.get('ips_counter')),
        'ips_threshold': latest.get('ips_threshold', 20),
        'firewall_action': block_event.get('result', 'NOT_CONFIRMED'),
        'block_duration_seconds': block_event.get('block_duration_seconds'),
        'events': events,
    }


def summary_snapshot() -> dict[str, Any]:
    """Aggregate all persisted security events; cached until events.jsonl changes."""
    global _SUMMARY_CACHE_MTIME, _SUMMARY_CACHE_VALUE
    try:
        mtime = EVENTS_FILE.stat().st_mtime_ns
    except OSError:
        mtime = 0
    if _SUMMARY_CACHE_VALUE is not None and _SUMMARY_CACHE_MTIME == mtime:
        return dict(_SUMMARY_CACHE_VALUE)

    counts = {
        'incidents': set(), 'blocks': 0, 'block_failures': 0,
        'ignores': 0, 'ignore_failures': 0, 'events': 0,
        'telegram_sent': 0, 'telegram_failed': 0, 'block_extended': 0,
        'anomalies': 0,
    }
    per_case: dict[str, dict[str, float]] = {}
    try:
        with EVENTS_FILE.open('r', encoding='utf-8', errors='replace') as f:
            for line in f:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                counts['events'] += 1
                name = event.get('event_name')
                cid = event.get('case_id')
                ts_value = event.get('timestamp_unix')
                ts = float(ts_value) if ts_value is not None else None
                if name == 'DOS_CONFIRMED' and cid:
                    counts['incidents'].add(cid)
                elif name == 'AUTO_BLOCK' and event.get('result') == 'SUCCESS':
                    counts['blocks'] += 1
                elif name == 'AUTO_BLOCK_FAILED':
                    counts['block_failures'] += 1
                elif name == 'IGNORE_APPLIED':
                    counts['ignores'] += 1
                elif name == 'IGNORE_FAILED':
                    counts['ignore_failures'] += 1
                elif name == 'TELEGRAM_ALERT_SENT':
                    counts['telegram_sent'] += 1
                elif name == 'TELEGRAM_ALERT_FAILED':
                    counts['telegram_failed'] += 1
                elif name == 'BLOCK_EXTENDED':
                    counts['block_extended'] += 1
                elif name == 'ANOMALY_DETECTED':
                    counts['anomalies'] += 1
                if cid and ts is not None and name in {
                    'ANOMALY_DETECTED', 'DOS_CONFIRMED', 'AUTO_BLOCK', 'RECOVERY_COMPLETE'
                }:
                    slot = per_case.setdefault(cid, {})
                    slot.setdefault(name, ts)
    except OSError:
        pass

    detection = []
    blocking = []
    recovery = []
    for slot in per_case.values():
        a, c, b, r = (slot.get(n) for n in (
            'ANOMALY_DETECTED', 'DOS_CONFIRMED', 'AUTO_BLOCK', 'RECOVERY_COMPLETE'
        ))
        if a is not None and c is not None and c >= a:
            detection.append(c - a)
        if c is not None and b is not None and b >= c:
            blocking.append(b - c)
        if c is not None and r is not None and r >= c:
            recovery.append(r - c)

    def avg(values: list[float]) -> float | None:
        return round(sum(values) / len(values), 3) if values else None

    blocks = int(counts['blocks'])
    failures = int(counts['block_failures'])
    attempts = blocks + failures
    result = {
        'total_attack_incidents': len(counts['incidents']),
        'auto_block_success': blocks,
        'auto_block_failed': failures,
        'ignore_applied': int(counts['ignores']),
        'ignore_failed': int(counts['ignore_failures']),
        'block_success_rate_percent': round(blocks / attempts * 100, 2) if attempts else None,
        'mttd_seconds': avg(detection),
        'mttb_seconds': avg(blocking),
        'mttr_seconds': avg(recovery),
        'telegram_alert_sent': int(counts['telegram_sent']),
        'telegram_alert_failed': int(counts['telegram_failed']),
        'block_extended': int(counts['block_extended']),
        'anomalies_detected': int(counts['anomalies']),
        'events_scanned': int(counts['events']),
        'scope': 'all_persisted_events_since_observability_install',
    }
    _SUMMARY_CACHE_MTIME = mtime
    _SUMMARY_CACHE_VALUE = result
    return dict(result)


def _nft_set_snapshot(table: str, set_name: str, attacker_ip: str) -> dict[str, Any]:
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', '/usr/sbin/nft', 'list', 'set', 'inet', table, set_name],
            capture_output=True, text=True, timeout=3, check=False,
        )
    except Exception as exc:
        return {'status': 'UNKNOWN', 'error': str(exc), 'ips': []}
    if result.returncode != 0:
        return {'status': 'UNKNOWN', 'error': result.stderr.strip() or 'nft command failed', 'ips': []}
    text = result.stdout
    ips = IP_RE.findall(text)
    ips = list(dict.fromkeys(ips))
    active = attacker_ip in ips
    remaining = None
    if active:
        # nft list set emits "IP expires 42s" for timeout elements.
        segment = text[text.find(attacker_ip):text.find(attacker_ip) + 120]
        match = EXPIRES_RE.search(segment)
        if match:
            amount = float(match.group(1))
            unit = match.group(2).lower()
            multiplier = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}[unit]
            remaining = max(0, round(amount * multiplier))
    return {
        'status': 'BLOCKED' if active and set_name == 'blocked_attackers' else ('ACTIVE' if active else 'NOT_ACTIVE'),
        'ips': ips, 'attacker_present': active,
        'remaining_seconds': remaining,
        'checked_at': datetime.now().astimezone().isoformat(timespec='milliseconds'),
        'table': table, 'set': set_name,
    }


def firewall_snapshot(
    attacker_ip: str = '10.200.0.2', target_ip: str = '192.168.1.76',
    table: str = 'ids_ips_auto', block_set: str = 'blocked_attackers',
    cooldown_set: str = 'cooldown_guard',
) -> dict[str, Any]:
    block = _nft_set_snapshot(table, block_set, attacker_ip)
    cooldown = _nft_set_snapshot(table, cooldown_set, attacker_ip)
    events = read_events(limit=1000)
    history = [e for e in events if e.get('event_name') in {
        'AUTO_BLOCK', 'AUTO_BLOCK_FAILED', 'BLOCK_EXPIRED',
        'UNBLOCK_APPLIED', 'BLOCK_NO_LONGER_ACTIVE', 'IGNORE_REQUEST',
        'IGNORE_APPLIED', 'IGNORE_FAILED', 'BLOCK_EXTENDED',
    }]
    return {
        'firewall': 'nftables', 'attacker_ip': attacker_ip,
        'target_ip': target_ip, 'block': block,
        'cooldown': cooldown, 'history': history[-100:],
    }


def save_manager_health_report(payload: dict[str, Any], source_ip: str) -> None:
    allowed = {'wazuh_manager_status', 'wazuh_indexer_status', 'filebeat_status', 'last_wazuh_alert_epoch'}
    report = {k: payload.get(k) for k in allowed}
    for key in ('wazuh_manager_status', 'wazuh_indexer_status', 'filebeat_status'):
        value = str(report.get(key) or 'UNKNOWN').upper()
        if value not in {'ACTIVE', 'INACTIVE', 'FAILED', 'UNKNOWN'}:
            value = 'UNKNOWN'
        report[key] = value
    alert_epoch = report.get('last_wazuh_alert_epoch')
    try:
        report['last_wazuh_alert_epoch'] = float(alert_epoch) if alert_epoch is not None else None
    except (TypeError, ValueError):
        report['last_wazuh_alert_epoch'] = None
    report.update({
        'received_at': datetime.now().astimezone().isoformat(timespec='milliseconds'),
        'received_unix': time.time(),
        'source_ip': source_ip,
    })
    _ensure_dirs()
    fd, temp_path = tempfile.mkstemp(prefix='manager-health.', suffix='.tmp', dir=str(STATE_DIR))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp_path, 0o664)
        os.replace(temp_path, MANAGER_HEALTH_FILE)
    finally:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass


def health_snapshot() -> dict[str, Any]:
    state = _read_state()
    agent_state_path = Path('/var/ossec/var/run/wazuh-agentd.state')
    agent_status = 'UNKNOWN'
    try:
        for line in agent_state_path.read_text(encoding='utf-8', errors='replace').splitlines():
            if line.strip().startswith('status='):
                agent_status = line.split('=', 1)[1].strip().strip("'\"").upper()
                break
    except OSError:
        pass
    last_age = None
    if state.get('last_telemetry_unix'):
        last_age = max(0, round(time.time() - float(state['last_telemetry_unix']), 2))
    ids_log_age = None
    try:
        ids_log_age = max(0, round(time.time() - Path('/var/log/ids_alerts.log').stat().st_mtime, 2))
    except OSError:
        pass
    manager = {}
    try:
        manager = json.loads(MANAGER_HEALTH_FILE.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError):
        pass
    manager_age = None
    if manager.get('received_unix') is not None:
        manager_age = max(0.0, round(time.time() - float(manager['received_unix']), 2))
    fresh = manager_age is not None and manager_age <= 30
    alert_age = None
    if manager.get('last_wazuh_alert_epoch') is not None:
        alert_age = max(0.0, round(time.time() - float(manager['last_wazuh_alert_epoch']), 2))
    return {
        'last_telemetry_at': state.get('last_telemetry_at'),
        'last_telemetry_age_seconds': last_age,
        'last_ids_log_age_seconds': ids_log_age,
        'last_wazuh_alert_age_seconds': alert_age,
        'wazuh_agent_connection': agent_status,
        'wazuh_manager_status': manager.get('wazuh_manager_status', 'NOT_MEASURED') if fresh else ('STALE' if manager_age is not None else 'NOT_MEASURED'),
        'wazuh_indexer_status': manager.get('wazuh_indexer_status', 'NOT_MEASURED') if fresh else ('STALE' if manager_age is not None else 'NOT_MEASURED'),
        'filebeat_status': manager.get('filebeat_status', 'NOT_MEASURED') if fresh else ('STALE' if manager_age is not None else 'NOT_MEASURED'),
        'manager_report_age_seconds': manager_age,
        'manager_report_received_at': manager.get('received_at'),
        'manager_report_source_ip': manager.get('source_ip'),
        'note': 'Manager, Indexer and Filebeat are reported by the Manager-side systemd timer; reports older than 30 seconds are STALE.',
    }


def record_external_log(source: str, message: str) -> None:
    """Translate known Active Response / Telegram controller log lines to JSON events."""
    case_match = CASE_RE.search(message)
    ip_match = IP_KV_RE.search(message)
    action_match = ACTION_RE.search(message)
    msg_match = MESSAGE_RE.search(message)
    case_id = case_match.group(1) if case_match else None
    src_ip = ip_match.group(1) if ip_match else None
    event_name = None
    extra: dict[str, Any] = {'source': source}

    if 'ALERT_SENT' in message:
        event_name = 'TELEGRAM_ALERT_SENT'
        if msg_match:
            extra['telegram_message_id'] = msg_match.group(1)
    elif 'TELEGRAM_FAILED' in message or 'TELEGRAM_ERROR' in message:
        event_name = 'TELEGRAM_ALERT_FAILED'
        extra['detail'] = message[:400]
    elif 'IGNORE_REQUEST' in message:
        event_name = 'IGNORE_REQUEST'
    elif 'IGNORE_API_FAILED' in message:
        event_name = 'IGNORE_FAILED'
        extra['detail'] = message[:400]
    elif 'IGNORE_APPLIED' in message:
        event_name = 'IGNORE_APPLIED'
        if action_match:
            extra['ignore_action'] = action_match.group(1)
    elif 'EXPIRED_NO_ACTION' in message:
        event_name = 'EXPIRED_NO_ACTION'
        extra['decision'] = 'no operator callback was recorded before decision window expired'
        extra['does_not_prove_firewall_state'] = True
    elif 'BLOCK_DISABLED' in message:
        event_name = 'BLOCK_DISABLED'
        extra['note'] = 'Telegram BLOCK action is intentionally disabled; no firewall change was made.'
    elif 'GET_UPDATES_ERROR' in message:
        # Error polling bisa ribuan per hari saat internet putus; catat
        # paling sering sekali per menit beserta jumlah yang dilewati.
        global _POLL_ERROR_LAST, _POLL_ERROR_SUPPRESSED
        now = time.time()
        if now - _POLL_ERROR_LAST < POLL_ERROR_MIN_INTERVAL:
            _POLL_ERROR_SUPPRESSED += 1
            return
        event_name = 'TELEGRAM_POLL_ERROR'
        extra['detail'] = message[:400]
        extra['suppressed_since_last'] = _POLL_ERROR_SUPPRESSED
        _POLL_ERROR_LAST = now
        _POLL_ERROR_SUPPRESSED = 0
    elif 'ALERT_SENT' not in message and 'AR_PROCESS_STARTED' not in message and 'IGNORE' in message:
        # Avoid recording arbitrary debug chatter as an action.
        return
    else:
        return

    emit_event(event_name, case_id, src_ip=src_ip, **extra)
