#!/usr/bin/env python3
"""
CCSDS Packet Sniffer & Dissector for NOS3
==========================================

A Wireshark-style capture and dissection tool for CCSDS Space Packet Protocol
traffic flowing through the NOS3 simulation environment.  Listens simultaneously
on the command-ingest port (UDP 5010) and the telemetry-output port (UDP 5011),
fully decodes every packet field, displays a live terminal view, and writes
structured JSONL capture files that feed directly into the replay and MitM
attack modes of ``telecommand-injection.py``.

Protocol Coverage
-----------------
CCSDS Space Packet Protocol (CCSDS 133.0-B-2):
  Primary Header (6 bytes):
    [15:13] Version Number   – 3 bits, always 0 for version 1
    [12]    Packet Type      – 0 = telemetry (source), 1 = telecommand
    [11]    Sec Hdr Flag     – 1 = secondary header present
    [10:0]  APID             – 11-bit Application Process Identifier
    [31:30] Sequence Flags   – 11 = standalone; 01 = first; 10 = last; 00 = middle
    [29:16] Sequence Count   – 14-bit packet counter (per APID)
    [47:32] Data Length      – number of octets after primary header − 1

  Secondary Header (cFS command convention, 2 bytes):
    [7:0]   Function Code    – 7-bit command function code (MSB must be 0)
    [15:8]  Checksum         – XOR of all bytes including primary header

  Telemetry Secondary Header (CCSDS time code, 6 bytes):
    [47:0]  CCSDS Epoch time (2-byte coarse + 4-byte fine, or custom)

Capture File Format (.jsonl)
-----------------------------
Each line is a JSON object::

    {
      "seq":         1,
      "ts":          "2026-07-22T21:00:00.000000Z",
      "interface":   "cmd",        // "cmd" | "tlm"
      "src":         "127.0.0.1:59123",
      "dst":         "127.0.0.1:5010",
      "raw_hex":     "18 80 C0 00 00 01 00 7E",
      "size_bytes":  8,
      "version":     0,
      "pkt_type":    "CMD",
      "sec_hdr":     true,
      "apid":        0x1880,
      "apid_hex":    "0x1880",
      "seq_flags":   "STANDALONE",
      "seq_count":   0,
      "data_length": 1,
      "function_code": 0,
      "checksum_expected": 126,
      "checksum_actual":   126,
      "checksum_valid":    true,
      "payload_hex": "",
      "anomalies":   []
    }

Usage
-----
    # Live capture on both ports (requires NOS3 running OR use --self-test)
    python3 ccsds-sniffer.py --duration 30

    # Passive capture with filter
    python3 ccsds-sniffer.py --duration 60 --filter-apid 0x1880

    # Print stats from a previous capture file
    python3 ccsds-sniffer.py --stats --capture-file capture_20260722.jsonl

    # Self-test mode: generates synthetic CCSDS traffic internally (no NOS3 needed)
    python3 ccsds-sniffer.py --self-test --duration 10

    # Quiet mode: write capture only, no terminal output
    python3 ccsds-sniffer.py --duration 30 --quiet

    # Count-limited capture
    python3 ccsds-sniffer.py --count 100

Author : Shrivatsa Deshpande
Project: MSc Cyber Security – Cybersecurity Assessment of Small Satellites
"""

from __future__ import annotations

import argparse
import hashlib
import hmac as hmac_lib
import json
import logging
import os
import queue
import random
import socket
import struct
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# Python 3.9+ required
if sys.version_info < (3, 9):
    raise RuntimeError("Python 3.9 or later is required.")

# ---------------------------------------------------------------------------
# Colour codes (disabled if not a TTY)
# ---------------------------------------------------------------------------

_COLOUR = sys.stdout.isatty()

def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOUR else text

RED     = lambda t: _c("31", t)
GREEN   = lambda t: _c("32", t)
YELLOW  = lambda t: _c("33", t)
CYAN    = lambda t: _c("36", t)
BOLD    = lambda t: _c("1",  t)
DIM     = lambda t: _c("2",  t)
MAGENTA = lambda t: _c("35", t)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_CMD_HOST   = "127.0.0.1"
DEFAULT_CMD_PORT   = 5010    # cFS CI_LAB command ingest
DEFAULT_TLM_PORT   = 5011    # COSMOS telemetry output
DEFAULT_LOG_DIR    = "../logs"

# CCSDS sequence flag names
SEQ_FLAG_NAMES = {0b00: "MIDDLE", 0b01: "FIRST", 0b10: "LAST", 0b11: "STANDALONE"}

# Known cFS APID names (from NOS3 default config)
KNOWN_APIDS: dict[int, str] = {
    0x0800: "CFDP_HK_TLM",
    0x0801: "CFDP_ENGINE_TLM",
    0x0803: "CFDP_TRANS_TLM",
    0x0808: "CI_LAB_HK_TLM",
    0x0880: "TO_LAB_HK_TLM",
    0x0881: "TO_LAB_DATA_TYPES",
    0x1880: "CI_LAB_CMD (noop/reset)",
    0x1881: "CI_LAB_RESET_CTRS",
    0x1806: "CFE_ES_RESET",
    0x1882: "MODE_CHANGE",
    0x1890: "TO_ENABLE_OUTPUT",
    0x1891: "TO_DISABLE_OUTPUT",
}

# Known cFS function codes
KNOWN_FCS: dict[int, str] = {
    0: "NOOP",
    1: "RESET_CTRS",
    2: "PROCESSOR_RESET",
    3: "MODE_CHANGE",
    4: "ENABLE_OUTPUT",
    5: "DISABLE_OUTPUT",
    6: "ENABLE_OUTPUT_ALT",
    7: "SAFE_MODE",
}

# Severity colours for anomalies
ANOMALY_COLOUR = {
    "checksum_mismatch":    RED,
    "seq_gap":              YELLOW,
    "seq_rollback":         RED,
    "unknown_apid":         YELLOW,
    "illegal_version":      RED,
    "illegal_fc_msb":       RED,
    "zero_data_length":     YELLOW,
    "oversized_payload":    YELLOW,
    "replay_candidate":     MAGENTA,
}

LOG_FMT  = "%(asctime)s | %(levelname)-8s | %(message)s"
LOG_DATE = "%Y-%m-%dT%H:%M:%S"


# ---------------------------------------------------------------------------
# CCSDS Dissector
# ---------------------------------------------------------------------------

@dataclass
class CCSPSPacket:
    """Fully dissected CCSDS Space Packet."""

    # Capture metadata
    seq:        int = 0
    ts:         str = ""
    interface:  str = "cmd"   # "cmd" | "tlm"
    src:        str = ""
    dst:        str = ""
    raw_hex:    str = ""
    size_bytes: int = 0

    # Primary header
    version:    int  = 0
    pkt_type:   str  = "CMD"      # "CMD" | "TLM"
    sec_hdr:    bool = True
    apid:       int  = 0
    apid_hex:   str  = "0x0000"
    apid_name:  str  = "unknown"
    seq_flags:  str  = "STANDALONE"
    seq_count:  int  = 0
    data_length: int = 0

    # Secondary header (command)
    function_code:      int  = 0
    fc_name:            str  = "unknown"
    checksum_expected:  int  = 0
    checksum_actual:    int  = 0
    checksum_valid:     bool = True

    # Secondary header (telemetry time code, if present)
    tlm_time_raw:   str = ""

    # Payload
    payload_hex: str = ""
    payload_len: int = 0

    # Analysis
    anomalies: list[str] = field(default_factory=list)
    severity:  str = "ok"   # "ok" | "warn" | "error"

    def to_dict(self) -> dict:
        return asdict(self)


class CCSPSDissector:
    """Dissects raw UDP payloads into structured CCSPSPacket objects."""

    # Minimum valid CCSDS packet size: 6-byte primary header + 2-byte sec hdr = 8 bytes
    MIN_SIZE = 6

    def __init__(self, known_apids: Optional[dict] = None):
        self._known_apids = known_apids or KNOWN_APIDS
        self._seq_tracking: dict[int, int] = {}   # APID → last seen seq_count
        self._seen_packets: set[str] = set()       # raw_hex fingerprints for replay detection

    def dissect(self, raw: bytes, interface: str, src: str, dst: str,
                seq: int) -> CCSPSPacket:
        """Parse raw bytes into a CCSPSPacket. Always returns a packet
        even if the data is too short or malformed (anomalies are recorded)."""

        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        raw_hex = " ".join(f"{b:02X}" for b in raw)

        pkt = CCSPSPacket(
            seq=seq, ts=ts, interface=interface,
            src=src, dst=dst,
            raw_hex=raw_hex, size_bytes=len(raw),
        )

        if len(raw) < self.MIN_SIZE:
            pkt.anomalies.append(f"too_short ({len(raw)} < {self.MIN_SIZE} bytes)")
            pkt.severity = "error"
            return pkt

        # ---- Primary Header ----
        word0, word1, word2 = struct.unpack_from(">HHH", raw, 0)

        pkt.version    = (word0 >> 13) & 0x07
        pkt.pkt_type   = "CMD" if (word0 >> 12) & 0x01 else "TLM"
        pkt.sec_hdr    = bool((word0 >> 11) & 0x01)
        pkt.apid       = word0 & 0x07FF
        pkt.apid_hex   = f"0x{pkt.apid:04X}"
        pkt.apid_name  = self._known_apids.get(pkt.apid, "unknown")
        pkt.seq_flags  = SEQ_FLAG_NAMES.get((word1 >> 14) & 0x03, "?")
        pkt.seq_count  = word1 & 0x3FFF
        pkt.data_length = word2

        # ---- Primary header anomalies ----
        if pkt.version != 0:
            pkt.anomalies.append(f"illegal_version ({pkt.version})")
        if pkt.apid not in self._known_apids:
            pkt.anomalies.append(f"unknown_apid ({pkt.apid_hex})")
        if pkt.data_length == 0:
            pkt.anomalies.append("zero_data_length")
        if pkt.data_length > 1018:   # max CCSDS data field = 65536-6, but NOS3 is bounded
            pkt.anomalies.append(f"oversized_payload ({pkt.data_length})")

        # ---- Sequence continuity tracking ----
        if pkt.apid in self._seq_tracking:
            last = self._seq_tracking[pkt.apid]
            expected = (last + 1) & 0x3FFF
            if pkt.seq_count != expected:
                gap = (pkt.seq_count - last) & 0x3FFF
                if gap > 1:
                    pkt.anomalies.append(f"seq_gap (expected {expected}, got {pkt.seq_count}, gap={gap})")
                elif gap == 0:
                    pkt.anomalies.append(f"seq_rollback (duplicate or rollback from {last})")
        self._seq_tracking[pkt.apid] = pkt.seq_count

        # ---- Secondary header ----
        if pkt.sec_hdr and len(raw) >= 8:
            if pkt.pkt_type == "CMD":
                fc_byte = raw[6]
                cs_byte = raw[7]
                pkt.function_code = fc_byte & 0x7F
                pkt.fc_name = KNOWN_FCS.get(pkt.function_code, f"fc_{pkt.function_code}")
                pkt.checksum_actual = cs_byte

                # Illegal FC MSB check (bit 7 must be 0 in cFS)
                if fc_byte & 0x80:
                    pkt.anomalies.append(f"illegal_fc_msb (fc_byte=0x{fc_byte:02X})")

                # XOR checksum over all bytes including primary hdr
                # cFS convention: XOR all bytes except checksum byte itself, starting from 0xFF
                expected_cs = 0xFF
                for i, b in enumerate(raw):
                    if i == 7:  # skip the checksum byte itself
                        continue
                    expected_cs ^= b
                pkt.checksum_expected = expected_cs
                pkt.checksum_valid = (expected_cs == cs_byte)
                if not pkt.checksum_valid:
                    pkt.anomalies.append(
                        f"checksum_mismatch (expected 0x{expected_cs:02X}, got 0x{cs_byte:02X})"
                    )

                pkt.payload_hex = " ".join(f"{b:02X}" for b in raw[8:]) if len(raw) > 8 else ""
                pkt.payload_len = len(raw) - 8

            else:
                # TLM secondary header: typically 6 bytes of CCSDS time code
                if len(raw) >= 12:
                    pkt.tlm_time_raw = " ".join(f"{b:02X}" for b in raw[6:12])
                    pkt.payload_hex  = " ".join(f"{b:02X}" for b in raw[12:]) if len(raw) > 12 else ""
                    pkt.payload_len  = len(raw) - 12
                else:
                    pkt.payload_hex = " ".join(f"{b:02X}" for b in raw[6:])
                    pkt.payload_len = len(raw) - 6

        # ---- Replay detection ----
        fingerprint = raw_hex
        if fingerprint in self._seen_packets:
            pkt.anomalies.append("replay_candidate (identical packet seen before)")
        else:
            self._seen_packets.add(fingerprint)
            # Keep memory bounded
            if len(self._seen_packets) > 50_000:
                self._seen_packets.clear()

        # ---- Overall severity ----
        if any(a.startswith(("checksum_mismatch", "illegal_version", "illegal_fc_msb",
                               "seq_rollback", "replay_candidate"))
               for a in pkt.anomalies):
            pkt.severity = "error"
        elif pkt.anomalies:
            pkt.severity = "warn"

        return pkt


# ---------------------------------------------------------------------------
# Statistics Tracker
# ---------------------------------------------------------------------------

class CaptureStatistics:
    """Tracks per-APID statistics across captured packets."""

    def __init__(self):
        self._lock = threading.Lock()
        self.total_packets: int = 0
        self.total_bytes:   int = 0
        self.by_apid:       dict[int, dict] = {}
        self.anomaly_count: int = 0
        self.start_time:    float = time.monotonic()

    def record(self, pkt: CCSPSPacket) -> None:
        with self._lock:
            self.total_packets += 1
            self.total_bytes   += pkt.size_bytes
            if pkt.anomalies:
                self.anomaly_count += 1

            if pkt.apid not in self.by_apid:
                self.by_apid[pkt.apid] = {
                    "apid_hex":  pkt.apid_hex,
                    "name":      pkt.apid_name,
                    "pkt_type":  pkt.pkt_type,
                    "count":     0,
                    "bytes":     0,
                    "anomalies": 0,
                    "seq_min":   pkt.seq_count,
                    "seq_max":   pkt.seq_count,
                    "first_ts":  pkt.ts,
                    "last_ts":   pkt.ts,
                }
            a = self.by_apid[pkt.apid]
            a["count"]   += 1
            a["bytes"]   += pkt.size_bytes
            if pkt.anomalies:
                a["anomalies"] += 1
            a["seq_min"] = min(a["seq_min"], pkt.seq_count)
            a["seq_max"] = max(a["seq_max"], pkt.seq_count)
            a["last_ts"] = pkt.ts

    def elapsed(self) -> float:
        return time.monotonic() - self.start_time

    def pps(self) -> float:
        elapsed = max(self.elapsed(), 0.001)
        return self.total_packets / elapsed

    def summary(self) -> dict:
        with self._lock:
            return {
                "total_packets": self.total_packets,
                "total_bytes":   self.total_bytes,
                "elapsed_s":     round(self.elapsed(), 2),
                "avg_pps":       round(self.pps(), 2),
                "anomalies":     self.anomaly_count,
                "unique_apids":  len(self.by_apid),
                "by_apid":       dict(self.by_apid),
            }

    def print_summary(self) -> None:
        s = self.summary()
        print("\n" + BOLD("=" * 72))
        print(BOLD("CCSDS CAPTURE STATISTICS"))
        print(BOLD("=" * 72))
        print(f"  {'Total packets':<28} {s['total_packets']}")
        print(f"  {'Total bytes':<28} {s['total_bytes']}")
        print(f"  {'Duration':<28} {s['elapsed_s']:.1f}s")
        print(f"  {'Average rate':<28} {s['avg_pps']:.1f} pps")
        print(f"  {'Packets with anomalies':<28} {YELLOW(str(s['anomalies']))}")
        print(f"  {'Unique APIDs seen':<28} {s['unique_apids']}")
        print()
        print(BOLD(f"  {'APID':<10} {'Name':<28} {'Type':<5} {'Count':>7} {'Bytes':>9} {'Anom':>5} {'SeqRange'}"))
        print("  " + "-" * 70)
        for apid, a in sorted(s["by_apid"].items()):
            colour = CYAN if a["pkt_type"] == "CMD" else GREEN
            anom_str = RED(str(a["anomalies"])) if a["anomalies"] else "0"
            seq_range = f"{a['seq_min']}–{a['seq_max']}"
            print(f"  {colour(a['apid_hex']):<10} {a['name']:<28} "
                  f"{a['pkt_type']:<5} {a['count']:>7} {a['bytes']:>9} "
                  f"{anom_str:>5} {seq_range}")
        print(BOLD("=" * 72) + "\n")


# ---------------------------------------------------------------------------
# Capture File Writer
# ---------------------------------------------------------------------------

class CaptureWriter:
    """Writes CCSDS packet captures to a JSONL file."""

    def __init__(self, log_dir: Path, run_id: str):
        log_dir.mkdir(parents=True, exist_ok=True)
        self.path = log_dir / f"ccsds_capture_{run_id}.jsonl"
        self._fh = open(self.path, "w", encoding="utf-8")
        logging.info("Capture file: %s", self.path)

    def write(self, pkt: CCSPSPacket) -> None:
        self._fh.write(json.dumps(pkt.to_dict()) + "\n")
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()
        logging.info("Capture saved to %s", self.path)


# ---------------------------------------------------------------------------
# Live Display
# ---------------------------------------------------------------------------

class LiveDisplay:
    """Renders decoded packets to the terminal in real-time."""

    # Header printed once at startup
    HEADER = (
        f"  {'#':>5}  {'Time':>12}  {'IF':<5}  {'APID':>6}  {'Name':<24}  "
        f"{'T':>3}  {'SEQ':>5}  {'FC':<14}  {'CS':>3}  Anomalies"
    )
    SEP    = "  " + "-" * 95

    def __init__(self, quiet: bool = False):
        self.quiet = quiet
        self._lock = threading.Lock()
        if not quiet:
            print(BOLD(self.HEADER))
            print(self.SEP)

    def show(self, pkt: CCSPSPacket) -> None:
        if self.quiet:
            return
        with self._lock:
            ts = pkt.ts[11:23]  # HH:MM:SS.µµµ

            # APID + name colouring
            name_str = pkt.apid_name[:22]
            if pkt.pkt_type == "CMD":
                apid_str = CYAN(pkt.apid_hex)
                type_str = CYAN("CMD")
            else:
                apid_str = GREEN(pkt.apid_hex)
                type_str = GREEN("TLM")

            # Function code (CMD only)
            fc_str = f"{pkt.fc_name[:12]}" if pkt.pkt_type == "CMD" else DIM("  —  tlm  ")

            # Checksum
            if pkt.pkt_type == "CMD":
                cs_str = GREEN("OK") if pkt.checksum_valid else RED("BAD")
            else:
                cs_str = DIM(" — ")

            # Anomalies
            if pkt.anomalies:
                anom_colour = RED if pkt.severity == "error" else YELLOW
                anom_str = anom_colour("; ".join(pkt.anomalies)[:55])
            else:
                anom_str = DIM("none")

            seq_str = str(pkt.seq_count)
            iface_str = CYAN("CMD") if pkt.interface == "cmd" else GREEN("TLM")

            print(
                f"  {pkt.seq:>5}  {ts:>12}  {iface_str:<5}  {apid_str:>6}  "
                f"{name_str:<24}  {type_str:>3}  {seq_str:>5}  {fc_str:<14}  "
                f"{cs_str:>3}  {anom_str}"
            )


# ---------------------------------------------------------------------------
# UDP Listener Thread
# ---------------------------------------------------------------------------

class ListenerThread(threading.Thread):
    """Binds to a UDP port and pushes received datagrams into a queue."""

    def __init__(self, host: str, port: int, interface: str,
                 pkt_queue: "queue.Queue[tuple]",
                 stop_event: threading.Event,
                 filter_apid: Optional[int] = None):
        super().__init__(daemon=True, name=f"listener-{interface}")
        self.host       = host
        self.port       = port
        self.interface  = interface
        self.queue      = pkt_queue
        self.stop_event = stop_event
        self.filter_apid = filter_apid
        self._sock: Optional[socket.socket] = None

    def run(self) -> None:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except AttributeError:
                pass   # SO_REUSEPORT not available on all platforms
            self._sock.bind((self.host, self.port))
            self._sock.settimeout(0.5)
            logging.info("[%s] Listening on %s:%d", self.interface.upper(), self.host, self.port)
        except OSError as exc:
            logging.warning("[%s] Cannot bind to port %d: %s — port may already be in use by COSMOS",
                            self.interface.upper(), self.port, exc)
            logging.warning("[%s] Run with --self-test for offline testing", self.interface.upper())
            return

        while not self.stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(65535)
                if data:
                    self.queue.put((data, addr, self.interface))
            except socket.timeout:
                continue
            except OSError:
                break

        if self._sock:
            self._sock.close()


# ---------------------------------------------------------------------------
# Self-Test Traffic Generator
# ---------------------------------------------------------------------------

class SelfTestGenerator(threading.Thread):
    """
    Generates synthetic CCSDS command and telemetry packets for offline testing.
    Sends them to localhost on the configured ports so the sniffer processes them
    exactly as it would with live NOS3 traffic.
    """

    def __init__(self, cmd_port: int, tlm_port: int, stop_event: threading.Event,
                 interval: float = 0.5):
        super().__init__(daemon=True, name="self-test-gen")
        self.cmd_port   = cmd_port
        self.tlm_port   = tlm_port
        self.stop_event = stop_event
        self.interval   = interval
        self._seq_cmd = 0
        self._seq_tlm = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    @staticmethod
    def _xor_checksum(data: bytes) -> int:
        cs = 0xFF
        for b in data:
            cs ^= b
        return cs & 0xFF

    def _make_cmd(self, apid: int, fc: int, payload: bytes = b"") -> bytes:
        """Build a valid CCSDS command packet."""
        word0 = (0 << 13) | (1 << 12) | (1 << 11) | (apid & 0x07FF)
        word1 = (3 << 14) | (self._seq_cmd & 0x3FFF)
        word2 = 1 + len(payload)   # secondary header (2 bytes) − 1 + payload
        hdr   = struct.pack(">HHH", word0, word1, word2)
        sec   = struct.pack(">B", fc & 0x7F)
        cs    = self._xor_checksum(hdr + sec + payload)
        pkt   = hdr + sec + struct.pack(">B", cs) + payload
        self._seq_cmd = (self._seq_cmd + 1) & 0x3FFF
        return pkt

    def _make_tlm(self, apid: int, payload: bytes = b"\x00" * 8) -> bytes:
        """Build a valid CCSDS telemetry packet."""
        word0 = (0 << 13) | (0 << 12) | (1 << 11) | (apid & 0x07FF)
        word1 = (3 << 14) | (self._seq_tlm & 0x3FFF)
        word2 = 6 + len(payload) - 1   # 6-byte tlm sec-hdr + payload − 1
        hdr   = struct.pack(">HHH", word0, word1, word2)
        # Synthetic 6-byte time code: use current epoch seconds
        t = int(time.time())
        sec_hdr = struct.pack(">IH", t, 0)
        pkt = hdr + sec_hdr + payload
        self._seq_tlm = (self._seq_tlm + 1) & 0x3FFF
        return pkt

    def run(self) -> None:
        time.sleep(0.3)   # Give listener threads time to bind

        # Scenario pattern for realistic simulation
        cmd_apids = [0x1880, 0x1882, 0x1890, 0x1806, 0x1881]
        cmd_fcs   = [0, 3, 4, 2, 1]
        tlm_apids = [0x0808, 0x0880, 0x0800]

        step = 0
        while not self.stop_event.is_set():
            # Send a command packet
            apid = cmd_apids[step % len(cmd_apids)]
            fc   = cmd_fcs[step % len(cmd_fcs)]
            pkt  = self._make_cmd(apid, fc)

            # Occasionally inject anomalies for interesting capture output
            if step == 7:   # checksum corruption
                pkt = pkt[:-1] + bytes([pkt[-1] ^ 0xFF])
            elif step == 15:  # seq gap (skip 3 counts)
                self._seq_cmd = (self._seq_cmd + 3) & 0x3FFF
                pkt = self._make_cmd(apid, fc)
            elif step == 23:  # replay (send same pkt twice)
                self._sock.sendto(pkt, ("127.0.0.1", self.cmd_port))
                time.sleep(0.01)
            elif step == 30:  # unknown APID
                pkt = self._make_cmd(0x1FFF, 0)
            elif step == 35:  # illegal FC MSB
                bad_pkt = bytearray(self._make_cmd(apid, 0))
                bad_pkt[6] = 0x80 | (fc & 0x7F)
                # Recompute checksum to make it valid despite bad FC
                bad_pkt[7] = self._xor_checksum(bytes(bad_pkt[:7]))
                pkt = bytes(bad_pkt)

            self._sock.sendto(pkt, ("127.0.0.1", self.cmd_port))

            # Send a telemetry packet
            tapid = tlm_apids[step % len(tlm_apids)]
            tlm   = self._make_tlm(tapid)
            self._sock.sendto(tlm, ("127.0.0.1", self.tlm_port))

            step += 1
            time.sleep(self.interval)

        self._sock.close()


# ---------------------------------------------------------------------------
# Statistics Loader (for --stats mode)
# ---------------------------------------------------------------------------

def load_and_print_stats(capture_file: Path) -> None:
    """Load a JSONL capture file and print statistics."""
    stats = CaptureStatistics()
    dissector = CCSPSDissector()

    if not capture_file.exists():
        print(RED(f"Capture file not found: {capture_file}"))
        sys.exit(1)

    with open(capture_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("{\"_summary"):
                continue
            try:
                d = json.loads(line)
                # Reconstruct a CCSPSPacket from the dict
                pkt = CCSPSPacket(**{k: v for k, v in d.items()
                                     if k in CCSPSPacket.__dataclass_fields__})
                stats.record(pkt)
            except (json.JSONDecodeError, TypeError):
                continue

    stats.print_summary()


# ---------------------------------------------------------------------------
# Main Sniffer Engine
# ---------------------------------------------------------------------------

class CCSPSSniffer:
    """Orchestrates CCSDS packet capture from one or both NOS3 UDP ports."""

    def __init__(
        self,
        host:         str  = DEFAULT_CMD_HOST,
        cmd_port:     int  = DEFAULT_CMD_PORT,
        tlm_port:     int  = DEFAULT_TLM_PORT,
        log_dir:      Path = Path(DEFAULT_LOG_DIR),
        max_packets:  Optional[int] = None,
        duration_s:   Optional[float] = None,
        filter_apid:  Optional[int] = None,
        quiet:        bool = False,
        self_test:    bool = False,
        capture_cmd:  bool = True,
        capture_tlm:  bool = True,
        extra_apids:  Optional[dict] = None,
    ):
        self.host        = host
        self.cmd_port    = cmd_port
        self.tlm_port    = tlm_port
        self.log_dir     = log_dir
        self.max_packets = max_packets
        self.duration_s  = duration_s
        self.filter_apid = filter_apid
        self.quiet       = quiet
        self.self_test   = self_test
        self.capture_cmd = capture_cmd
        self.capture_tlm = capture_tlm

        merged_apids = dict(KNOWN_APIDS)
        if extra_apids:
            merged_apids.update(extra_apids)

        self._dissector  = CCSPSDissector(known_apids=merged_apids)
        self._stats      = CaptureStatistics()
        self._display    = LiveDisplay(quiet=quiet)
        self._queue: "queue.Queue[tuple]" = queue.Queue(maxsize=10_000)
        self._stop       = threading.Event()
        self._pkt_seq    = 0

        run_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        self._writer     = CaptureWriter(log_dir, run_id)

    # ---- helpers ----

    def _process_loop(self) -> None:
        """Main packet processing loop — runs in the calling thread."""
        t_start = time.monotonic()

        while not self._stop.is_set():
            # Check termination conditions
            if self.duration_s and (time.monotonic() - t_start) >= self.duration_s:
                break
            if self.max_packets and self._pkt_seq >= self.max_packets:
                break

            try:
                raw, addr, interface = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue

            self._pkt_seq += 1
            src = f"{addr[0]}:{addr[1]}"
            dst_port = self.cmd_port if interface == "cmd" else self.tlm_port
            dst = f"{self.host}:{dst_port}"

            pkt = self._dissector.dissect(raw, interface, src, dst, self._pkt_seq)

            # APID filter
            if self.filter_apid is not None and pkt.apid != self.filter_apid:
                continue

            self._stats.record(pkt)
            self._writer.write(pkt)
            self._display.show(pkt)

        self._stop.set()

    # ---- public API ----

    def run(self) -> None:
        """Start capture — blocks until duration/count limit or KeyboardInterrupt."""
        logging.info("=" * 60)
        logging.info("CCSDS PACKET SNIFFER — NOS3")
        logging.info("CMD port : %s:%d", self.host, self.cmd_port)
        logging.info("TLM port : %s:%d", self.host, self.tlm_port)
        logging.info("Duration : %s", f"{self.duration_s}s" if self.duration_s else "unlimited")
        logging.info("Max pkts : %s", str(self.max_packets) if self.max_packets else "unlimited")
        logging.info("Filter   : %s", f"APID {self.filter_apid:#06x}" if self.filter_apid else "none")
        logging.info("Self-test: %s", self.self_test)
        logging.info("=" * 60)

        # Start listener threads
        listeners = []
        if self.capture_cmd:
            t = ListenerThread(self.host, self.cmd_port, "cmd",
                               self._queue, self._stop, self.filter_apid)
            t.start()
            listeners.append(t)
        if self.capture_tlm:
            t = ListenerThread(self.host, self.tlm_port, "tlm",
                               self._queue, self._stop, self.filter_apid)
            t.start()
            listeners.append(t)

        # Start synthetic traffic generator in self-test mode
        if self.self_test:
            gen = SelfTestGenerator(self.cmd_port, self.tlm_port, self._stop, interval=0.3)
            gen.start()

        try:
            self._process_loop()
        except KeyboardInterrupt:
            logging.info("Capture interrupted by user")
        finally:
            self._stop.set()
            for t in listeners:
                t.join(timeout=2.0)
            self._writer.close()
            self._stats.print_summary()

            # Write summary to capture file
            summary = self._stats.summary()
            summary["capture_file"] = str(self._writer.path)
            logging.info("Capture complete: %d packets", self._pkt_seq)

        return self._writer.path


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="CCSDS Packet Sniffer & Dissector — NOS3",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    # Mode
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true",
                       help="Generate synthetic CCSDS traffic internally (no NOS3 needed)")
    mode.add_argument("--stats", action="store_true",
                       help="Print statistics from an existing capture file and exit")

    # Capture limits
    p.add_argument("--duration", type=float, default=None,
                    help="Capture duration in seconds")
    p.add_argument("--count", type=int, default=None,
                    help="Stop after capturing N packets")

    # Filtering
    p.add_argument("--filter-apid", type=lambda x: int(x, 0), default=None,
                    help="Only capture/display packets with this APID (hex or int)")
    p.add_argument("--cmd-only", action="store_true",
                    help="Only listen on command port (5010)")
    p.add_argument("--tlm-only", action="store_true",
                    help="Only listen on telemetry port (5011)")

    # Network
    p.add_argument("--host", type=str, default=DEFAULT_CMD_HOST,
                    help="Bind host (default: 127.0.0.1)")
    p.add_argument("--cmd-port", type=int, default=DEFAULT_CMD_PORT,
                    help="Command ingest UDP port (default: 5010)")
    p.add_argument("--tlm-port", type=int, default=DEFAULT_TLM_PORT,
                    help="Telemetry UDP port (default: 5011)")

    # Output
    p.add_argument("--log-dir", type=str, default=DEFAULT_LOG_DIR,
                    help="Directory for capture files")
    p.add_argument("--capture-file", type=str, default=None,
                    help="Path to existing capture file (for --stats mode)")
    p.add_argument("--quiet", action="store_true",
                    help="Suppress live display; only write capture file")
    p.add_argument("-v", "--verbose", action="store_true",
                    help="Enable debug logging")

    return p.parse_args()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    args = parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format=LOG_FMT,
        datefmt=LOG_DATE,
    )

    # --stats mode: read an existing capture and print statistics
    if args.stats:
        cap_path = Path(args.capture_file) if args.capture_file else None
        if cap_path is None:
            # Find the most recent capture file in log_dir
            log_dir = Path(args.log_dir)
            candidates = sorted(log_dir.glob("ccsds_capture_*.jsonl"), reverse=True)
            if not candidates:
                print(RED("No capture files found. Run without --stats to capture first."))
                sys.exit(1)
            cap_path = candidates[0]
            logging.info("Loading most recent capture: %s", cap_path)
        load_and_print_stats(cap_path)
        return

    # Determine which ports to capture
    capture_cmd = not args.tlm_only
    capture_tlm = not args.cmd_only

    sniffer = CCSPSSniffer(
        host=args.host,
        cmd_port=args.cmd_port,
        tlm_port=args.tlm_port,
        log_dir=Path(args.log_dir),
        max_packets=args.count,
        duration_s=args.duration,
        filter_apid=args.filter_apid,
        quiet=args.quiet,
        self_test=args.self_test,
        capture_cmd=capture_cmd,
        capture_tlm=capture_tlm,
    )

    sniffer.run()


if __name__ == "__main__":
    main()
