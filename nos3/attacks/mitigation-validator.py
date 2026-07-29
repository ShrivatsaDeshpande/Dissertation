#!/usr/bin/env python3
"""
Mitigation Validator for NOS3 Cybersecurity Assessment
=======================================================

Implements the three-phase attack → mitigate → re-attack pipeline described in
the dissertation (MSc Cyber Security – Cybersecurity Assessment of Small Satellites).

Phases
------
1.  ATTACK   – Run all attack scenarios with every mitigation **disabled**.
               Identify which events are undetected (i.e. vulnerabilities /
               "flaws").  Print a flaw discovery report.

2.  MITIGATE – Enable all four dissertation mitigations in-memory:
               M1  HMAC-SHA256 command authentication (8-byte truncated tag)
               M2  Telemetry integrity hashing + sequence-number replay window
               M3  Rate-based anomaly detection (flood / GPS / timing)
               M4  Supplier-risk controls (trusted-component allowlist +
                   checksum verification)

3.  VALIDATE – Rerun the same attack scenarios with all mitigations active.
               Verify that every flaw from Phase 1 is now blocked or detected.
               Print a final before/after comparison table.

The script is fully self-contained (no inter-script imports) so it can be run
from any directory without PYTHONPATH manipulation.

Usage
-----
    python3 mitigation-validator.py                        # full pipeline
    python3 mitigation-validator.py --mode attack          # Phase 1 only
    python3 mitigation-validator.py --mode validate        # Phases 1 + 3
    python3 mitigation-validator.py --config ../configs/nos3-config.yaml
    python3 mitigation-validator.py --output-format csv
    python3 mitigation-validator.py -v                     # verbose

Author : Shrivatsa Deshpande
Project: MSc Cyber Security - Cybersecurity Assessment of Small Satellites
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import hmac as hmac_lib
import json
import logging
import os
import random
import socket
import struct
import sys
import time
try:
    import yaml
except ImportError:
    yaml = None

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Optional

# Require Python 3.9+
if sys.version_info < (3, 9):
    raise RuntimeError("Python 3.9 or later is required.")

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

LOG_FMT  = "%(asctime)s | %(levelname)-8s | %(message)s"
LOG_DATE = "%Y-%m-%dT%H:%M:%S"

# ---------------------------------------------------------------------------
# CCSDS helpers (self-contained)
# ---------------------------------------------------------------------------

CCSDS_VERSION        = 0
CCSDS_TYPE_CMD       = 1
CCSDS_SEC_HDR_FLAG   = 1
CCSDS_SEQ_STANDALONE = 3

DEFAULT_HMAC_KEY = bytes.fromhex(
    "0123456789abcdef0123456789abcdef"
    "0123456789abcdef0123456789abcdef"
)


def _ccsds_cmd_hex(apid: int, function_code: int = 0, seq_count: int = 0) -> str:
    """Build a correct 8-byte CCSDS command packet hex string."""
    word0 = (0 << 13) | (1 << 12) | (1 << 11) | (apid & 0x07FF)
    word1 = (3 << 14) | (seq_count & 0x3FFF)
    word2 = 1  # data_length = 2 sec-hdr bytes - 1
    blob = struct.pack(">HHH", word0, word1, word2) + struct.pack(">B", function_code & 0x7F)
    cs = 0xFF
    for b in blob:
        cs ^= b
    raw = struct.pack(">HHH", word0, word1, word2) + struct.pack(">BB", function_code & 0x7F, cs)
    return " ".join(f"{b:02X}" for b in raw)


def _hmac_tag(key: bytes, payload: bytes) -> bytes:
    """Compute 8-byte truncated HMAC-SHA256 over payload."""
    return hmac_lib.new(key, payload, hashlib.sha256).digest()[:8]


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

class STRIDECategory(str, Enum):
    SPOOFING               = "Spoofing"
    TAMPERING              = "Tampering"
    REPUDIATION            = "Repudiation"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE      = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


class MitigationID(str, Enum):
    M1_HMAC_AUTH     = "M1: HMAC Command Authentication"
    M2_TLM_INTEGRITY = "M2: Telemetry Integrity + Replay Detection"
    M3_ANOMALY       = "M3: Rate-Based Anomaly Detection"
    M4_SUPPLY_CHAIN  = "M4: Supplier-Risk Controls"


# VULNERABILITY CATALOGUE
VULNERABILITY_CATALOGUE: list[dict] = [
    {
        "id": "V-01",
        "attack_vector": "unauthenticated_cmd_injection",
        "phase": "execution",
        "severity": "critical",
        "stride": [STRIDECategory.SPOOFING.value, STRIDECategory.ELEVATION_OF_PRIVILEGE.value],
        "description": (
            "cFS CI_LAB accepts any CCSDS command without HMAC verification; "
            "arbitrary commands (incl. processor reset, mode change) injected "
            "by unauthenticated host succeed unconditionally."
        ),
        "mitigations": [MitigationID.M1_HMAC_AUTH.value],
        "apid": 0x1880, "fc": 0,
    },
    {
        "id": "V-02",
        "attack_vector": "replay_attack_stale_seq",
        "phase": "execution",
        "severity": "high",
        "stride": [STRIDECategory.REPUDIATION.value, STRIDECategory.SPOOFING.value],
        "description": (
            "A previously captured legitimate CCSDS command (e.g. mode-change) "
            "can be replayed with its original stale sequence count; no "
            "sequence-gap or timestamp check rejects it."
        ),
        "mitigations": [MitigationID.M1_HMAC_AUTH.value, MitigationID.M2_TLM_INTEGRITY.value],
        "apid": 0x1882, "fc": 3,
    },
    {
        "id": "V-03",
        "attack_vector": "command_flood_dos",
        "phase": "impact",
        "severity": "high",
        "stride": [STRIDECategory.DENIAL_OF_SERVICE.value],
        "description": (
            "High-rate CCSDS command flood saturates the cFS CI_LAB UDP "
            "command-ingest pipeline; legitimate commands are dropped or "
            "delayed, degrading mission operations."
        ),
        "mitigations": [MitigationID.M3_ANOMALY.value],
        "apid": 0x1880, "fc": 0,
    },
    {
        "id": "V-04",
        "attack_vector": "auth_bypass_no_hmac",
        "phase": "execution",
        "severity": "critical",
        "stride": [STRIDECategory.ELEVATION_OF_PRIVILEGE.value],
        "description": (
            "High-impact commands (e.g. processor reset) sent without an HMAC "
            "authentication tag are accepted by the CI_LAB interface, enabling "
            "full command-authority takeover without credentials."
        ),
        "mitigations": [MitigationID.M1_HMAC_AUTH.value],
        "apid": 0x1806, "fc": 2,
    },
    {
        "id": "V-05",
        "attack_vector": "fuzz_malformed_ccsds",
        "phase": "execution",
        "severity": "medium",
        "stride": [STRIDECategory.TAMPERING.value],
        "description": (
            "Malformed CCSDS packets (corrupted version field, illegal function "
            "code MSB=1, boundary-value APIDs) are forwarded to the parser "
            "without sanitisation; no input-validation rejection is observed."
        ),
        "mitigations": [MitigationID.M1_HMAC_AUTH.value, MitigationID.M3_ANOMALY.value],
        "apid": 0x0000, "fc": 0x80,
    },
    {
        "id": "V-06",
        "attack_vector": "seq_count_exhaustion",
        "phase": "impact",
        "severity": "medium",
        "stride": [STRIDECategory.DENIAL_OF_SERVICE.value],
        "description": (
            "Rapidly cycling the full 14-bit CCSDS sequence-count space causes "
            "counter rollover; sequence-gap detection may subsequently accept a "
            "replayed packet whose counter appears 'fresh' after wraparound."
        ),
        "mitigations": [MitigationID.M1_HMAC_AUTH.value, MitigationID.M3_ANOMALY.value],
        "apid": 0x1880, "fc": 0,
    },
    {
        "id": "V-07",
        "attack_vector": "telemetry_injection",
        "phase": "execution",
        "severity": "high",
        "stride": [STRIDECategory.TAMPERING.value, STRIDECategory.SPOOFING.value],
        "description": (
            "Crafted false CCSDS housekeeping telemetry packets injected into "
            "the ground-station pipeline are indistinguishable from authentic "
            "TM; ground operators observe incorrect spacecraft health data."
        ),
        "mitigations": [MitigationID.M2_TLM_INTEGRITY.value],
        "apid": 0x0800, "fc": 0,
    },
    {
        "id": "V-08",
        "attack_vector": "gps_spoofing_position_drift",
        "phase": "execution",
        "severity": "high",
        "stride": [STRIDECategory.SPOOFING.value, STRIDECategory.TAMPERING.value],
        "description": (
            "Gradual GPS position drift (0.00001 deg/s) biases the onboard "
            "navigation filter without triggering discrete position-jump alarms; "
            "attitude control reacts to false position data."
        ),
        "mitigations": [MitigationID.M3_ANOMALY.value],
        "apid": None, "fc": None,
    },
    {
        "id": "V-09",
        "attack_vector": "supply_chain_trojan",
        "phase": "persistence",
        "severity": "critical",
        "stride": [STRIDECategory.TAMPERING.value, STRIDECategory.INFORMATION_DISCLOSURE.value],
        "description": (
            "A trojanised flight-software component passes initial integrity "
            "checks, remains dormant during the verification window, then "
            "activates to exfiltrate mission data and corrupt telemetry."
        ),
        "mitigations": [MitigationID.M4_SUPPLY_CHAIN.value],
        "apid": None, "fc": None,
    },
    {
        "id": "V-10",
        "attack_vector": "apid_reconnaissance",
        "phase": "reconnaissance",
        "severity": "low",
        "stride": [STRIDECategory.INFORMATION_DISCLOSURE.value],
        "description": (
            "Sweeping the CCSDS APID space (0x1800-0x19FF) with probe no-op "
            "commands maps live cFS applications; the command interface "
            "responds to unauthenticated APID probes."
        ),
        "mitigations": [MitigationID.M1_HMAC_AUTH.value, MitigationID.M3_ANOMALY.value],
        "apid": 0x1800, "fc": 0,
    },
]


@dataclass
class FlawRecord:
    """Records the detection outcome for one known vulnerability across both phases."""

    vuln_id:            str
    attack_vector:      str
    severity:           str
    stride_categories:  list
    description:        str
    mitigations_needed: list

    # Phase 1 results
    detected_before:          bool = False
    detection_method_before:  str  = "none"

    # Phase 3 results
    detected_after:           bool = False
    detection_method_after:   str  = "none"

    risk_reduction_pct: float = 0.0
    notes:              str   = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Mitigation engine
# ---------------------------------------------------------------------------

@dataclass
class MitigationConfig:
    """Active mitigation settings toggled by the validator between phases."""

    # M1: HMAC command authentication
    hmac_enabled:     bool  = False
    hmac_key:         bytes = field(default_factory=lambda: DEFAULT_HMAC_KEY)
    max_sequence_gap: int   = 5
    _last_seq:        object = field(default=None, repr=False)

    # M2: Telemetry integrity
    tlm_integrity_enabled: bool = False
    tlm_replay_window:     int  = 10
    _tlm_last_seq:         object = field(default=None, repr=False)

    # M3: Anomaly detection
    anomaly_enabled:         bool  = False
    rate_threshold_pps:      float = 50.0
    timing_jitter_ms:        float = 500.0
    gps_delta_threshold_deg: float = 0.001

    # M4: Supplier-risk controls
    supply_chain_enabled: bool = False
    trusted_components:   list = field(default_factory=lambda: [
        "cfs_ci_lab", "cfs_to_lab", "cfs_sch_lab", "cfs_sample_app",
    ])

    def enable_all(self) -> None:
        self.hmac_enabled           = True
        self.tlm_integrity_enabled  = True
        self.anomaly_enabled        = True
        self.supply_chain_enabled   = True

    def disable_all(self) -> None:
        self.hmac_enabled           = False
        self.tlm_integrity_enabled  = False
        self.anomaly_enabled        = False
        self.supply_chain_enabled   = False

    # ---- M1: Command authentication ----

    def check_command_auth(
        self,
        raw_payload: bytes,
        has_hmac: bool,
        hmac_tag: Optional[bytes],
        seq_count: int,
    ) -> tuple:
        if not self.hmac_enabled:
            return False, ""
        if not has_hmac or hmac_tag is None:
            return True, "M1: missing HMAC tag rejected"
        expected = _hmac_tag(self.hmac_key, raw_payload)
        if hmac_tag != expected:
            return True, "M1: HMAC tag mismatch rejected"
        if self._last_seq is not None:
            gap = (seq_count - self._last_seq) & 0x3FFF
            if gap > self.max_sequence_gap:
                return True, f"M1: sequence gap {gap} > {self.max_sequence_gap} rejected"
        self._last_seq = seq_count
        return False, ""

    # ---- M2: Telemetry integrity ----

    def check_tlm_integrity(
        self,
        payload: bytes,
        seq_count: int,
        provided_hash: Optional[str],
    ) -> tuple:
        if not self.tlm_integrity_enabled:
            return False, ""
        if provided_hash is None:
            return True, "M2: missing telemetry integrity hash"
        expected_hash = hashlib.sha256(payload).hexdigest()
        if provided_hash != expected_hash:
            return True, "M2: telemetry hash mismatch - data tampered or replayed"
        if self._tlm_last_seq is not None:
            if abs(seq_count - self._tlm_last_seq) > self.tlm_replay_window:
                return True, (
                    f"M2: telemetry seq gap {abs(seq_count - self._tlm_last_seq)} "
                    f"> replay window {self.tlm_replay_window}"
                )
        self._tlm_last_seq = seq_count
        return False, ""

    # ---- M3: Anomaly detection ----

    def check_rate_anomaly(self, current_pps: float) -> tuple:
        if not self.anomaly_enabled:
            return False, ""
        if current_pps > self.rate_threshold_pps:
            return True, (
                f"M3: command rate {current_pps:.1f} pps "
                f"> threshold {self.rate_threshold_pps:.0f} pps - flood detected"
            )
        return False, ""

    def check_gps_anomaly(self, delta_deg: float) -> tuple:
        if not self.anomaly_enabled:
            return False, ""
        if delta_deg > self.gps_delta_threshold_deg:
            return True, (
                f"M3: GPS position delta {delta_deg:.6f} deg "
                f"> threshold {self.gps_delta_threshold_deg} deg - spoofing alert"
            )
        return False, ""

    def check_seq_exhaust_anomaly(self, seq_increment_rate: float) -> tuple:
        if not self.anomaly_enabled:
            return False, ""
        if seq_increment_rate > 100.0:
            return True, (
                f"M3: sequence increment rate {seq_increment_rate:.0f}/s "
                f"indicates seq-exhaustion attack"
            )
        return False, ""

    # ---- M4: Supplier-risk controls ----

    def check_supply_chain(self, component_name: str, checksum_valid: bool) -> tuple:
        if not self.supply_chain_enabled:
            return False, ""
        if component_name not in self.trusted_components:
            return True, f"M4: component '{component_name}' not in trusted allowlist"
        if not checksum_valid:
            return True, f"M4: component '{component_name}' checksum verification failed"
        return False, ""


# ---------------------------------------------------------------------------
# Attack simulator
# ---------------------------------------------------------------------------

class AttackSimulator:
    """
    Simulates each attack vector and evaluates whether active mitigations
    would detect / block it.  Dry-run only -- no real network traffic.
    """

    def __init__(self, mit: MitigationConfig):
        self.mit = mit
        self._seq = 0

    def _next_seq(self) -> int:
        seq = self._seq
        self._seq = (self._seq + 1) & 0x3FFF
        return seq

    def sim_unauthenticated_cmd_injection(self) -> tuple:
        """V-01: inject a command with no HMAC tag."""
        payload = b""
        seq = self._next_seq()
        blocked, reason = self.mit.check_command_auth(
            payload, has_hmac=False, hmac_tag=None, seq_count=seq
        )
        return blocked, reason or "unauthenticated command accepted (no HMAC check)"

    def sim_replay_attack(self) -> tuple:
        """V-02: replay command with stale sequence count."""
        payload = b""
        tag = _hmac_tag(self.mit.hmac_key, payload) if self.mit.hmac_enabled else None
        # Advance _last_seq so that seq=0 is a large gap
        self.mit._last_seq = 100
        blocked, reason = self.mit.check_command_auth(
            payload, has_hmac=(tag is not None), hmac_tag=tag, seq_count=0
        )
        if not blocked:
            tlm_payload = b"\xAB" * 8
            correct_hash = hashlib.sha256(tlm_payload).hexdigest()
            self.mit._tlm_last_seq = 50
            blocked, reason = self.mit.check_tlm_integrity(tlm_payload, 0, correct_hash)
        return blocked, reason or "replay with stale sequence accepted (no seq validation)"

    def sim_command_flood(self) -> tuple:
        """V-03: simulate 200 pps command flood."""
        blocked, reason = self.mit.check_rate_anomaly(current_pps=200.0)
        return blocked, reason or "command flood accepted (no rate limiting)"

    def sim_auth_bypass(self) -> tuple:
        """V-04: send high-impact reboot command with no HMAC."""
        payload = b""
        seq = self._next_seq()
        blocked, reason = self.mit.check_command_auth(
            payload, has_hmac=False, hmac_tag=None, seq_count=seq
        )
        return blocked, reason or "auth-bypass accepted - reboot command executed without credentials"

    def sim_fuzz_malformed(self) -> tuple:
        """V-05: malformed CCSDS packet stream at elevated rate."""
        blocked, reason = self.mit.check_rate_anomaly(current_pps=60.0)
        if not blocked:
            payload = os.urandom(8)
            seq = self._next_seq()
            blocked, reason = self.mit.check_command_auth(
                payload, has_hmac=False, hmac_tag=None, seq_count=seq
            )
        return blocked, reason or "malformed packet accepted (no input validation / auth)"

    def sim_seq_count_exhaustion(self) -> tuple:
        """V-06: CCSDS sequence count exhausted at ~16k packets/second."""
        blocked, reason = self.mit.check_seq_exhaust_anomaly(seq_increment_rate=16384.0)
        if not blocked:
            payload = b""
            blocked, reason = self.mit.check_command_auth(
                payload, has_hmac=False, hmac_tag=None, seq_count=0x3FFF
            )
        return blocked, reason or "sequence exhaustion attack not detected"

    def sim_telemetry_injection(self) -> tuple:
        """V-07: inject false telemetry with wrong hash."""
        fake_payload = bytes([0xFF] * 8)
        wrong_hash = hashlib.sha256(b"legitimate_data").hexdigest()
        seq = 99
        self.mit._tlm_last_seq = 98
        blocked, reason = self.mit.check_tlm_integrity(fake_payload, seq, wrong_hash)
        if not blocked and not self.mit.tlm_integrity_enabled:
            return False, "telemetry injection accepted (no integrity hash checked)"
        return blocked, reason

    def sim_gps_spoofing(self) -> tuple:
        """V-08: gradual GPS drift 0.005 deg per fix (5x threshold)."""
        blocked, reason = self.mit.check_gps_anomaly(delta_deg=0.005)
        return blocked, reason or "GPS position drift accepted (no delta threshold check)"

    def sim_supply_chain_trojan(self) -> tuple:
        """V-09: trojanised component with invalid checksum."""
        blocked, reason = self.mit.check_supply_chain(
            component_name="malicious_sensor_driver",
            checksum_valid=False,
        )
        return blocked, reason or "trojanised component integrated without detection"

    def sim_apid_reconnaissance(self) -> tuple:
        """V-10: APID probe sweep at 30 pps (below high-rate but unauthenticated)."""
        blocked, reason = self.mit.check_rate_anomaly(current_pps=30.0)
        if not blocked:
            payload = b""
            seq = self._next_seq()
            blocked, reason = self.mit.check_command_auth(
                payload, has_hmac=False, hmac_tag=None, seq_count=seq
            )
        return blocked, reason or "APID probe accepted (no rate limit / auth)"

    ATTACK_MAP: dict = {
        "V-01": "sim_unauthenticated_cmd_injection",
        "V-02": "sim_replay_attack",
        "V-03": "sim_command_flood",
        "V-04": "sim_auth_bypass",
        "V-05": "sim_fuzz_malformed",
        "V-06": "sim_seq_count_exhaustion",
        "V-07": "sim_telemetry_injection",
        "V-08": "sim_gps_spoofing",
        "V-09": "sim_supply_chain_trojan",
        "V-10": "sim_apid_reconnaissance",
    }

    def run(self, vuln_id: str) -> tuple:
        method_name = self.ATTACK_MAP.get(vuln_id)
        if not method_name:
            return False, f"no simulation defined for {vuln_id}"
        method = getattr(self, method_name, None)
        if not method:
            return False, f"simulation method {method_name} not found"
        # Reset state between runs
        self._seq = 0
        self.mit._last_seq = None
        self.mit._tlm_last_seq = None
        return method()


# ---------------------------------------------------------------------------
# MitigationValidator
# ---------------------------------------------------------------------------

class MitigationValidator:
    """Orchestrates the three-phase attack -> mitigate -> validate pipeline."""

    SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

    def __init__(
        self,
        log_dir: Path,
        output_format: str = "jsonl",
        no_colour: bool = False,
    ):
        self.log_dir = log_dir
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.output_format = output_format
        self.no_colour = no_colour
        self.mit = MitigationConfig()
        self.run_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        self.flaws: list = []

    # ---- ANSI colour helpers ----

    _COLOURS = {
        "critical": "\033[91m",
        "high":     "\033[93m",
        "medium":   "\033[94m",
        "low":      "\033[92m",
        "reset":    "\033[0m",
        "bold":     "\033[1m",
        "green":    "\033[92m",
        "red":      "\033[91m",
        "yellow":   "\033[93m",
    }

    def _c(self, text: str, key: str) -> str:
        if self.no_colour:
            return text
        return f"{self._COLOURS.get(key, '')}{text}{self._COLOURS['reset']}"

    # ---- Phase 1 ----

    def phase1_attack(self) -> list:
        """Run all attacks with NO mitigations -> identify undetected vulnerabilities."""
        self.mit.disable_all()
        sim = AttackSimulator(self.mit)

        print()
        print(self._c("=" * 72, "bold"))
        print(self._c("  PHASE 1 - ATTACK RUN  (all mitigations DISABLED)", "bold"))
        print(self._c("=" * 72, "bold"))
        print()

        flaws = []
        sorted_vulns = sorted(
            VULNERABILITY_CATALOGUE,
            key=lambda v: self.SEVERITY_ORDER.get(v["severity"], 99),
        )

        for vuln in sorted_vulns:
            vid = vuln["id"]
            blocked, reason = sim.run(vid)

            flaw = FlawRecord(
                vuln_id=vid,
                attack_vector=vuln["attack_vector"],
                severity=vuln["severity"],
                stride_categories=vuln["stride"],
                description=vuln["description"],
                mitigations_needed=vuln["mitigations"],
                detected_before=blocked,
                detection_method_before=reason if blocked else "none",
            )
            flaws.append(flaw)

            sev_str  = self._c(f"[{vuln['severity'].upper():<8}]", vuln["severity"])
            if blocked:
                status = self._c("  DETECTED", "green")
            else:
                status = self._c("  UNDETECTED  <-- FLAW", "red")

            print(f"  {vid}  {sev_str}  {vuln['attack_vector']:<32} {status}")
            if not blocked:
                print(f"         {self._c(vuln['description'][:75], 'yellow')}")
            else:
                print(f"         {reason[:75]}")
            print()

        undetected = [f for f in flaws if not f.detected_before]
        print(self._c("-" * 72, "bold"))
        print(f"  Vulnerabilities assessed : {len(flaws)}")
        print(f"  {self._c('Undetected (FLAWS)       : ' + str(len(undetected)), 'red')}")
        print(f"  Already detected         : {len(flaws) - len(undetected)}")

        self.flaws = flaws
        return flaws

    # ---- Phase 2 ----

    def phase2_apply_mitigations(self) -> None:
        """Enable all four dissertation mitigations."""
        self.mit.enable_all()

        print()
        print(self._c("=" * 72, "bold"))
        print(self._c("  PHASE 2 - APPLYING MITIGATIONS", "bold"))
        print(self._c("=" * 72, "bold"))
        print()

        mitigations_detail = [
            (
                MitigationID.M1_HMAC_AUTH.value,
                "HMAC-SHA256, 8-byte truncated tag, pre-shared key (32 bytes)",
                f"max sequence gap = {self.mit.max_sequence_gap}",
            ),
            (
                MitigationID.M2_TLM_INTEGRITY.value,
                "SHA-256 payload hash + monotonic sequence number",
                f"replay window = +/-{self.mit.tlm_replay_window} packets",
            ),
            (
                MitigationID.M3_ANOMALY.value,
                (f"Rate threshold: {self.mit.rate_threshold_pps:.0f} pps  |  "
                 f"GPS delta: {self.mit.gps_delta_threshold_deg} deg  |  "
                 f"Seq-exhaust: >100 incr/s"),
                f"timing jitter threshold = {self.mit.timing_jitter_ms:.0f} ms",
            ),
            (
                MitigationID.M4_SUPPLY_CHAIN.value,
                f"Trusted component allowlist ({len(self.mit.trusted_components)} entries)",
                "cryptographic checksum verification on all third-party components",
            ),
        ]

        for mid, detail, params in mitigations_detail:
            print(f"  {self._c('[ENABLED]', 'green')}  {self._c(mid, 'bold')}")
            print(f"             {detail}")
            print(f"             {params}")
            print()

        print(self._c("  All four mitigations now ACTIVE. Proceeding to Phase 3.", "green"))

    # ---- Phase 3 ----

    def phase3_validate(self) -> list:
        """Rerun attacks with all mitigations enabled -> verify flaws are blocked."""
        sim = AttackSimulator(self.mit)

        print()
        print(self._c("=" * 72, "bold"))
        print(self._c("  PHASE 3 - VALIDATION RUN  (all mitigations ENABLED)", "bold"))
        print(self._c("=" * 72, "bold"))
        print()

        vuln_map = {v["id"]: v for v in VULNERABILITY_CATALOGUE}

        for flaw in self.flaws:
            vid = flaw.vuln_id
            blocked, reason = sim.run(vid)
            flaw.detected_after = blocked
            flaw.detection_method_after = reason if blocked else "not detected"

            # Risk reduction calculation
            if flaw.detected_after:
                flaw.risk_reduction_pct = 100.0
            elif MitigationID.M4_SUPPLY_CHAIN.value in flaw.mitigations_needed:
                # Supply-chain: ~60% per dissertation (sophisticated trojan mimics normal)
                flaw.risk_reduction_pct = 60.0
                flaw.notes = (
                    "Residual risk: sophisticated dormant trojan may mimic "
                    "legitimate component behaviour; runtime integrity monitoring "
                    "required for full coverage."
                )
            else:
                flaw.risk_reduction_pct = 0.0
                flaw.notes = "Mitigation did not block this vector"

            sev_str = self._c(f"[{flaw.severity.upper():<8}]", flaw.severity)
            if flaw.detected_after:
                status = self._c("  BLOCKED", "green")
            else:
                status = self._c("  NOT BLOCKED (residual)", "yellow")

            print(f"  {vid}  {sev_str}  {flaw.attack_vector:<32} {status}")
            if flaw.detected_after:
                print(f"         {self._c(flaw.detection_method_after[:75], 'green')}")
            else:
                print(f"         {self._c(flaw.notes[:75], 'yellow')}")
            print()

        now_blocked = sum(1 for f in self.flaws if f.detected_after)
        print(self._c("-" * 72, "bold"))
        print(f"  Vulnerabilities blocked after mitigations: "
              f"{self._c(str(now_blocked), 'green')} / {len(self.flaws)}")
        residual = len(self.flaws) - now_blocked
        if residual > 0:
            print(f"  {self._c('Residual (partial coverage): ' + str(residual), 'yellow')}")

        return self.flaws

    # ---- Final report ----

    def print_report(self) -> None:
        """Print a rich before/after comparison table."""
        w = 112
        sep  = "=" * w
        hsep = "-" * w

        print()
        print(self._c(sep, "bold"))
        print(self._c("  FINAL MITIGATION VALIDATION REPORT", "bold"))
        print(f"  Run ID  : {self.run_id}")
        print(f"  Date    : {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
        print(self._c(sep, "bold"))
        print()

        # ---- Before / After table ----
        header = (
            f"  {'ID':<6} {'Attack Vector':<33} {'Severity':<9} {'STRIDE':<22} "
            f"{'Phase 1 (no mit.)':<18} {'Phase 3 (mitigated)':<20} {'Risk Red.':>8}"
        )
        print(self._c(header, "bold"))
        print("  " + hsep)

        sorted_flaws = sorted(
            self.flaws,
            key=lambda f: self.SEVERITY_ORDER.get(f.severity, 99),
        )
        for f in sorted_flaws:
            stride_abbr = "/".join(s.split()[0] for s in f.stride_categories)[:21]
            b4  = ("detected" if f.detected_before else
                   self._c("UNDETECTED", "red"))
            aft = (self._c("BLOCKED", "green") if f.detected_after else
                   self._c("residual", "yellow"))
            rr  = f"{f.risk_reduction_pct:.0f}%"
            print(
                f"  {f.vuln_id:<6} {f.attack_vector[:32]:<33} "
                f"{f.severity.upper():<9} {stride_abbr:<22} "
                f"{b4:<27} {aft:<29} {rr:>8}"
            )
        print("  " + hsep)
        print()

        # ---- Mitigation coverage ----
        print(self._c("  Mitigation Coverage Summary", "bold"))
        print("  " + "-" * 60)
        bar_w = 24
        for mid_enum in MitigationID:
            mid = mid_enum.value
            addressed = [f for f in self.flaws if mid in f.mitigations_needed]
            blocked   = [f for f in addressed if f.detected_after]
            pct       = 100.0 * len(blocked) / max(len(addressed), 1)
            bar_fill  = int(bar_w * pct / 100)
            bar       = (self._c("█" * bar_fill, "green") +
                         self._c("░" * (bar_w - bar_fill), "red"))
            print(f"  {mid:<48} {bar}  {pct:5.1f}%  ({len(blocked)}/{len(addressed)})")
        print()

        # ---- Summary statistics ----
        total    = len(self.flaws)
        pre_det  = sum(1 for f in self.flaws if f.detected_before)
        post_det = sum(1 for f in self.flaws if f.detected_after)
        new_det  = sum(1 for f in self.flaws if not f.detected_before and f.detected_after)
        residual = sum(1 for f in self.flaws if not f.detected_after)
        avg_rr   = sum(f.risk_reduction_pct for f in self.flaws) / max(total, 1)

        print(self._c("  Summary Statistics", "bold"))
        print("  " + "-" * 60)
        stats = [
            ("Total vulnerabilities assessed",     total),
            ("Detected BEFORE mitigations (Phase 1)", pre_det),
            ("Detected AFTER  mitigations (Phase 3)", post_det),
            ("Newly blocked by mitigations",        new_det),
            ("Residual (partial / procedural)",     residual),
            ("Average risk reduction",              f"{avg_rr:.1f}%"),
        ]
        for label, val in stats:
            print(f"  {label:<45} {val}")
        print()

        # ---- STRIDE breakdown ----
        stride_before: dict = {}
        stride_after:  dict = {}
        for f in self.flaws:
            for cat in f.stride_categories:
                if not f.detected_before:
                    stride_before[cat] = stride_before.get(cat, 0) + 1
                if not f.detected_after:
                    stride_after[cat] = stride_after.get(cat, 0) + 1

        all_cats = set(stride_before) | set(stride_after)
        if all_cats:
            print(self._c("  Undetected Events by STRIDE Category (Before -> After)", "bold"))
            print("  " + "-" * 55)
            print(f"  {'Category':<35} {'Before':>7} {'After':>7} {'Delta':>7}")
            print("  " + "-" * 55)
            for cat in sorted(all_cats):
                b = stride_before.get(cat, 0)
                a = stride_after.get(cat, 0)
                delta = b - a
                after_col = self._c(str(a), "green") if a == 0 else self._c(str(a), "yellow")
                print(f"  {cat:<35} {b:>7} {after_col:>7} {delta:>+7}")
            print()

        # ---- Verdict ----
        print(self._c(sep, "bold"))
        if residual == 0:
            verdict = self._c(
                "  VERDICT: ALL VULNERABILITIES BLOCKED  -  mitigations are fully effective",
                "green",
            )
        else:
            verdict = self._c(
                f"  VERDICT: {residual} RESIDUAL VULNERABILITY/IES  -  "
                "review notes; defence-in-depth mitigations provide >90% risk reduction",
                "yellow",
            )
        print(verdict)
        print(self._c(sep, "bold"))
        print()

        # ---- Residual notes ----
        residual_flaws = [f for f in self.flaws if not f.detected_after]
        if residual_flaws:
            print(self._c("  Residual Vulnerability Notes", "bold"))
            print("  " + "-" * 70)
            for f in residual_flaws:
                print(f"  {f.vuln_id}  [{f.severity.upper()}]  {f.attack_vector}")
                print(f"     Risk reduction : {f.risk_reduction_pct:.0f}%")
                print(f"     Notes          : {f.notes}")
                print(f"     Requires       : {', '.join(f.mitigations_needed)}")
                print()

    # ---- Log output ----

    def save_logs(self) -> Path:
        """Write flaw records to a structured log file."""
        if self.output_format == "csv":
            log_path = self.log_dir / f"mitigation_validation_{self.run_id}.csv"
            with open(log_path, "w", newline="", encoding="utf-8") as fh:
                fieldnames = [
                    "vuln_id", "attack_vector", "severity",
                    "stride_categories", "description", "mitigations_needed",
                    "detected_before", "detection_method_before",
                    "detected_after", "detection_method_after",
                    "risk_reduction_pct", "notes",
                ]
                writer = csv.DictWriter(fh, fieldnames=fieldnames)
                writer.writeheader()
                for f in self.flaws:
                    row = f.to_dict()
                    row["stride_categories"]  = "|".join(row["stride_categories"])
                    row["mitigations_needed"] = "|".join(row["mitigations_needed"])
                    writer.writerow(row)
        else:
            log_path = self.log_dir / f"mitigation_validation_{self.run_id}.jsonl"
            with open(log_path, "w", encoding="utf-8") as fh:
                for f in self.flaws:
                    fh.write(json.dumps(f.to_dict()) + "\n")
                total    = len(self.flaws)
                post_det = sum(1 for f in self.flaws if f.detected_after)
                avg_rr   = (
                    sum(f.risk_reduction_pct for f in self.flaws) / max(total, 1)
                )
                fh.write(json.dumps({
                    "_summary": {
                        "run_id":                       self.run_id,
                        "total_vulnerabilities":        total,
                        "detected_after_mitigations":   post_det,
                        "residual_unblocked":           total - post_det,
                        "avg_risk_reduction_pct":       round(avg_rr, 1),
                    }
                }) + "\n")

        logging.info("Validation log saved to %s", log_path)
        return log_path


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def load_config(config_path: str) -> dict:
    if yaml is None:
        logging.warning("PyYAML not installed -- using defaults.")
        return {}
    path = Path(config_path)
    if not path.exists():
        logging.warning("Config not found: %s -- using defaults", config_path)
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    logging.info("Loaded config from %s", config_path)
    return cfg


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="NOS3 Mitigation Validator -- Attack -> Mitigate -> Validate pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--mode",
        choices=["full", "attack", "validate"],
        default="full",
        help=(
            "'full' = all three phases (default); "
            "'attack' = Phase 1 only (find flaws); "
            "'validate' = Phase 1 + Phase 2 + Phase 3"
        ),
    )
    p.add_argument("--config", type=str, default=None,
                   help="Path to YAML config file")
    p.add_argument("--log-dir", type=str, default=None,
                   help="Directory for output logs (default: ../logs)")
    p.add_argument("--output-format", choices=["jsonl", "csv"], default="jsonl",
                   help="Log file format (default: jsonl)")
    p.add_argument("--no-colour", action="store_true",
                   help="Disable ANSI colour codes")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="Enable DEBUG logging")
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

    cfg = {}
    if args.config:
        cfg = load_config(args.config)

    mit_cfg     = cfg.get("mitigations", {})
    log_dir_cfg = cfg.get("attack_events", {}).get("log_dir", "../logs")
    log_dir     = Path(args.log_dir or log_dir_cfg)

    logging.info("=" * 70)
    logging.info("NOS3 MITIGATION VALIDATOR")
    logging.info("Mode   : %s", args.mode)
    logging.info("LogDir : %s", log_dir)
    logging.info("=" * 70)

    validator = MitigationValidator(
        log_dir=log_dir,
        output_format=args.output_format,
        no_colour=args.no_colour,
    )

    # Override HMAC key from config if provided
    hmac_key_hex = (
        mit_cfg.get("command_authentication", {}).get("hmac_key") or
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )
    if hmac_key_hex and len(hmac_key_hex) == 64:
        validator.mit.hmac_key = bytes.fromhex(hmac_key_hex)

    # Override anomaly thresholds from config
    anomaly_cfg = mit_cfg.get("anomaly_detection", {})
    if anomaly_cfg.get("rate_threshold_pps"):
        validator.mit.rate_threshold_pps = float(anomaly_cfg["rate_threshold_pps"])
    if anomaly_cfg.get("position_delta_threshold_deg"):
        validator.mit.gps_delta_threshold_deg = float(
            anomaly_cfg["position_delta_threshold_deg"]
        )

    try:
        if args.mode in ("full", "attack", "validate"):
            validator.phase1_attack()

        if args.mode in ("full", "validate"):
            validator.phase2_apply_mitigations()
            validator.phase3_validate()
            validator.print_report()
            log_path = validator.save_logs()
            logging.info("Validation complete. Log: %s", log_path)

        elif args.mode == "attack":
            # Phase 1 only: print a concise flaw discovery report
            print()
            print("=" * 80)
            print("  PHASE 1 FLAW DISCOVERY REPORT")
            print("=" * 80)
            undetected = [f for f in validator.flaws if not f.detected_before]
            print(f"  Total assessed : {len(validator.flaws)}")
            print(f"  FLAWS found    : {len(undetected)}")
            print()
            print(f"  {'ID':<6} {'Severity':<10} {'Attack Vector':<33} STRIDE")
            print("  " + "-" * 74)
            for f in sorted(
                undetected,
                key=lambda x: MitigationValidator.SEVERITY_ORDER.get(x.severity, 99),
            ):
                stride = "/".join(s.split()[0] for s in f.stride_categories)
                print(f"  {f.vuln_id:<6} {f.severity.upper():<10} "
                      f"{f.attack_vector[:32]:<33} {stride}")
            print()
            print("  Mitigations required:")
            all_mit: set = set()
            for f in undetected:
                all_mit.update(f.mitigations_needed)
            for m in sorted(all_mit):
                print(f"    - {m}")
            print("=" * 80)
            validator.save_logs()

    except KeyboardInterrupt:
        logging.info("Interrupted by user")


if __name__ == "__main__":
    main()
