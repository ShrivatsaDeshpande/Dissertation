#!/usr/bin/env bash
# =============================================================================
# NOS3 Attack Simulation Orchestrator
# =============================================================================
# Runs all attack scenarios in sequence: baseline capture, individual attacks,
# and optionally mitigated comparison runs.  Collects logs into timestamped
# output directories.
#
# Usage:
#   ./run-attacks.sh                  # full suite, dry-run
#   ./run-attacks.sh --live           # transmit to NOS3 (requires running instance)
#   ./run-attacks.sh --attacks-only   # skip baseline capture
#   ./run-attacks.sh --evaluate       # generate evaluation reports
#   ./run-attacks.sh --mitigated      # also run mitigated comparison
#   ./run-attacks.sh --scenario tc    # telecommand injection only
#   ./run-attacks.sh --scenario gps   # GPS spoofing only
#   ./run-attacks.sh --scenario events # attack event chains only
#   ./run-attacks.sh --markdown       # also produce Markdown summary tables
#
# Author : Shrivatsa Deshpande
# Project: MSc Cyber Security – Cybersecurity Assessment of Small Satellites
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ATTACKS_DIR="${SCRIPT_DIR}/../attacks"
CONFIG_FILE="${SCRIPT_DIR}/../configs/nos3-config.yaml"
LOG_BASE="${SCRIPT_DIR}/../logs"

TIMESTAMP="$(date -u +%Y%m%d_%H%M%S)"
RUN_DIR="${LOG_BASE}/run_${TIMESTAMP}"
CAPTURE_FILE=""   # Will be populated by the sniffer step

DRY_RUN="--dry-run"
VERBOSE=""
RUN_BASELINE=true
RUN_TC=true
RUN_GPS=true
RUN_EVENTS=true
RUN_EVALUATE=false
RUN_MITIGATED=false
RUN_MARKDOWN=false

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

while [[ $# -gt 0 ]]; do
    case "$1" in
        --live)
            DRY_RUN=""
            shift
            ;;
        --verbose|-v)
            VERBOSE="-v"
            shift
            ;;
        --attacks-only)
            RUN_BASELINE=false
            shift
            ;;
        --evaluate)
            RUN_EVALUATE=true
            shift
            ;;
        --mitigated)
            RUN_MITIGATED=true
            shift
            ;;
        --markdown)
            RUN_MARKDOWN=true
            shift
            ;;
        --scenario)
            case "$2" in
                tc|telecommand)
                    RUN_GPS=false; RUN_EVENTS=false ;;
                gps)
                    RUN_TC=false; RUN_EVENTS=false ;;
                events|supply)
                    RUN_TC=false; RUN_GPS=false ;;
            esac
            shift 2
            ;;
        --help|-h)
            head -20 "$0" | tail -15
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

mkdir -p "${RUN_DIR}"

echo "============================================================"
echo " NOS3 Attack Simulation Suite"
echo " Run ID      : ${TIMESTAMP}"
echo " Output      : ${RUN_DIR}"
echo " Dry-run     : ${DRY_RUN:+yes}"
echo " Mitigated   : ${RUN_MITIGATED}"
echo " Markdown    : ${RUN_MARKDOWN}"
echo " Config      : ${CONFIG_FILE}"
echo "============================================================"
echo ""

log() {
    echo "[$(date -u +%H:%M:%S)] $*" | tee -a "${RUN_DIR}/orchestrator.log"
}

# ---------------------------------------------------------------------------
# CCSDS Packet Sniffer — Baseline Capture
# ---------------------------------------------------------------------------
# Run the sniffer in self-test mode to generate a baseline capture file that
# feeds into the capture_replay and mitm attack modes.  With --live, remove
# --self-test so the sniffer listens on the real NOS3 ports.

log ">>> Capturing baseline CCSDS traffic (10s self-test)..."
if [[ -n "${DRY_RUN}" ]]; then
    SNIFFER_FLAGS="--self-test"
else
    SNIFFER_FLAGS=""
fi

python3 "${ATTACKS_DIR}/ccsds-sniffer.py" \
    --duration 10 \
    --log-dir "${RUN_DIR}" \
    ${SNIFFER_FLAGS} ${VERBOSE} \
    2>&1 | tee -a "${RUN_DIR}/ccsds_baseline_sniffer.log"

# Pick up the generated capture file for later replay/MitM modes
CAPTURE_FILE="$(ls -t "${RUN_DIR}"/ccsds_capture_*.jsonl 2>/dev/null | head -1)"
if [[ -n "${CAPTURE_FILE}" ]]; then
    log "<<< Sniffer capture: ${CAPTURE_FILE}"
else
    log "<<< WARNING: No sniffer capture file found — capture_replay mode will be skipped"
fi
echo ""

# ---------------------------------------------------------------------------
# Baseline metrics capture (simulated-attack-event)
# ---------------------------------------------------------------------------

if $RUN_BASELINE; then
    log ">>> Capturing baseline simulation metrics..."
    python3 "${ATTACKS_DIR}/simulated-attack-event.py" \
        --baseline \
        --log-dir "${RUN_DIR}" \
        --config "${CONFIG_FILE}" \
        ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/baseline.log"
    log "<<< Baseline metrics capture complete"
    echo ""
fi

# ---------------------------------------------------------------------------
# Telecommand Injection Attacks
# ---------------------------------------------------------------------------

if $RUN_TC; then
    log ">>> Running telecommand injection attacks..."

    # Single no-op injection
    log "  [1/7] Single no-op injection"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode single --target-cmd noop \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_single.log"

    # Multi-stage escalation
    log "  [2/7] Multi-stage escalation chain"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode multi_stage \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_multistage.log"

    # Flood attack (50 packets for brevity)
    log "  [3/7] Flood attack (50 packets)"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode flood --count 50 --delay 0.02 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_flood.log"

    # Fuzz attack (30 iterations)
    log "  [4/7] Fuzz attack (30 iterations)"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode fuzz --count 30 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_fuzz.log"

    # Auth bypass
    log "  [5/7] Authentication bypass (reboot command)"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode auth_bypass --target-cmd reboot \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_authbypass.log"

    # APID scan (short range for demo: 0x1880–0x1884)
    log "  [6/7] APID scan (range 0x1880-0x1884)"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode apid_scan --apid-start 0x1880 --apid-end 0x1884 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_apidscan.log"

    # Sequence exhaustion (first 100 packets only, log every 10)
    log "  [7/10] Sequence exhaustion (100 packets, log-stride=10)"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode seq_exhaust --target-cmd noop \
        --seq-rate 0.001 --seq-log-stride 10 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_seqexhaust.log" &
    TC_SEQ_PID=$!
    sleep 2
    kill ${TC_SEQ_PID} 2>/dev/null || true
    log "  [7/10] Sequence exhaustion: abbreviated run complete"

    # Capture-based replay (uses the sniffer capture from the baseline step)
    log "  [8/10] Capture-replay (live packet replay from sniffer capture)"
    if [[ -n "${CAPTURE_FILE}" && -f "${CAPTURE_FILE}" ]]; then
        python3 "${ATTACKS_DIR}/telecommand-injection.py" \
            --mode capture_replay \
            --capture-file "${CAPTURE_FILE}" \
            --count 1 --replay-delay 0.2 \
            --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
            ${DRY_RUN} ${VERBOSE} \
            2>&1 | tee -a "${RUN_DIR}/tc_capture_replay.log"
    else
        log "  [8/10] SKIPPED — no capture file available (run sniffer step first)"
    fi

    # MitM attack (dry-run generates synthetic intercept events)
    log "  [9/10] MitM attack (5s synthetic intercept)"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode mitm \
        --mitm-duration 5 \
        --mitm-corrupt-rate 0.15 \
        --mitm-drop-rate 0.05 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_mitm.log"

    # Rate-limit probe (1 → 64 pps, 5 pkts/step, fast ramp)
    log "  [10/10] Rate-limit probe (1–64 pps, 5 pkts/step)"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode rate_limit_probe \
        --target-cmd noop \
        --probe-start-rate 1 \
        --probe-max-rate 64 \
        --probe-step-pkts 5 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_ratelimitprobe.log"

    log "<<< Telecommand injection attacks complete"
    echo ""
fi

# ---------------------------------------------------------------------------
# GPS Spoofing Attacks
# ---------------------------------------------------------------------------

if $RUN_GPS; then
    log ">>> Running GPS spoofing attacks..."

    # Gradual drift (15s for demo)
    log "  [1/7] Gradual drift (15s)"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode gradual_drift --duration 15 --interval 1.0 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_drift.log"

    # Sudden jump
    log "  [2/7] Sudden position jump"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode sudden_jump --lat 40.7128 --lon -74.0060 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_jump.log"

    # Time spoofing (10s)
    log "  [3/7] Time spoofing (10s)"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode time_spoof --duration 10 --time-offset 3600 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_timespoof.log"

    # Telemetry replay
    log "  [4/7] Telemetry replay"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode replay --duration 10 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_replay.log"

    # Signal loss (10s)
    log "  [5/7] GPS signal loss / denial (10s)"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode signal_loss --duration 10 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_signalloss.log"

    # Ephemeris attack
    log "  [6/7] Ephemeris spoofing"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode ephemeris --lat 40.7128 --lon -74.0060 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_ephemeris.log"

    # SBAS spoof (10s)
    log "  [7/7] SBAS/WAAS spoofing (10s)"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode sbas_spoof --duration 10 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_sbas.log"

    # Carrier-phase meaconing (10s) — new mode
    log "  [bonus] Carrier-phase meaconing (10s)"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode carrier_phase --duration 10 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_carrierphase.log"

    log "<<< GPS spoofing attacks complete"
    echo ""
fi

# ---------------------------------------------------------------------------
# Simulated Attack Events & Supply-Chain
# ---------------------------------------------------------------------------

if $RUN_EVENTS; then
    log ">>> Running simulated attack event chains..."

    EVAL_FLAG=""
    if $RUN_EVALUATE; then
        EVAL_FLAG="--evaluate"
    fi

    MITIGATED_FLAG=""
    if $RUN_MITIGATED; then
        MITIGATED_FLAG="--mitigated"
    fi

    # Full attack chain with optional evaluation
    log "  [1/3] Full attack chain"
    python3 "${ATTACKS_DIR}/simulated-attack-event.py" \
        --scenario full_chain \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        --output-format jsonl \
        ${EVAL_FLAG} ${MITIGATED_FLAG} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/events_fullchain.log"

    # Supply-chain scenario standalone
    log "  [2/3] Supply-chain compromise"
    python3 "${ATTACKS_DIR}/simulated-attack-event.py" \
        --scenario supply_chain --evaluate \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        --output-format jsonl \
        ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/events_supplychain.log"

    # CCSDS DoS chain
    log "  [3/3] CCSDS Denial-of-Service chain"
    python3 "${ATTACKS_DIR}/simulated-attack-event.py" \
        --scenario ccsds_dos --evaluate \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        --output-format jsonl \
        ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/events_ccsds_dos.log"

    log "<<< Attack event chains complete"
    echo ""
fi

# ---------------------------------------------------------------------------
# Markdown summary (optional — for dissertation inclusion)
# ---------------------------------------------------------------------------

if $RUN_MARKDOWN; then
    log ">>> Generating Markdown summary tables..."

    python3 "${ATTACKS_DIR}/simulated-attack-event.py" \
        --scenario full_chain \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        --output-format markdown \
        ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/events_fullchain_markdown.log"

    log "<<< Markdown tables written to ${RUN_DIR}"
    echo ""
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

echo "============================================================"
echo " Attack suite complete"
echo " Logs : ${RUN_DIR}"
echo " Files:"
ls -la "${RUN_DIR}/" | grep -v "^total" | sed 's/^/   /'
echo "============================================================"

log "All attacks finished. Logs in ${RUN_DIR}"
