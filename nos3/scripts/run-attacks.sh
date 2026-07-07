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
#   ./run-attacks.sh --scenario tc    # telecommand injection only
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

DRY_RUN="--dry-run"
VERBOSE=""
RUN_BASELINE=true
RUN_TC=true
RUN_GPS=true
RUN_EVENTS=true
RUN_EVALUATE=false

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
echo " Run ID   : ${TIMESTAMP}"
echo " Output   : ${RUN_DIR}"
echo " Dry-run  : ${DRY_RUN:+yes}"
echo " Config   : ${CONFIG_FILE}"
echo "============================================================"
echo ""

log() {
    echo "[$(date -u +%H:%M:%S)] $*" | tee -a "${RUN_DIR}/orchestrator.log"
}

# ---------------------------------------------------------------------------
# Baseline capture
# ---------------------------------------------------------------------------

if $RUN_BASELINE; then
    log ">>> Capturing baseline metrics..."
    python3 "${ATTACKS_DIR}/simulated-attack-event.py" \
        --baseline \
        --log-dir "${RUN_DIR}" \
        --config "${CONFIG_FILE}" \
        ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/baseline.log"
    log "<<< Baseline capture complete"
    echo ""
fi

# ---------------------------------------------------------------------------
# Telecommand Injection Attacks
# ---------------------------------------------------------------------------

if $RUN_TC; then
    log ">>> Running telecommand injection attacks..."

    # Single no-op injection
    log "  [1/5] Single no-op injection"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode single --target-cmd noop \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_single.log"

    # Multi-stage escalation
    log "  [2/5] Multi-stage escalation chain"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --multi-stage \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_multistage.log"

    # Flood attack (50 packets for brevity)
    log "  [3/5] Flood attack (50 packets)"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode flood --count 50 --delay 0.02 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_flood.log"

    # Fuzz attack (30 iterations)
    log "  [4/5] Fuzz attack (30 iterations)"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode fuzz --count 30 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_fuzz.log"

    # Auth bypass
    log "  [5/5] Authentication bypass (reboot command)"
    python3 "${ATTACKS_DIR}/telecommand-injection.py" \
        --mode auth_bypass --target-cmd reboot \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/tc_authbypass.log"

    log "<<< Telecommand injection attacks complete"
    echo ""
fi

# ---------------------------------------------------------------------------
# GPS Spoofing Attacks
# ---------------------------------------------------------------------------

if $RUN_GPS; then
    log ">>> Running GPS spoofing attacks..."

    # Gradual drift (15s for demo)
    log "  [1/4] Gradual drift (15s)"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode gradual_drift --duration 15 --interval 1.0 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_drift.log"

    # Sudden jump
    log "  [2/4] Sudden position jump"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode sudden_jump --lat 40.7128 --lon -74.0060 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_jump.log"

    # Time spoofing (10s)
    log "  [3/4] Time spoofing (10s)"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode time_spoof --duration 10 --time-offset 3600 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_timespoof.log"

    # Telemetry replay
    log "  [4/4] Telemetry replay"
    python3 "${ATTACKS_DIR}/gps-spoofing.py" \
        --mode replay --duration 10 \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        ${DRY_RUN} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/gps_replay.log"

    log "<<< GPS spoofing attacks complete"
    echo ""
fi

# ---------------------------------------------------------------------------
# Simulated Attack Events & Supply-Chain
# ---------------------------------------------------------------------------

if $RUN_EVENTS; then
    log ">>> Running simulated attack event chains..."

    # Full attack chain with evaluation
    EVAL_FLAG=""
    if $RUN_EVALUATE; then
        EVAL_FLAG="--evaluate"
    fi

    log "  [1/2] Full attack chain"
    python3 "${ATTACKS_DIR}/simulated-attack-event.py" \
        --scenario full_chain \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        --output-format jsonl \
        ${EVAL_FLAG} ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/events_fullchain.log"

    # Supply-chain scenario standalone
    log "  [2/2] Supply-chain compromise"
    python3 "${ATTACKS_DIR}/simulated-attack-event.py" \
        --scenario supply_chain --evaluate \
        --log-dir "${RUN_DIR}" --config "${CONFIG_FILE}" \
        --output-format jsonl \
        ${VERBOSE} \
        2>&1 | tee -a "${RUN_DIR}/events_supplychain.log"

    log "<<< Attack event chains complete"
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
