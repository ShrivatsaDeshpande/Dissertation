#!/usr/bin/env bash
# =============================================================================
# NOS3 Mitigation Validation Orchestrator
# =============================================================================
# Executes the three-phase attack -> mitigate -> validate pipeline for the
# dissertation cybersecurity assessment.
#
# Pipeline
# --------
#   Phase 1  ATTACK   – All attack scenarios run with mitigations DISABLED.
#                       Every undetected vulnerability is recorded as a "flaw".
#   Phase 2  MITIGATE – All four dissertation mitigations are enabled:
#                         M1  HMAC-SHA256 command authentication
#                         M2  Telemetry integrity + replay detection
#                         M3  Rate-based anomaly detection
#                         M4  Supplier-risk controls (allowlist + checksum)
#   Phase 3  VALIDATE – Same attack scenarios rerun with mitigations ACTIVE.
#                       Report shows that all flaws are now blocked/detected.
#
# Usage
# -----
#   ./run-mitigations.sh                # full 3-phase pipeline
#   ./run-mitigations.sh --attack-only  # Phase 1 only (find flaws)
#   ./run-mitigations.sh --validate     # Phase 1 + 2 + 3 (default)
#   ./run-mitigations.sh --format csv   # CSV log output
#   ./run-mitigations.sh --no-colour    # disable ANSI colours
#   ./run-mitigations.sh -v             # verbose / debug logging
#
# Author : Shrivatsa Deshpande
# Project: MSc Cyber Security - Cybersecurity Assessment of Small Satellites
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
RUN_DIR="${LOG_BASE}/mitigation_run_${TIMESTAMP}"

# Defaults
MODE="validate"     # full pipeline (validate = Phase 1+2+3)
FORMAT="jsonl"
VERBOSE=""
COLOUR=""

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

while [[ $# -gt 0 ]]; do
    case "$1" in
        --attack-only)
            MODE="attack"
            shift
            ;;
        --validate)
            MODE="validate"
            shift
            ;;
        --format)
            FORMAT="$2"
            shift 2
            ;;
        --no-colour)
            COLOUR="--no-colour"
            shift
            ;;
        --verbose|-v)
            VERBOSE="-v"
            shift
            ;;
        --help|-h)
            head -30 "$0" | tail -25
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

# Simple logger
log() {
    echo "[$(date -u +%H:%M:%S)] $*" | tee -a "${RUN_DIR}/mitigation_orchestrator.log"
}

# Wide banner helper
banner() {
    local text="$1"
    local width=72
    local border
    border=$(printf '=%.0s' $(seq 1 $width))
    echo ""
    echo "${border}"
    printf "  %-${width}s\n" "${text}"
    echo "${border}"
    echo ""
}

# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------

banner "NOS3 Mitigation Validation Suite"
log "Run ID      : ${TIMESTAMP}"
log "Output dir  : ${RUN_DIR}"
log "Mode        : ${MODE}"
log "Log format  : ${FORMAT}"
log "Config      : ${CONFIG_FILE}"
echo ""

# ---------------------------------------------------------------------------
# Phase 1 — Attack run (find flaws)
# ---------------------------------------------------------------------------

log ">>> Phase 1: Identifying vulnerabilities (mitigations DISABLED)..."
echo ""

python3 "${ATTACKS_DIR}/mitigation-validator.py" \
    --mode attack \
    --config "${CONFIG_FILE}" \
    --log-dir "${RUN_DIR}" \
    --output-format "${FORMAT}" \
    ${COLOUR} ${VERBOSE} \
    2>&1 | tee -a "${RUN_DIR}/phase1_attack.log"

log "<<< Phase 1 complete."
echo ""

# Exit after Phase 1 if --attack-only was requested
if [[ "${MODE}" == "attack" ]]; then
    banner "Phase 1 complete. Run with --validate to apply mitigations and re-test."
    log "Attack-only mode: skipping Phase 2 and Phase 3."
    echo ""
    echo "Logs saved to: ${RUN_DIR}/"
    ls -la "${RUN_DIR}/" | grep -v "^total" | sed 's/^/   /'
    exit 0
fi

# ---------------------------------------------------------------------------
# Phase 2 & 3 — Apply mitigations, re-run attacks, final report
# ---------------------------------------------------------------------------

log ">>> Phase 2 + 3: Applying mitigations and re-validating..."
echo ""

python3 "${ATTACKS_DIR}/mitigation-validator.py" \
    --mode validate \
    --config "${CONFIG_FILE}" \
    --log-dir "${RUN_DIR}" \
    --output-format "${FORMAT}" \
    ${COLOUR} ${VERBOSE} \
    2>&1 | tee -a "${RUN_DIR}/phase2_3_validate.log"

log "<<< Phase 2 + 3 complete."
echo ""

# ---------------------------------------------------------------------------
# Optional: also run the existing attack scripts for corroboration
# ---------------------------------------------------------------------------

log ">>> Running corroborating attack scripts (dry-run, attack mode only)..."
echo ""

# Simulated attack event chains (no mitigations, for baseline evidence)
log "  [corroboration] simulated-attack-event.py full_chain (dry-run, evaluate)"
python3 "${ATTACKS_DIR}/simulated-attack-event.py" \
    --scenario full_chain \
    --evaluate \
    --log-dir "${RUN_DIR}" \
    --config "${CONFIG_FILE}" \
    --output-format jsonl \
    ${VERBOSE} \
    2>&1 | tee -a "${RUN_DIR}/corroboration_attack_events.log" || true

# Simulated attack event chains (mitigated run for comparison)
log "  [corroboration] simulated-attack-event.py full_chain (mitigated)"
python3 "${ATTACKS_DIR}/simulated-attack-event.py" \
    --scenario full_chain \
    --evaluate \
    --mitigated \
    --log-dir "${RUN_DIR}" \
    --config "${CONFIG_FILE}" \
    --output-format jsonl \
    ${VERBOSE} \
    2>&1 | tee -a "${RUN_DIR}/corroboration_mitigated_events.log" || true

log "<<< Corroboration runs complete."
echo ""

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

banner "Mitigation Validation Suite Complete"
log "All phases finished."
echo ""
echo "Output files:"
ls -la "${RUN_DIR}/" | grep -v "^total" | sed 's/^/   /'
echo ""
echo "Key files:"
echo "   Phase 1 log       : ${RUN_DIR}/phase1_attack.log"
echo "   Phase 2+3 log     : ${RUN_DIR}/phase2_3_validate.log"
echo "   Validation result : ${RUN_DIR}/mitigation_validation_*.${FORMAT}"
echo ""
