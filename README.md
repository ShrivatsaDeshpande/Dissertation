# Cybersecurity Assessment of Small Satellites Using NOS3

**MSc Cyber Security (Software Security) — University of Bristol**

Dissertation project assessing the cybersecurity of small satellites through practical simulation using NASA's NOS3 environment.

## Project Structure

```
├── main.tex                          # Dissertation LaTeX source
├── chapters/                         # Chapter files (content in main.tex)
├── figures/                          # Figures and diagrams
├── tables/                           # Tables
├── references/                       # Bibliography
├── appendices/                       # Appendix content
└── nos3/                             # NOS3 attack simulation framework
    ├── attacks/
    │   ├── telecommand-injection.py  # CCSDS telecommand injection attack
    │   ├── gps-spoofing.py           # GPS spoofing & telemetry replay
    │   └── simulated-attack-event.py # Attack event framework & supply-chain sim
    ├── configs/
    │   └── nos3-config.yaml          # NOS3 network & attack configuration
    ├── scripts/
    │   └── run-attacks.sh            # Attack orchestration script
    └── logs/                         # Generated attack logs (gitignored)
```

## Attack Scripts

All scripts support `--dry-run` for safe demonstration without a running NOS3 instance.

### Telecommand Injection
```bash
python3 nos3/attacks/telecommand-injection.py --mode single --target-cmd noop --dry-run
python3 nos3/attacks/telecommand-injection.py --mode flood --count 200 --delay 0.01 --dry-run
python3 nos3/attacks/telecommand-injection.py --multi-stage --dry-run
```

### GPS Spoofing
```bash
python3 nos3/attacks/gps-spoofing.py --mode gradual_drift --duration 60 --dry-run
python3 nos3/attacks/gps-spoofing.py --mode sudden_jump --lat 40.7128 --lon -74.0060 --dry-run
```

### Attack Event Framework
```bash
python3 nos3/attacks/simulated-attack-event.py --demo
python3 nos3/attacks/simulated-attack-event.py --scenario full_chain --evaluate
```

### Run All Attacks
```bash
./nos3/scripts/run-attacks.sh            # dry-run (default)
./nos3/scripts/run-attacks.sh --live     # against running NOS3
```

## Requirements

- Python 3.10+
- PyYAML (`pip install pyyaml`) — optional, only for `--config` flag
- LaTeX distribution (TeX Live / MacTeX) with TikZ and pgfplots

## Author

**Shrivatsa Deshpande**  
Supervisor: Dr Sana Belguith  
University of Bristol, 2026
