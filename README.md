# TLS-GUARD

Defensive academic prototype for encrypted-traffic (TLS) metadata monitoring and automated blocking using Zeek (JA3/JA4/JA3S/JA4S + timing behavior).

## What It Does
- **Unified Live Engine (`scripts/tlsguard_engine.py`):** Runs Zeek live on `ens33` and serves the control dashboard at `http://127.0.0.1:8765`.
- **Behavioral Detection Logic:** Scores each destination server by analyzing regular periodic timing (low Coefficient of Variation `CV`) and burst density (**8 or more TLS handshakes within 2 minutes / 120 seconds** to one server).
- **Automated `nftables` Blocking:** Supports one-click toggle auto-blocking and manual unblock directly from the dashboard with allowlist protection and timed expiry.
- **Simulated Attack Scenarios (`scenarios/`):** Includes `s1_curl_beacon.sh`, `s2_chrome_impersonation.py`, and `s3_jitter_beacon.sh` to evaluate standard, fingerprint-spoofed, and jittered beaconing.

## Install and Run
1. `sudo install -m 755 scripts/tlsguard-block.py /usr/local/bin/tlsguard-block`
2. `echo "$USER ALL=(root) NOPASSWD: /usr/local/bin/tlsguard-block" | sudo tee /etc/sudoers.d/tlsguard && sudo chmod 440 /etc/sudoers.d/tlsguard`
3. `python3 ~/tlsguard/tlsguard_engine.py` (or start via `systemd/tlsguard-engine.service`)
4. Open `http://127.0.0.1:8765` to monitor live flows, toggle auto-block, or unblock servers.

## Test Scenarios
- `bash scenarios/s1_curl_beacon.sh` — Periodic curl TLS beacon
- `python3 scenarios/s2_chrome_impersonation.py` — Chrome TLS fingerprint spoofing test
- `bash scenarios/s3_jitter_beacon.sh` — Jittered interval beacon test

## System Architecture

![System Architecture](docs/screenshots/architecture.png)

## Screenshots

### Dashboard Cue
![Dashboard cue](docs/screenshots/Screenshot%20from%202026-12-15%2011-12-01.png)

### Block Proof 1
![Block proof 1](docs/screenshots/Screenshot%20from%202026-12-15%2020-13-53.png)

### Block Proof 2
![Block proof 2](docs/screenshots/Screenshot%20from%202026-12-16%2021-10-40.png)
