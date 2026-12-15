# TLS-GUARD
Defensive academic prototype: encrypted-traffic (TLS) metadata monitoring with Zeek (JA3/JA4/JA3S/JA4S + timing).

## What it does
- Live Zeek monitor on one Ubuntu VM interface (ens33), local dashboard at http://127.0.0.1:8765
- Flags beacon-like behaviour: 6+ TLS flows to one server, 2-900 s mean interval, CV <= 0.15
- Optional auto-block (OFF by default): nftables on the same VM, 10-minute expiry, allowlist, manual unblock

## What it does NOT do
Not a validated malware detector. No payload decryption. Sees only traffic visible to this VM. Not a GNS3 firewall.
Tested with harmless simulated beaconing only (no malware was run).

## Requirements
Ubuntu 24.04, Zeek 8 (zkg packages zeek/foxio/ja4-zeek-scripts, zeek/salesforce/ja3), nftables, Python 3.
Zeek is run with -C because the VM NIC uses checksum offloading.

## Install and run
1. sudo install -m 755 scripts/tlsguard-block.py /usr/local/bin/tlsguard-block
2. echo "$USER ALL=(root) NOPASSWD: /usr/local/bin/tlsguard-block" | sudo tee /etc/sudoers.d/tlsguard; sudo chmod 440 /etc/sudoers.d/tlsguard
3. mkdir -p ~/tlsguard/scripts ~/tlsguard/config; copy scripts/ and config/ there
4. eval "$(/opt/zeek/bin/zkg --user env)"; python3 ~/tlsguard/scripts/TLS-GUARD_Dashboard.py
5. Optional: tick Auto-block, run python3 ~/tlsguard/tlsguard_blocker.py

## Files
scripts/ (dashboard, offline detector, client, evaluation, launcher, blocker, root helper), config/ (allowlist, watchlist), systemd/ (services), docs/ (report, screenshots)

## Screenshots

### Dashboard Cue
![Dashboard cue](<docs/screenshots/Screenshot from 2026-12-15 11-12-01.png>)

### Block Proof 1
![Block proof 1](<docs/screenshots/Screenshot from 2026-12-15 20-13-53.png>)

### Block Proof 2
![Block proof 2](<docs/screenshots/Screenshot from 2026-12-15 11-11-50.png>)
