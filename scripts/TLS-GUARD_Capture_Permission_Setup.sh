#!/usr/bin/env bash
set -euo pipefail

# Grants Zeek only the raw-socket capability required for live packet capture.
# It avoids asking sudo for a password from a browser-triggered worker.
ZEEK_BIN="$(command -v zeek || true)"
if [[ -z "$ZEEK_BIN" ]]; then
  echo "Zeek was not found on PATH. Activate the Zeek environment, then retry."
  exit 1
fi
if ! command -v setcap >/dev/null 2>&1; then
  echo "The setcap utility is missing (usually provided by libcap2-bin)."
  echo "Install it using Ubuntu's Software app, then run this helper again."
  exit 1
fi

if [[ "${1:-}" == "--remove" ]]; then
  sudo setcap -r "$ZEEK_BIN"
  echo "Removed Zeek file capabilities from $ZEEK_BIN"
else
  echo "This grants CAP_NET_RAW and CAP_NET_ADMIN to Zeek only, for live capture on this VM."
  echo "It does not block traffic or grant firewall control."
  sudo setcap cap_net_raw,cap_net_admin=ep "$ZEEK_BIN"
  getcap "$ZEEK_BIN"
fi

