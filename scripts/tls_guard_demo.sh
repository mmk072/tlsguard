#!/usr/bin/env bash
set -euo pipefail

# Controlled, harmless lab validation only. This does not run malware.
BASE="$HOME/tlsguard"
SCRIPTS="$BASE/scripts"
RESULTS="$BASE/results"
PCAPS="$BASE/pcaps"
CLIENT="$SCRIPTS/tls_client.py"
DETECTOR="$SCRIPTS/tls_detector.py"
SERVER_URL="https://192.168.10.20:8443/"

printf '%s\n' 'TLS-GUARD Lab Validation' '1) Normal synthetic traffic' '2) Periodic synthetic traffic' '3) Both' 'q) Quit'
read -r -p 'Choose: ' choice
case "$choice" in
    1) scenarios=(normal) ;;
    2) scenarios=(periodic) ;;
    3) scenarios=(normal periodic) ;;
    q|Q) exit 0 ;;
    *) printf '%s\n' 'Invalid choice.'; exit 1 ;;
esac

for file in "$CLIENT" "$DETECTOR"; do
    if [[ ! -f "$file" ]]; then
        printf 'Required script not found: %s\n' "$file"
        exit 1
    fi
done
for tool in curl tcpdump zeek python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'Required command not found: %s\n' "$tool"
        exit 1
    fi
done

response=$(curl -kfsS --max-time 5 "$SERVER_URL") || {
    printf '%s\n' 'Kali HTTPS server did not respond. Start the local HTTPS service on Kali first.'
    exit 1
}
if [[ "$response" != 'TLS-GUARD local HTTPS test' ]]; then
    printf 'Unexpected server response: %s\n' "$response"
    exit 1
fi

sudo -v
mkdir -p "$RESULTS" "$PCAPS"
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
RUN_ROOT="$RESULTS/runs/$RUN_ID"
mkdir -p "$RUN_ROOT"

run_scenario() {
    local scenario="$1"
    local pcap="$PCAPS/$scenario.pcap"
    local zeek_dir="$RESULTS/${scenario}_zeek"
    local scenario_dir="$RUN_ROOT/$scenario"
    local capture_pid
    local client_status=0

    mkdir -p "$scenario_dir"
    rm -f "$pcap"
    rm -rf "$zeek_dir"
    sudo tcpdump -i any -U -w "$pcap" host 192.168.10.20 and port 8443 >"$scenario_dir/tcpdump.txt" 2>&1 &
    capture_pid=$!
    sleep 2
    if ! kill -0 "$capture_pid" 2>/dev/null; then
        cat "$scenario_dir/tcpdump.txt"
        return 1
    fi

    if python3 "$CLIENT" "$scenario"; then
        client_status=0
    else
        client_status=$?
    fi
    sleep 3
    sudo kill -INT "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" 2>/dev/null || true
    if [[ "$client_status" -ne 0 ]]; then
        printf 'Client failed for scenario: %s\n' "$scenario"
        return "$client_status"
    fi

    mkdir -p "$zeek_dir"
    (
        cd "$zeek_dir"
        # Built-in Zeek TLS/connection metadata; no zkg package-manager call.
        zeek -C -r "$pcap"
    )
    python3 "$DETECTOR" "$scenario"
    cp -f "$pcap" "$scenario_dir/$scenario.pcap"
    cp -f "$RESULTS/${scenario}_endpoint.csv" "$RESULTS/${scenario}_alerts.json" "$scenario_dir/"
    cp -r "$zeek_dir" "$scenario_dir/zeek"
    sha256sum "$scenario_dir/$scenario.pcap"
    python3 -m json.tool "$scenario_dir/${scenario}_alerts.json"
}

for scenario in "${scenarios[@]}"; do
    printf '\nRunning %s labelled synthetic scenario...\n' "$scenario"
    run_scenario "$scenario"
done
printf '\nLab validation finished. This was synthetic traffic, not malware. Evidence: %s\n' "$RUN_ROOT"

