#!/bin/bash
# Scenario 3: random 4-9 s gaps (evades the pure timing rule). Lab server only.
for i in $(seq 1 20); do curl -sk -m 3 -o /dev/null https://192.168.10.20:8443/; echo "S3 round $i exit=$? $(date +%T)"; sleep $((4 + RANDOM % 6)); done
