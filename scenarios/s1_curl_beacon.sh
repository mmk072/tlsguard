#!/bin/bash
# Scenario 1: fixed 6-second beacon (curl). Lab server only.
for i in $(seq 1 12); do curl -sk -m 3 -o /dev/null https://192.168.10.20:8443/; echo "S1 round $i exit=$? $(date +%T)"; sleep 6; done
