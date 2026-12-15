#!/usr/bin/env python3
# Scenario 2: Chrome-looking TLS fingerprint, machine-like behaviour. Lab server only.
import random, time
from curl_cffi import requests
for i in range(1, 15):
    try:
        r = requests.get("https://192.168.10.20:8443/", impersonate="chrome", verify=False, timeout=3)
        print("S2 round", i, "status", r.status_code, time.strftime("%T"), flush=True)
    except Exception as e:
        print("S2 round", i, "failed", str(e)[:60], flush=True)
    time.sleep(7 + random.uniform(-0.2, 0.2))
