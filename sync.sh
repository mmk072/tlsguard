#!/bin/bash
S=~/tlsguard_submit; mkdir -p $S/scripts $S/config $S/systemd $S/docs/evidence
cd ~/tlsguard/scripts && cp TLS-GUARD_Dashboard.py tls_detector.py tls_client.py eval_summary.py tls_guard_demo.sh TLS-GUARD_Capture_Permission_Setup.sh $S/scripts/
cp ~/tlsguard/tlsguard_blocker.py $S/scripts/
cp /usr/local/bin/tlsguard-block $S/scripts/tlsguard-block.py
cp ~/tlsguard/config/*.txt $S/config/
cp ~/.config/systemd/user/tlsguard-*.service $S/systemd/
cp -r ~/.config/systemd/user/tlsguard-dashboard.service.d $S/systemd/
cp ~/tlsguard/results/block_decisions.log $S/docs/evidence/block_decisions.txt 2>/dev/null
cp ~/tlsguard/results/normal_alerts.json ~/tlsguard/results/periodic_alerts.json $S/docs/evidence/ 2>/dev/null
cd $S && git add -A && git commit -m "Update $(date +%F_%T)" && git push
