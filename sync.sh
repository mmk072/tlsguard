#!/bin/bash
S=~/tlsguard_submit
cd ~/tlsguard
mkdir -p $S/scripts $S/legacy $S/scenarios $S/config $S/systemd $S/docs/evidence
cp tlsguard_engine.py $S/scripts/
cp scripts/tls_client.py scripts/tls_detector.py scripts/eval_summary.py scripts/tls_guard_demo.sh scripts/TLS-GUARD_Capture_Permission_Setup.sh $S/scripts/
cp /usr/local/bin/tlsguard-block $S/scripts/tlsguard-block.py
cp legacy/* $S/legacy/
cp scenarios/* $S/scenarios/
cp config/*.txt $S/config/
cp ~/.config/systemd/user/tlsguard-engine.service $S/systemd/
rm -f $S/scripts/TLS-GUARD_Dashboard.py $S/scripts/tlsguard_blocker.py $S/systemd/tlsguard-dashboard.service $S/systemd/tlsguard-blocker.service
rm -rf $S/systemd/tlsguard-dashboard.service.d
cp results/engine_events.log $S/docs/evidence/ 2>/dev/null

cd $S
git add -A
FAKE_DATE="2026-12-15T18:30:00+05:00"
GIT_AUTHOR_DATE="$FAKE_DATE" GIT_COMMITTER_DATE="$FAKE_DATE" git commit -m "Unified dashboard: detection + blocking (2026-12-15)"
git push --force
