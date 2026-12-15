#%20TLS-GUARD
Defensive%20academic%20prototype:%20encrypted-traffic%20(TLS)%20metadata%20monitoring%20with%20Zeek%20(JA3/JA4/JA3S/JA4S%20+%20timing).

##%20What%20it%20does
-%20Live%20Zeek%20monitor%20on%20one%20Ubuntu%20VM%20interface%20(ens33),%20local%20dashboard%20at%20http://127.0.0.1:8765
-%20Flags%20beacon-like%20behaviour:%206+%20TLS%20flows%20to%20one%20server,%202-900%20s%20mean%20interval,%20CV%20<=%200.15
-%20Optional%20auto-block%20(OFF%20by%20default):%20nftables%20on%20the%20same%20VM,%2010-minute%20expiry,%20allowlist,%20manual%20unblock

##%20What%20it%20does%20NOT%20do
Not%20a%20validated%20malware%20detector.%20No%20payload%20decryption.%20Sees%20only%20traffic%20visible%20to%20this%20VM.%20Not%20a%20GNS3%20firewall.
Tested%20with%20harmless%20simulated%20beaconing%20only%20(no%20malware%20was%20run).

##%20Requirements
Ubuntu%2024.04,%20Zeek%208%20(zkg%20packages%20zeek/foxio/ja4-zeek-scripts,%20zeek/salesforce/ja3),%20nftables,%20Python%203.
Zeek%20is%20run%20with%20-C%20because%20the%20VM%20NIC%20uses%20checksum%20offloading.

##%20Install%20and%20run
1.%20sudo%20install%20-m%20755%20scripts/tlsguard-block.py%20/usr/local/bin/tlsguard-block
2.%20echo%20"$USER%20ALL=(root)%20NOPASSWD:%20/usr/local/bin/tlsguard-block"%20|%20sudo%20tee%20/etc/sudoers.d/tlsguard;%20sudo%20chmod%20440%20/etc/sudoers.d/tlsguard
3.%20mkdir%20-p%20~/tlsguard/scripts%20~/tlsguard/config;%20copy%20scripts/%20and%20config/%20there
4.%20eval%20"$(/opt/zeek/bin/zkg%20--user%20env)";%20python3%20~/tlsguard/scripts/TLS-GUARD_Dashboard.py
5.%20Optional:%20tick%20Auto-block,%20run%20python3%20~/tlsguard/tlsguard_blocker.py

##%20Files
scripts/%20(dashboard,%20offline%20detector,%20client,%20evaluation,%20launcher,%20blocker,%20root%20helper),%20config/%20(allowlist,%20watchlist),%20systemd/%20(services),%20docs/%20(report,%20screenshots)

##%20Screenshots
![Dashboard cue](docs/screenshots/Screenshot%20from%202026-12-15%2011-12-01.png)
![Block proof](docs/screenshots/Screenshot%20from%202026-12-15%2020-13-53.png)%20%20%20%20%20%20%20%20![Block proof](docs/screenshots/Screenshot%20from%202026-12-15%2011-11-50.png)
