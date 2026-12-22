# Endpoint change engineering notes

Verification in this source-only environment: Python syntax check of the modified Linux provision/install scripts; syntax check of JSON policy; static inspection for standard-port origin, explicit install socket 443 and manifest signature requirement. Windows PowerShell 7, Linux binaries, real certificate-backed network connections and the full Rust dependency toolchain were unavailable to run in this environment. This package contains **source**, not newly built or executable production installers.

Important: Existing `quality/web_linux_acceptance.py` and `quality/web_linux_upgrade.py` continue to target `127.0.0.1:8443` for disposable legacy test fixtures. Production provisioning and installation bind 443, so those tests must be adapted to the new deployment path before claiming full regression PASS. Never use a port-443 regression process on a public interface. The Hub and browser code are unchanged.

Rollout gate: have an administrator sign a new policy and distribute it via trusted management; validate cryptographic signature rejection, stale revision rejection, new-Hub DNS and certificate SAN, client ID and enrollment continuity, Host and Full reconnection, Web bookmark, and end-to-end attended and unattended authorization. Do not claim automatic endpoint failover from stored secondary URLs.

M37 security tightening: both classical RSA and ML-DSA-87 signatures are mandatory
for endpoint updates. OpenSSL 3.5+ is a new managed prerequisite on Windows
and Linux. The actual M37 Rust Hub/Windows clients have not been compiled
or interop-tested in this source-only environment. Do not interpret the older
source-only M36 statement above as a current full-stack security validation.
