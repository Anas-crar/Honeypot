# TRAPSIG Progress

**Current Stage:** Stage 8 complete; ready for Stage 9 planning

## Stage Status
- **Stage 0:** Done (`8384370`). Hardware/network proof recorded in [DECISIONS.md](DECISIONS.md).
- **Stage 1:** Done (`4ef58de`). Smallest full loop verified on Main PC + Pi 4B.
- **Stage 2:** Done (`3b4f053`). `ip-camera` upgraded to Section 8 realism across `pi` (`arm64`) and `vm-a` (`amd64`), plus `devices/_template` and `THIRD_PARTY.md`.
- **Stage 3:** Done (`086a16d`). Provisioned all 3 sensor VMs (`vm-a`, `vm-b`, `vm-c`), added `devices/_shared/`, built `dvr-recorder`, `industrial-plc`, and `edge-server`, added **Apply Demo Set** + compatibility checks, and ran all 4 demo-set devices simultaneously.
- **Stage 4:** Done (`b2171ed`). Direct Filebeat ingest (Logstash removed, Central VM shrunk to 3 GB), 20 YAML rules, session detection, Investigate/Overview/Settings UI, and simulator CLI.
- **Stage 5 (`demo-1`):** Done (`208942c`). Contextual bandit learner (`Beta` Thompson Sampling), documented reward formula (`docs/REWARD_FORMULA.md`), per-IP enforcement (`observe`, `tarpit`, `deny_auth`, `read_only`, `quarantine`), sensor heartbeat confirmations, `Adaptive Defence` UI, `DEMO.md`, and `trapsig_sim.py demo` verified **3× in a row from reset state on hardware**.
- **Stage 6:** Done. Supervised `LogisticRegression` classifier (`ml/`) with top contributing features, benign-only `IsolationForest` anomaly detector (`anomaly/`) emitting low-severity `"unusual behaviour"` when alone, combined engine agreement (`rules + ml + anomaly`), one-command trainer (`python -m detection.train`) with stratified whole-run split + promotion gate + [MODEL_REPORT.md](MODEL_REPORT.md), rules-only fallback verified when `/var/lib/trapsig/models` is removed, and `demo-1` (`plc-tamper`) re-verified on hardware.
- **Stage 7:** Done (`2ad3968`). Skipped live Conpot container build (approved in [DECISIONS.md](DECISIONS.md)); built `s7-plc`, `tank-gauge`, `vfd-drive`, `air-handler`, `building-controller`, and `hmi-panel` on `_shared/` + `SharedHttpDevice`, added `UdpRateLimiter`, `building-attack` scenario, and rules `R21`–`R24`. Local tests (`71 passed`) and owner hardware verification recorded in [DECISIONS.md](DECISIONS.md).
- **Stage 8:** Done. Added `_shared/protocols.py` (`FTP`, `VNC`, `SNMP`, `CoAP`/`Modbus` shared helpers), built `home-router`, `iot-gateway`, `nas`, `office-printer`, `voip-phone`, and `workstation` (all 16 devices complete), added non-HTTP RDP `preflight`, `R25`, and 16-device lab retraining (`ml-20261207-094825`, `anom-20261207-094825`). Local suite (`79 passed`) and owner hardware verification (retrain, 6 Nmap reports, `doctor.sh` `9/9`, `demo-1` pass; 4 remaining Pi `arm64` swaps deferred by owner) recorded in [DECISIONS.md](DECISIONS.md).
- **Stage 9:** Not started
