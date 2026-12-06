# TRAPSIG Progress

**Current Stage:** Stage 5 complete (`demo-1`); ready for Stage 6 planning

## Stage Status
- **Stage 0:** Done (`8384370`). Hardware/network proof recorded in [DECISIONS.md](DECISIONS.md).
- **Stage 1:** Done (`4ef58de`). Smallest full loop verified on Main PC + Pi 4B.
- **Stage 2:** Done (`3b4f053`). `ip-camera` upgraded to Section 8 realism across `pi` (`arm64`) and `vm-a` (`amd64`), plus `devices/_template` and `THIRD_PARTY.md`.
- **Stage 3:** Done (`086a16d`). Provisioned all 3 sensor VMs (`vm-a`, `vm-b`, `vm-c`), added `devices/_shared/`, built `dvr-recorder`, `industrial-plc`, and `edge-server`, added **Apply Demo Set** + compatibility checks, and ran all 4 demo-set devices simultaneously.
- **Stage 4:** Done (`b2171ed`). Direct Filebeat ingest (Logstash removed, Central VM shrunk to 3 GB), 20 YAML rules, session detection, Investigate/Overview/Settings UI, and simulator CLI.
- **Stage 5 (`demo-1`):** Done. Contextual bandit learner (`Beta` Thompson Sampling), documented reward formula (`docs/REWARD_FORMULA.md`), per-IP enforcement (`observe`, `tarpit`, `deny_auth`, `read_only`, `quarantine`), sensor heartbeat confirmations, `Adaptive Defence` UI, `DEMO.md`, and `trapsig_sim.py demo` verified **3× in a row from reset state on hardware**.
- **Stage 6:** Not started
- **Stage 7:** Not started
- **Stage 8:** Not started
- **Stage 9:** Not started
