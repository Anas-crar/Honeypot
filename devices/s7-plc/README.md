# Modular Automation PLC (`s7-plc`)

Simulated **Vektor Controls VK-S740** modular industrial controller.

## Services & Ports
- **S7comm / ISO-TSAP (`102/tcp`):** Supports TPKT/COTP (`CR`/`CC`/`DT`) and S7comm Setup Communication (`0xF0`), Read Var (`0x04`), Write Var (`0x05`) for DB1 & Markers, and SZL identity (`0x00`) with per-attacker-IP 1-hour state.
- **SNMPv1/v2c (`161/udp`):** Rate-capped (`15` pps/IP) and reply-size-capped (`1024` bytes) responder supporting `GetRequest`, `GetNextRequest`, and `SetRequest` over MIB-2 `system` OIDs (`1.3.6.1.2.1.1.1.0`–`1.6.0`).
- **HTTP (`80/tcp`):** Engineering console (`/`, `/status`, `/control`, `/system`, `/system/upload`, `/system/reboot`) synced with S7 DB1 state and `effective_settings` credentials.

## Known Limits
- S7comm implements DB1/Marker reads & writes and identity SZLs; full STEP7 block download/upload bytecode execution is not implemented.
- SNMP implements MIB-2 `system` tree reads/writes rather than full vendor private MIBs.
