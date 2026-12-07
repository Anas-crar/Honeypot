# Smart Building Controller (`building-controller`)

Simulated **Strata Building Systems SB-BC400** BACnet/CoAP/Modbus BMS controller.

## Services & Ports
- **CoAP (`5683/udp`):** Rate-capped (`15` pps/IP) and reply-size-capped (`1024` bytes) RFC 7252 server supporting `GET /.well-known/core`, `GET /status`, and `PUT`/`POST /control` with per-attacker-IP 1-hour state.
- **Modbus/TCP (`502/tcp`):** Supports `FC1`, `FC3`, `FC5`, and `FC6` synced with the same per-IP BMS zone state.
- **HTTP (`80/tcp`):** Building management console (`/`, `/status`, `/control`, `/system`, `/system/upload`, `/system/reboot`) synced live with CoAP and Modbus.

## Known Limits
- Implements core CoAP CON/NON GET/PUT/POST and Modbus FC1/FC3/FC5/FC6 rather than DTLS-encrypted CoAP or blockwise transfers.
