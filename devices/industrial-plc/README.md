# Line Controller PLC (`industrial-plc`)

Simulated **Alder Automation AA-M400** industrial process line controller.

## Services & Ports
- **Modbus/TCP (`502/tcp`):** Supports function codes `1, 2, 3, 4, 5, 6, 15, 16` and `43/14` (Read Device Identification) with per-attacker-IP isolated coils (`0..15`) and holding registers (`0..15`).
- **HTTP (`80/tcp`):** Operator HMI (`/`, `/status`, `/registers`, `/system`, `/system/upload`, `/system/reboot`) synced live with that attacker IP's Modbus registers/coils.
- **FTP (`21/tcp`):** Control-channel FTP (`USER`, `PASS`, `SYST`, `FEAT`, `PWD`, `CWD`, `QUIT`, plus logging `STOR`/`RETR`/`LIST` attempts) synced with `effective_settings` credentials.

## Known Limits
- Because only listed port `21/tcp` is exposed on the sensor lab IP, FTP passive/active data sockets are not opened; control-channel authentication and transfer commands are logged cleanly.
- Coil/register writes, ladder-logic uploads (hashed in memory via SHA-256 and discarded), and warm resets (`503` HTTP / Modbus Busy) affect only that attacker IP's 1-hour state.
