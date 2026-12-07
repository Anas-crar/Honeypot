# Variable Frequency Drive (`vfd-drive`)

Simulated **Kestrel Drives KD-V500** industrial AC motor drive.

## Services & Ports
- **EtherNet/IP (`44818/tcp`):** Supports Encapsulation `ListIdentity` (`0x0063`), `ListServices` (`0x0004`), `RegisterSession` (`0x0065`), `UnregisterSession` (`0x0066`), and `SendRRData` (`0x006F`) CIP attribute reads (`0x0E`/`0x01`) and writes (`0x10`) with per-attacker-IP 1-hour state.
- **HTTP (`80/tcp`):** Drive keypad web console (`/`, `/status`, `/control`, `/system`, `/system/upload`, `/system/reboot`) synced live with EtherNet/IP state.

## Known Limits
- Implements explicit messaging (`SendRRData`) and identity discovery rather than cyclic Class 1 UDP I/O assemblies.
