# Air Handling Unit (`air-handler`)

Simulated **Northwind HVAC NW-AHU30** rooftop air handling controller.

## Services & Ports
- **BACnet/IP (`47808/udp`):** Rate-capped (`15` pps/IP) and reply-size-capped (`1024` bytes) BVLC/NPDU/APDU responder supporting `Who-Is` -> `I-Am`, `ReadProperty`, and `WriteProperty` with per-attacker-IP 1-hour state.
- **HTTP (`80/tcp`):** HVAC web interface (`/`, `/status`, `/control`, `/system`, `/system/upload`, `/system/reboot`) synced live with BACnet properties.

## Known Limits
- Implements BACnet/IP `Who-Is`, `ReadProperty`, and `WriteProperty` on core Analog Value / Analog Input / Device objects; full COV subscriptions and segmented APDUs are not emulated.
