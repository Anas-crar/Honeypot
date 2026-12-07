# Fuel Tank Gauge (`tank-gauge`)

Simulated **Brimstone Metrology BM-TG200** automated tank gauge (ATG).

## Services & Ports
- **ATG Serial-Over-TCP (`10001/tcp`):** Supports SOH-prefixed and plain inventory/alarm/setup commands (`I20100` in-tank inventory, `I20200` delivery report, `I20300` alarms, `S601NN<name>` tank label change, `S602NN<pct>` high-level alarm threshold) with per-attacker-IP 1-hour isolated state.
- **HTTP (`80/tcp`):** Forecourt gauge console (`/`, `/status`, `/control`, `/system`, `/system/upload`, `/system/reboot`) synced live with ATG `10001/tcp` and `effective_settings`.

## Known Limits
- Implements core `I20100`–`I20300` and `S601`/`S602` commands; full binary checksummed console dump history is not emulated.
