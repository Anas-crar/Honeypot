# Edge Analytics Server (`edge-server`)

Simulated **Bramble Compute BC-220G** Linux analytics edge gateway.

## Services & Ports
- **SSH (`22/tcp`):** Managed by pinned **`cowrie==3.1.3`** (`BSD-3-Clause`), configured dynamically with unique per-container generated RSA/Ed25519 host keys, OpenSSH 9.2p1 banner/ciphers/kex, stripped defaults in `/etc/hosts` and `/proc/version`, and live `userdb.txt` credentials.
- **Redis (`6379/tcp`):** Bounded RESP2 server supporting `PING`, `AUTH`, `INFO`, `KEYS`, `GET`, `SET`, `DEL`, and `CONFIG GET`, backed by per-attacker-IP isolated key-value storage.
- **HTTP (`80/tcp`):** Web console (`/`, `/status`, `/datastore`, `/system`, `/system/upload`, `/system/reboot`) synced live with that attacker IP's Redis cache.

## Known Limits
- Redis persistence (`RDB`/`AOF`), clustering, and Lua `EVAL` scripting are intentionally omitted.
- Telemetry cache writes, bundle uploads (hashed via SHA-256 and discarded), and gateway reboots (`503`) remain isolated per attacker IP for 1 hour.
