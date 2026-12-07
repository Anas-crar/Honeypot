# Operator HMI Panel (`hmi-panel`)

Simulated **Alder Automation AA-HMI70** touchscreen operator panel.

## Services & Ports
- **VNC (`5900/tcp`):** Implements RFB `003.008` handshake and `VNCAuth` challenge-response logging (`auth_attempt`) without providing a remote desktop.
- **HTTP (`80/tcp`):** Interactive operator web HMI (`/`, `/status`, `/control`, `/system`, `/system/upload`, `/system/reboot`) with per-attacker-IP 1-hour state and `effective_settings` credential sync.

## Known Limits
- Per project specification, VNC captures authentication attempts only and does not expose a live framebuffer or desktop session.
