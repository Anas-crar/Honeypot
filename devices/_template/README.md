# Device Template (`_template`)

Copy this directory when adding a new device under `devices/<device-id>/`.

## Checklist Before Marking a New Device Done
1. Update `device.yaml` with an invented vendor, model, firmware, serial, hostname, services/ports, default credentials, and input/connection limits.
2. Implement at least three meaningful interactive capabilities or protocol commands after login/connection with bounded 1-hour per-IP fake state (`AttackerStateStore`).
3. Ensure every protocol/service reads credentials and identity from `TRAPSIG_SETTINGS_FILE` (`effective_settings.yaml`) with zero hard-coded overrides.
4. Expose only the ports listed in `device.yaml` and drop container privileges to a non-root user.
5. Verify automated tests pass (schema v1.0, login override across all services, malformed/oversized/slow input resilience, and zero forbidden tells).
6. Run `nmap -sV -sC` and port checks from the attacker machine on both the Pi and a sensor VM and save output in `nmap.txt`.
