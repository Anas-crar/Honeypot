# workstation (Bramble Compute BC-WS50)

Emulated Linux-based engineering workstation (`eng-ws-01`) running on Python 3.13 (`amd64` + `arm64`, UID 1000, `--read-only`).

## Services (`device.yaml`)
- `22/tcp` Cowrie SSH (full fake shell exploration, custom host keys, `/etc/hosts` and `/proc/version` stripped of Cowrie defaults)
- `3389/tcp` RDP auth-probe capture only (X.224 handshake & `mstshash` capture, no remote desktop)
- `5900/tcp` VNC auth-capture only (RFB `003.008` Security Type 2 using shared VNC handler, no remote desktop)

## Honest Limits
- Per spec Section 8.1, RDP (`3389`) and VNC (`5900`) only capture login/negotiation attempts and provide no remote desktop; after-login exploration runs over SSH (`22`).
- Cowrie enforces SSH authentication against `device.yaml` overrides (`userdb.txt`) while RDP and VNC enforce per-IP `deny_auth`, `tarpit`, and `quarantine` policies.
