# nas (Ironvault Storage IV-420R)

Emulated network-attached storage appliance (`iv420-nas`) running on Python 3.13 (`amd64` + `arm64`, UID 1000, `--read-only`).

## Services (`device.yaml`)
- `21/tcp` FTP control service (`USER`, `PASS`, `PWD`, `CWD`, `SIZE`, `STOR`/`DELE`/`MKD` logging) using shared FTP handler
- `80/tcp` HTTP management console (`/login`, `/status`, `/shares`, `/files`, `/system`) with per-IP virtual shares & SHA-256 upload hashing

## Honest Limits
- FTP implements control-channel commands only; passive data transfers report `425 Use passive data connection or web upload.` so only `21/tcp` and `80/tcp` need publishing.
- No real block device, SMB daemon, or filesystem writes occur on the host.
