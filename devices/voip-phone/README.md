# voip-phone (Clearline Telecom CL-410P)

Emulated enterprise SIP desk phone (`cl410-sip01`) running on Python 3.13 (`amd64` + `arm64`, UID 1000, `--read-only`).

## Services (`device.yaml`)
- `5060/udp` SIP/2.0 responder (`OPTIONS`, `REGISTER`, `INVITE`, rate-limited)
- `69/udp` TFTP read-only provisioning responder (`cl410.cfg`, `{hostname}.cfg`, `dialplan.xml`; single bounded block with path-traversal and `WRQ` rejection)
- `80/tcp` HTTP web management console (`/login`, `/status`, `/sip`, `/system`)

## Honest Limits
- Does not establish RTP media streams or place real VoIP calls.
- Provisioning configs served over TFTP exclude administrative web passwords and fit within a single UDP block (`< 512` bytes).
