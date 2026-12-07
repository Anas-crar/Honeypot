# office-printer (Quillmark Imaging QM-M550dn)

Emulated enterprise network printer (`qm550-prt`) running on Python 3.13 (`amd64` + `arm64`, UID 1000, `--read-only`).

## Services (`device.yaml`)
- `161/udp` SNMPv1/v2c printer MIB (`sysDescr`, `sysName`, Printer-MIB display, toner level, page count; supports `SetRequest` on display text)
- `80/tcp` HTTP embedded print server (`/login`, `/status`, `/jobs`, `/system`)
- `21/tcp` FTP spool/firmware control channel (shared FTP handler)
- `9100/tcp` Raw JetDirect / PJL port (`@PJL INFO ID`, `STATUS`, `PAGECOUNT`, and bounded print job capture)

## Honest Limits
- Does not render PostScript/PCL documents or persist submitted raw print payloads beyond job metadata (`name`, `bytes`).
- FTP supports control commands only (`425` on passive data transfers).
