# home-router (VantaLink Systems VR-840AX)

Emulated dual-band wireless router (`vr840-gw`) running on Python 3.13 (`amd64` + `arm64`, UID 1000, `--read-only`).

## Services (`device.yaml`)
- `80/tcp` HTTP web management (`/login`, `/status`, `/wireless`, `/dns`, `/system`)
- `53/udp` & `53/tcp` DNS responder (answers `.local` router/gateway names synthetically; returns `NXDOMAIN` for external lookups with zero outbound forwarding)
- `1900/udp` SSDP `M-SEARCH` discovery responder (rate-limited)
- `49152/tcp` UPnP IGD device description XML (`/rootDesc.xml`) & SOAP port-mapping handler

## Honest Limits
- Does not route traffic, forward real DNS queries upstream, or open real NAT/UPnP firewall holes.
- Firmware uploads hash and log metadata without unpacking or executing payloads.
