# IP Camera (`ip-camera`)

Simulated **Kestrel Vision KV-240HD** embedded network camera.

## Services & Ports
- **HTTP (`80/tcp`):**
  - Web sign-in console (`/`, `/login`, `/logout`)
  - Live view dashboard (`/status`) with auto-refreshing `/snapshot.jpg` (live-generated JPEG with changing UTC timestamp and OSD overlay)
  - Camera settings (`/settings`), network configuration (`/network`), firmware upload (`/system/upload`), and simulated reboot (`/system/reboot`)
- **RTSP (`554/tcp`):**
  - Control protocol (`OPTIONS`, `DESCRIBE`, `SETUP`, `PLAY`, `TEARDOWN`) enforcing Basic authentication matched to `effective_settings` credentials

## Realism & Safety Design
- **Per-IP isolated state (`AttackerStateStore`):** Camera name, OSD label, resolution, bitrate, NTP server, hostname, optional web password changes, and temporary `503` reboot unavailability are isolated per source IP (1-hour TTL, size-capped). Nothing ever changes the real sensor host or another source IP.
- **Firmware uploads:** Parsed strictly in memory up to `limits.max_body_bytes` (16 KiB), logged (`upload_attempt` with filename, byte size, and SHA-256), and discarded immediately without opening or saving the payload.
- **Live settings reload:** Overriding `hostname`, `serial`, or `credentials` from the dashboard updates both the HTTP console and RTSP authentication without editing files inside the device code.

## Nmap Verification
Nmap scan output (`nmap -sV -sC` and UDP check from `trapsig-vm-a` and Raspberry Pi `pi`) will be saved to `nmap.txt` once hardware verification is complete.

## Honest Limits (Section 8.3)
- Runs on the Linux TCP/IP stack; OS-level fingerprinting (`nmap -O`) will reflect Linux, which is plausible for embedded IP cameras.
- VirtualBox Wi-Fi bridging on sensor VMs shares the host Wi-Fi adapter MAC address; only the physical Pi presents a randomized locally administered Wi-Fi MAC (`02:xx:xx:xx:xx:xx`).
- RTSP implements control negotiation and SDP metadata only; RTP live H.264 video packet streaming is not implemented.
- Reboot unavailability, camera settings changes, and firmware uploads are simulated only and make no real firmware or OS changes.
- Emulated HTTP endpoints do not support ONVIF SOAP/WS-Discovery or PTZ hardware control.
