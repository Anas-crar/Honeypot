# Network Video Recorder (`dvr-recorder`)

Simulated **Helios Security HV-1608N** 16-channel network video recorder.

## Services & Ports
- **Telnet (`23/tcp`):** Managed by pinned **`cowrie==3.1.3`** (`BSD-3-Clause`), configured dynamically from `effective_settings.yaml` (`hostname`, `userdb.txt`, fake `/etc/hosts` and `/proc/version`, kernel identity).
- **HTTP (`80/tcp`):** Web console (`/`, `/status`, `/snapshot.jpg?ch=1..16`, `/storage`, `/network`, `/system`, `/system/upload`, `/system/reboot`).
- **RTSP (`554/tcp`):** Basic-authenticated RTSP control (`OPTIONS`, `DESCRIBE`, `SETUP`, `PLAY`, `TEARDOWN`) synced with live credentials.

## Known Limits
- Live MJPEG/H.264 RTP streaming is not implemented; `/snapshot.jpg` serves live-timestamped JPEG frames.
- Storage retention, RAID re-index, firmware upload (hashed in memory via SHA-256 and discarded), and reboot `503` unavailability are simulated per attacker IP (1-hour TTL) and never modify the sensor host.
- OS TCP/IP fingerprinting reflects Linux, matching embedded Linux NVR appliances.
