# IP Camera (`ip-camera`)

Simulated **Kestrel Vision KV-240HD** embedded network camera.

## Services & Ports
- **HTTP (`80/tcp`):** Web login console (`/`), authentication (`/login`, `/logout`), status overview (`/status`), and snapshot endpoint (`/snapshot.jpg`).
- **RTSP (`554/tcp`):** Basic RTSP control handler (`OPTIONS`, `DESCRIBE`, `SETUP`, `PLAY`, `TEARDOWN`).

## What an Attacker Can Do (Stage 1 Basic)
- Visit the camera login page and attempt credentials (`credentials` read from `device.yaml` / central overrides).
- After login, view camera metadata and fetch `/snapshot.jpg`.
- Probe RTSP port `554` (`OPTIONS` / `DESCRIBE`).

## Known Limits (Stage 1)
- `/snapshot.jpg` serves a static minimal JPEG frame in Stage 1 (dynamic timestamped JPEG and settings persistence are scheduled for Stage 2).
- RTSP responds to control verbs without streaming live video packets.
- No real shell, filesystem write access, or outbound network access exists.
