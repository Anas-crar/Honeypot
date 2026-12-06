# TRAPSIG Event & System Log Schema (`schema_version: "1.0"`)

All honeypot device containers emit newline-delimited JSON (`events.jsonl`) conforming to Section 9 of [BUILD_SPEC.md](BUILD_SPEC.md).

## 1. Required Fields (Attack / Device Telemetry -> `trapsig-events-YYYY.MM.dd`)

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | string | Fixed `"1.0"` |
| `event_id` | string (UUIDv4) | Unique ID used as Elasticsearch `document_id` to prevent duplicates on retry |
| `event_time` | string (ISO-8601 UTC) | Timestamp when the device observed the interaction (e.g. `2026-12-06T15:30:00.123456Z`) |
| `sensor_id` | string | Sensor identifier (`pi`, `vm-a`, `vm-b`, `vm-c`) |
| `device_id` | string | Device folder identifier (`ip-camera`, etc.) |
| `device_ip` | string (IP) | Sensor's lab IP where the device is listening |
| `src_ip` | string (IP) | Real remote attacker/client IP address |
| `src_port` | integer | Remote source port (`0..65535`) |
| `dst_port` | integer | Target device port (`1..65535`) |
| `transport` | string | `"tcp"` or `"udp"` |
| `protocol` | string | Protocol name (`"http"`, `"rtsp"`, `"ssh"`, `"telnet"`, `"modbus"`, etc.) |
| `connection_id` | string | Per-connection correlation identifier |
| `event_type` | string | One of: `connect`, `disconnect`, `auth_attempt`, `command`, `http_request`, `read`, `write`, `upload_attempt`, `download_attempt`, `error` |
| `outcome` | string | One of: `"success"`, `"failure"`, `"unknown"` |

### Centrally Set Field
- `received_time` (ISO-8601 UTC): Set by Logstash upon ingestion (`@timestamp` copied to `received_time`).

## 2. Optional Fields (Omitted When Not Applicable)

Attacker-supplied strings are stripped of ASCII control characters (`\x00-\x1f`, `\x7f`) and capped before logging:

| Field | Max Length | Applies To |
| --- | --- | --- |
| `username` | 128 | `auth_attempt` |
| `password` | 128 | `auth_attempt` |
| `command` | 512 | `command`, protocol actions |
| `method` | 16 | `http_request`, `rtsp` (`GET`, `POST`, `OPTIONS`, ...) |
| `path` | 512 | `http_request`, `rtsp`, `upload_attempt`, `download_attempt` |
| `user_agent` | 256 | `http_request`, `rtsp` |
| `details` | 1024 | Structured/summarized context |
| `policy_action` | 32 | Applied adaptive action (Stage 5+) |
| `policy_id` | 64 | Decision/policy identifier (Stage 5+) |

## 3. Dead-Letter & System Indices
- **Malformed telemetry:** Routed by Logstash to `trapsig-dead-letter-YYYY.MM.dd` with the original payload preserved.
- **Sensor health & swap events:** Written by Central API to `trapsig-system-YYYY.MM.dd` (never shown as attacks).
