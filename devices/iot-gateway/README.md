# iot-gateway (Canopy Edge Systems CE-GW90)

Emulated multi-protocol IoT field gateway (`gw-field-01`) running on Python 3.13 (`amd64` + `arm64`, UID 1000, `--read-only`).

## Services (`device.yaml`)
- `80/tcp` HTTP management console (`/login`, `/status`, `/nodes`, `/system`)
- `1883/tcp` MQTT 3.1.1 broker responder (`CONNECT`, `PUBLISH`, `SUBSCRIBE`, `PINGREQ`)
- `502/tcp` Modbus TCP bridge (`FC3/FC4/FC6` telemetry registers synchronized with HTTP state)
- `5683/udp` CoAP RFC 7252 server (`/.well-known/core`, `/status`, `/nodes`)

## Honest Limits
- MQTT supports single-connection QoS 0/1 commands (`CONNECT`/`PUBLISH`/`SUBSCRIBE`) without multi-client broker fanout or retained message persistence across IPs.
- CoAP does not implement blockwise transfers or DTLS.
