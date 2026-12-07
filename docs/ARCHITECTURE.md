# TRAPSIG Architecture

TRAPSIG runs **four active honeypot devices at a time** (chosen from a catalog of **16 device definitions**) across four independent sensors (`pi`, `vm-a`, `vm-b`, `vm-c`), streaming telemetry directly to one **central VM** that detects attacks (`YAML Rules + ML Classifier + Anomaly Detector`) and drives per-IP **Adaptive Defence** (`Thompson Sampling` contextual bandit).

```mermaid
flowchart LR
  ATK["Attacker Computer / Lab Probe<br/>(Wi-Fi Lab Subnet)"]
  subgraph SENSORS["Lab Sensors (4 active devices at once, 1 per sensor)"]
    PI["Raspberry Pi (arm64)<br/>Lab IP via Wi-Fi<br/>trapsig-sensor + Filebeat"]
    VMA["Sensor VM A (amd64)<br/>Host-Only 192.168.56.11<br/>Lab IP bridged Wi-Fi"]
    VMB["Sensor VM B (amd64)<br/>Host-Only 192.168.56.12<br/>Lab IP bridged Wi-Fi"]
    VMC["Sensor VM C (amd64)<br/>Host-Only 192.168.56.13<br/>Lab IP bridged Wi-Fi"]
    C1["Device Container<br/>(UID 1000, --read-only,<br/>br-trapsig isolated,<br/>--dns 127.0.0.1)"]
  end

  subgraph MAINPC["Main PC (Windows 11 Home)"]
    BR["Browser Dashboard<br/>http://192.168.56.10:3000"]
    subgraph CENTRAL["Central VM (trapsig-central, Host-Only 192.168.56.10)"]
      WEB["Next.js Web (:3000 Host-Only)"]
      ADMIN["Admin API (:8000 Host-Only)<br/>Rules (25), ML, Anomaly, Bandit"]
      SAPI["Sensor API (:8443 TLS / mTLS)<br/>/_bulk ingest + /heartbeat"]
      ES["Elasticsearch 8.19.26<br/>(:9200 Loopback only)"]
    end
  end

  ATK -->|"Device ports only (e.g. 21/22/23/53/80/102/502/554/...)"| PI
  ATK -->|"Device ports only"| VMA
  ATK -->|"Device ports only"| VMB
  ATK -->|"Device ports only"| VMC
  PI --- C1
  VMA --- C1
  VMB --- C1
  VMC --- C1

  PI -->|"HTTPS :8443 Filebeat /_bulk + mTLS heartbeat (Lab Wi-Fi)"| SAPI
  VMA -->|"HTTPS :8443 Filebeat /_bulk + mTLS heartbeat (Host-Only)"| SAPI
  VMB -->|"HTTPS :8443 Filebeat /_bulk + mTLS heartbeat (Host-Only)"| SAPI
  VMC -->|"HTTPS :8443 Filebeat /_bulk + mTLS heartbeat (Host-Only)"| SAPI

  BR -->|"Host-Only 192.168.56.10:3000"| WEB
  WEB --> ADMIN
  ADMIN --> ES
  SAPI --> ES
```

## Security & Network Boundaries
- **Management isolation:** Dashboard (`192.168.56.10:3000`), Admin API (`192.168.56.10:8000`), Elasticsearch (`127.0.0.1:9200`), and VM SSH (`192.168.56.10–.13:22`) are bound only to the VirtualBox Host-Only network (`enp0s8`) or loopback, never exposed on the bridged lab Wi-Fi interface.
- **Sensor container containment:** Each device runs in a hardened container (`USER 1000:1000`, `--read-only`, `--cap-drop ALL`, `--dns 127.0.0.1`, `--network trapsig-isolated`), with `DOCKER-USER` and `INPUT` firewall drops blocking outbound internet access, inter-LAN connections, and host management access while allowing return replies.
- **Data & adaptation pipeline:** Device logs (`schema_version 1.0` JSONL) flow via Filebeat disk queue (`512 MB` spool) to `Sensor API :8443 /_bulk` -> Elasticsearch -> `Rules (R01–R25) + LogisticRegression + IsolationForest` -> `Beta Thompson Sampling Bandit` -> per-IP `/app/policy/actions.json` synced via sensor heartbeats.

See [SETUP.md](../SETUP.md) for installation and [DEMO.md](../DEMO.md) for live demonstration steps.
