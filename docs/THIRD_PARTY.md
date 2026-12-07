# Third-Party Components

Pinned versions, licences and usage across TRAPSIG.

## Virtualization, OS & Log Pipeline
| Component | Pinned Version | Licence | Used In |
| --- | --- | --- | --- |
| Oracle VirtualBox | `7.2.20` | GPLv3 (Personal Use Extension Pack excluded) | Main PC VM host (`install/windows/trapsig.ps1`) |
| Debian GNU/Linux (`trixie`) | `13` | DFSG / GPL / Free Software | Central VM, Sensor VMs, Raspberry Pi OS base |
| Docker Engine / Docker CE | `29.10.1` | Apache-2.0 | Sensor containers & Central Compose stack |
| Elasticsearch (`docker.elastic.co/elasticsearch/elasticsearch`) | `8.19.26` | Elastic License 2.0 / SSPL | Central telemetry & state store |
| Logstash (`docker.elastic.co/logstash/logstash`) | `8.19.26` | Elastic License 2.0 / SSPL | mTLS Beats receiver (`5044/tcp`) & pipeline |
| Filebeat | `8.19.26` | Elastic License 2.0 / SSPL | Sensor JSONL telemetry shipper (`sensor/filebeat.yml`) |

## Central Python API (`central/api/requirements.txt`)
| Package | Pinned Version | Licence | Purpose |
| --- | --- | --- | --- |
| `fastapi` | `0.165.2` | MIT | Admin API (`8000`) & mTLS Sensor API (`8443`) |
| `uvicorn` | `0.55.0` | BSD-3-Clause | ASGI server |
| `elasticsearch` | `8.19.3` | Apache-2.0 | Python async/sync Elasticsearch client |
| `pydantic` | `2.14.4` | MIT | Request/response schema validation |
| `PyYAML` | `6.0.4` | MIT | YAML parsing for `device.yaml` |
| `cryptography` | `50.0.2` | Apache-2.0 / BSD-3-Clause | Internal CA, server & sensor client certificate signing |
| `httpx` | `0.29.0` | BSD-3-Clause | FastAPI TestClient & HTTP client |
| `pytest` | `9.1.0` | MIT | Automated test runner |
| `scikit-learn` | `1.9.1` | BSD-3-Clause | Stage 6 Logistic Regression classifier & Isolation Forest anomaly detector |
| `numpy` | `2.5.5` | BSD-3-Clause | Numerical arrays for ML/anomaly features |
| `scipy` | `1.18.1` | BSD-3-Clause | Scientific math runtime required by scikit-learn |
| `joblib` | `1.6.0` | BSD-3-Clause | Versioned ML/anomaly model serialization |

## Central Web Dashboard (`central/web/package.json`)
| Package | Pinned Version | Licence | Purpose |
| --- | --- | --- | --- |
| `next` | `16.5.0` | MIT | Dashboard web framework |
| `react` / `react-dom` | `19.3.1` | MIT | UI rendering |
| `typescript` | `5.8.3` | Apache-2.0 | Static type checking |
| `@types/node` | `22.15.0` | MIT | Node type definitions |
| `@types/react` / `@types/react-dom` | `19.1.0` | MIT | React type definitions |

## Honeypot Device Runtimes (`devices/`)
| Component | Pinned Version | Licence | Used In |
| --- | --- | --- | --- |
| `python:3.13-slim` container base | `3.13` | PSF License | `devices/_template`, `devices/ip-camera` |
| `PyYAML` | `6.0.4` | MIT | `devices/_template`, `devices/ip-camera`, `devices/dvr-recorder`, `devices/industrial-plc`, `devices/edge-server` |
| `Pillow` | `13.0.0` | MIT-CMU | `devices/ip-camera`, `devices/dvr-recorder` live timestamped JPEG generation |
| `cowrie` (PyPI) | `3.1.3` | BSD-3-Clause | `devices/dvr-recorder` (Telnet `23/tcp`), `devices/edge-server` (SSH `22/tcp`) |
