# TRAPSIG build specification

## 1. The goal

A solo final-year project, rebuilt from zero. The college accepts whatever the
owner builds. No deadline has been given, so every milestone must leave a working
demo behind.

**The idea in one line:** 16 realistic honeypot devices are built and kept ready,
but only **four run at a time**, one on each sensor (the Pi and three VMs). The
owner picks which four from the dashboard and can swap them in seconds.

**The demo that must work:**

1. The owner runs an attack script on the attacker computer.
2. Logs from the attacked honeypot appear on the central dashboard (target: 5 s).
3. The central system detects the attack and says why (target: 15 s).
4. The system adapts and the device applies the change (target: 15 s).
5. The same script runs again and gets a visibly different result.
6. The dashboard shows what changed, why, and what the system learned.

Everything else is secondary to this loop.

**Quality bar:** a newcomer can find any device's code in under a minute, install
the system by following one page, and understand each dashboard page unaided.

## 2. Why this is a rewrite

The old project (`namelessweakl1ng/honeypot-framework`) became hard to
understand. Do not repeat these problems:

- "Persona" meant both a settings file and a Python class.
- 16 device files existed, but only some devices had their own code folder.
- Changing the camera password in its settings did nothing to the web login,
  because `admin/admin` was hard-coded. The router code did the same.
- The camera "snapshot" was an SVG drawing and its network page showed a fixed IP.
- Devices used odd ports such as 8081 and 5021, and several shared one IP.
- There were several ways to run it and dozens of environment variables.
- Documents disagreed about how many honeypots ran on the Pi.

If a read-only copy exists in `reference/old-project/`, use it ONLY for:
(a) the dashboard's visual style (`frontend/src/app/globals.css` and
`console.css`), and (b) checking how a protocol or scenario behaved. Do not copy
its folder structure, deployment methods or code files. `reference/` is
git-ignored.

## 3. Machines

| Name | What it is | Role |
| --- | --- | --- |
| Main PC | Windows 11 Home, 16 GB RAM, on Wi-Fi | Runs VirtualBox with four VMs. The owner shows the dashboard here. |
| Central VM | On the Main PC. Debian stable, no desktop. Start at 4 GB RAM, 2 vCPU, 20 GB disk | Elasticsearch, Logstash, API, dashboard, time server |
| Sensor VM A, B, C | On the Main PC. Debian stable, no desktop. Start at 1 to 1.5 GB RAM, 1 vCPU, 8 to 10 GB disk each | Each runs **one** device at a time |
| Pi | Raspberry Pi, 4 GB RAM, Raspberry Pi OS Lite 64-bit (model confirmed in Stage 0) | A sensor. Runs **one** device at a time |
| Attacker computer | A separate physical computer. OS asked in Stage 0 | Runs the simulator and Nmap |

Sensor IDs: `pi`, `vm-a`, `vm-b`, `vm-c`.

Rules:

- **No Docker Desktop, WSL2 or Hyper-V on the Main PC.** Windows 11 Home has no
  Hyper-V Manager, and Docker Desktop's WSL2 backend is reported to push
  VirtualBox into a very slow compatibility mode (one forum report: about 1% of
  normal speed). That is why the central system runs in its own Linux VM, with
  Docker Engine inside it. Stage 0 must confirm that VirtualBox runs at normal
  speed. If some Windows security feature keeps the hypervisor on, report it and
  explain the trade-off. Never turn off Windows security features without
  approval.
- Use a current VirtualBox 7.x release. Check its current documentation.
- A **sensor** is the Pi or a sensor VM. All sensors use the same code and the
  same join command. Build every device image for both arm64 and amd64.
- The simulator never runs on the Main PC. Attacks from the same machine would
  not cross the real lab network, and would share a host with the system under
  test.
- Do not run honeypots directly on Windows.
- Start with one VM image: build it once, then clone it. Each clone must get a
  new name, hardware address, machine ID and SSH host keys.

## 4. Network

### 4.1 The lab network
Everything joins one Wi-Fi network: a phone hotspot, or (more reliable) a spare
Wi-Fi router used only for this lab. It does not need internet.

Seven devices need an address: Main PC, central VM, three sensor VMs, Pi and
attacker computer. Detect the address range; never hard-code it.

- **Phone hotspot:** an iPhone hotspot has been documented with 13 usable
  addresses, which is enough for seven. Phones also differ on how many clients
  they accept, whether the subnet changes, and whether they let clients talk to
  each other. Stage 0 tests the real phone with all seven connected. A spare
  router avoids all of this.
- **If bridging over Wi-Fi fails** (VMs get no address, or cannot be reached):
  stop and report. The fallback is a router or switch with a cable, using a USB
  Ethernet adapter on the Main PC. Do not quietly change the design.

### 4.2 One device per sensor, no tricks
Each sensor has one lab IP. The device running on it uses that IP and normal
ports (80, not 8081). There is no `macvlan`, `ipvlan` or extra IP address,
because the Main PC is on Wi-Fi, where VMs share the PC's hardware address and
extra addresses are unreliable. Running two devices on one sensor is out of
scope.

- **Sensor VM:** two adapters. Adapter 1 is bridged to the Main PC's Wi-Fi: this
  is the lab side, and the IP an attacker sees. Adapter 2 is host-only, with
  fixed addresses (for example `192.168.56.0/24`): this carries management and
  logs, and cannot be reached from the lab.
- **Central VM:** the same two adapters.
- **Pi:** one lab connection. Its management access is handled as in 4.4.
- The device runs as a container on a Docker bridge network with its ports
  published on the lab adapter only. Check in Stage 0 that the attacker's real IP
  reaches the logs for both TCP and UDP.
- The lab IP can change (hotspot or DHCP). The sensor agent reports the current
  IP in every heartbeat, and the dashboard shows it. No IP is typed into any
  config.

### 4.3 Who talks to whom

| From | To | Over |
| --- | --- | --- |
| Sensor VMs | Central VM | Host-only network |
| Pi | Central VM | Lab, to the central VM's lab IP |
| Owner's browser on the Main PC | Dashboard | Host-only address |
| Attacker computer | Devices | Lab |
| Attacker computer | Central VM's simulator API | Lab, token required |

The central VM listens as follows:
- Sensor API and log ingest: on both adapters. Reject unauthenticated senders.
- Simulator API (target list and probe check only): on the lab adapter, token
  required.
- Dashboard and admin API: on the host-only adapter only.
- Elasticsearch and every other internal port: inside the central VM only. The
  log ingest (Logstash's input) is the only log-related port the sensors reach.

Test all of this from the attacker computer.

### 4.4 Network safety
- A device container accepts inbound connections and sends replies. It cannot
  start outbound connections, including DNS lookups and downloads, and it cannot
  connect to its own sensor host. Enforce this in the sensor's firewall for the
  container network (allow replies to established connections, drop the rest),
  and test from inside the container.
- Cowrie's `wget`, `curl` and FTP download commands can make real outbound
  connections. The rule above must stop them. Test this specifically. The
  attempt and the requested URL are still logged.
- **Management must not show up in an attacker's scan.**
  - Sensor VM: SSH listens only on the host-only adapter.
  - Pi: if SSH stays on, allow it only from the Main PC and make everyone else
    get a normal "closed" answer (a reset), not a "filtered" one. The simpler of
    this or "SSH off during demos" that passes Stage 0 wins; record it.
  - The sensor agent only makes outbound calls. It listens on nothing.
- Devices write logs to a local volume, so the device container needs no network
  path to central.
- The Docker socket and the sensor agent are never reachable from a device.
- SSH from the Main PC to a sensor is for setup and repair only. No Tailscale.
- The attacker shares the lab. Keep the Windows firewall on, and allow inbound
  connections to the Main PC only as the installer explains.

### 4.5 Working without internet, and when the network changes
Installation may use the internet. The demo must not. Pre-download the VM base
image, container images and dashboard assets. The dashboard loads no online
fonts, scripts or services.

A Pi has no clock battery and may have the wrong time after starting offline,
which breaks certificates and attack timelines. The central VM takes its time
from the Main PC (VirtualBox time sync) and serves it to every sensor. Central
also records its own arrival time. `doctor` reports clock drift over 2 seconds.

If the lab network changes (home to college):
- Sensor VMs need nothing, because they talk to central over the host-only
  network.
- The Pi and the attacker computer need central's new lab IP. The dashboard
  (Settings, Network) shows the exact one-line command for each.

## 5. Architecture

```text
Attacker computer (simulator) --attacks--> the running device on Pi / VM A / VM B / VM C
                                                  | JSON log lines
                                                  v
                                 Filebeat on each sensor (buffered)
                         VMs: host-only network   |   Pi: lab Wi-Fi
                                                  v
                  Central VM:  Logstash -> Elasticsearch -> API -> Dashboard
                                                       |  detection: rules + ML + anomaly
                                                       |  adaptation: reinforcement learning
                                                       v
                  sensor agent polls the API -> writes policy file -> device obeys it
```

- Keep Elasticsearch and Logstash. Use Filebeat on sensors. Use one current,
  mutually compatible Elastic version, confirmed on arm64 where needed. No Kibana,
  message queue or second database. Set memory limits explicitly (start with 1 GB
  heap for Elasticsearch and 512 MB for Logstash).
- API: Python with FastAPI. Dashboard: Next.js with TypeScript. ML: scikit-learn.
- **One sensor agent** (a systemd service) joins the sensor to central, polls
  every 2 to 3 s, starts and stops the device container, writes the device's
  settings and policy, and sends health reports. It is trusted; devices never get
  access to it or to the Docker socket.
- Filebeat is the only log path. It keeps logs while central is offline and sends
  them later. Event IDs prevent duplicates. Authenticate ingest, preferably with
  certificates that the installer creates and the owner never edits by hand.
- Swapping a device (see 13) stops the old container, starts the new one on the
  same lab IP, clears that sensor's active actions and fake per-attacker state,
  and records a system event. System events are never shown as attacks.

## 6. Repository layout

```text
trapsig/
  AGENTS.md
  README.md               one page: what it is, install, demo
  docs/                   BUILD_SPEC, SETUP, DEMO, PROGRESS, DECISIONS, THIRD_PARTY
  devices/
    _template/            copy this to start a device
    _shared/              only code used by 2+ devices (logging, policy, limits)
    ip-camera/
      device.yaml         identity, services, ports, logins
      service/            behaviour, or Cowrie/Conpot configuration
      web/                pages and pictures
      tests/
      README.md           what it is, what an attacker can do, known limits
    ... one folder for each of the 16 devices, same layout
  sensor/                 agent, Filebeat settings, firewall rules, container runner
  central/
    api/                  routes and sessions
      detection/          rules/, ml/, anomaly/, combine
      adaptation/         learner, actions, reward
    web/                  dashboard
    elastic/              Logstash pipeline and index templates
    docker-compose.yml    runs inside the central VM
  simulator/              scenarios/ and one command-line program
  install/
    windows/              Main PC script: VirtualBox network, VMs, autostart
    vm-image/             how the Debian VM image is built (central and sensor)
    central/              central VM setup
    sensor/               Pi and sensor VM setup and join
  tests/                  whole-system tests
```

An unused layout folder inside a device may be omitted only if the owner agrees
once, for all devices. Do not add other top-level folders without asking.

`device.yaml` holds the defaults. Dashboard edits (hostname, serial, login) are
stored centrally as overrides. The sensor produces one effective settings file,
and every service in the device reads it.

## 7. The 16 devices

The ID is the folder name. Ports are TCP unless marked UDP. Any device can run on
any sensor. The dashboard disables a combination that cannot work (for example
an image that is missing for that processor, or one that needs more memory than
the sensor has) and says why.

| ID | Device | Services | Default demo set |
| --- | --- | --- | --- |
| `ip-camera` | Network camera | HTTP 80, RTSP 554 | Pi |
| `dvr-recorder` | Video recorder | Telnet 23 (Cowrie), HTTP 80, RTSP 554 | VM A |
| `industrial-plc` | Line controller | Modbus 502, HTTP 80, FTP 21 | VM B |
| `edge-server` | Linux analytics server | SSH 22 (Cowrie), Redis 6379, HTTP 80 | VM C |
| `home-router` | Wireless router | HTTP 80, DNS 53 TCP/UDP, SSDP 1900 UDP, UPnP description 49152 | |
| `iot-gateway` | IoT gateway | HTTP 80, MQTT 1883, Modbus 502, CoAP 5683 UDP | |
| `s7-plc` | PLC using S7 | S7 102, SNMP 161 UDP, HTTP 80 | |
| `tank-gauge` | Fuel tank monitor | ATG 10001, HTTP 80 | |
| `vfd-drive` | Motor drive | EtherNet/IP 44818, HTTP 80 | |
| `air-handler` | Air handling unit | BACnet 47808 UDP, HTTP 80 | |
| `building-controller` | Building controller | CoAP 5683 UDP, Modbus 502, HTTP 80 | |
| `hmi-panel` | Operator panel | VNC 5900, HTTP 80 | |
| `nas` | Storage box | FTP 21, HTTP 80 | |
| `office-printer` | Network printer | SNMP 161 UDP, HTTP 80, FTP 21, raw print 9100 | |
| `voip-phone` | IP phone | SIP 5060 UDP, TFTP 69 UDP, HTTP 80 | |
| `workstation` | Linux-based engineering workstation | SSH 22 (Cowrie), RDP 3389, VNC 5900 | |

SSH and Telnet are provided inside three of the 16 devices; Cowrie is not a 17th.

The **default demo set** is the four devices marked above, one per sensor. It
supports the `recon`, `camera-takeover`, `telnet-botnet`, `ssh-intrusion` and
`plc-tamper` scenarios. The dashboard has one button to apply it.

### 7.1 Which engine to use
- **SSH and Telnet:** use Cowrie, with the smallest changes needed for identity,
  logging and adaptation. Confirm its arm64 support before using it on the Pi.
- **Industrial protocols:** before writing code, spend one time-boxed trial on
  Conpot 1.0.0 with `s7-plc`. It was rewritten in this release, so read its
  current docs. Adopt it per protocol only if it passes the test below. Do not
  assume it supports ATG or CoAP. `industrial-plc` (Modbus) is built earlier and
  does not wait for this trial.
- **Everything else:** use a maintained honeypot or protocol library if it passes
  the test; otherwise write a small bounded handler.

An existing tool passes only if: its licence allows this use; it is maintained;
it runs on the needed processor; every default identity can be replaced; its logs
map to our format with the real attacker IP; it can apply the needed adaptation
actions through configuration or a small change; and it works with no outbound
access. Record tools, versions, licences and changes in `THIRD_PARTY.md`.

## 8. Realism

Target: automated bots, a person exploring by hand, and Nmap-style scanners.
Use invented brands with consistent details.

### 8.1 Behaviour after login
The attacker can explore a believable device.
- Settings appear to save. PLC and protocol writes read back correctly.
- A "reboot" makes the device unavailable briefly for that attacker.
- This fake state is kept per attacker IP for one hour (size-limited). It never
  changes a real system or affects another attacker.
- Commands are interpreted only by the fake device. Nothing is executed.
- Uploads appear to behave normally. Log file name, size and SHA-256. Do not
  keep or open the file contents. Configure existing tools to match; if a tool
  cannot, report it and ask.
- Each device needs at least three useful things to explore, not only a login.
- RDP and VNC only capture login attempts; they provide no remote desktop. A
  device with these gets its after-login exploration from its web page or SSH.
  Do not build a fake desktop without approval.

### 8.2 Checklist every device must pass
Run the network checks from the attacker computer, with the device running on
the Pi and again on a sensor VM.
- Only the listed ports are open on the sensor's lab IP while this device runs.
  Check with a full TCP scan and a scan of the listed UDP ports. Management
  ports must look closed (see 4.4).
- `nmap -sV -sC` results are plausible for the invented identity. Save the output
  in the device's folder. Explain unrecognised services; do not hide them.
- Vendor, model, firmware, serial, hostname, uptime, IP and MAC agree everywhere
  they appear.
- Nothing sent to an attacker contains words or defaults that reveal the lab:
  honeypot, trapsig, docker, cowrie, conpot, emulator, library server banners,
  Python tracebacks. Add an automated test.
- The sensor machine itself reveals nothing: no mDNS/Avahi, LLMNR or NetBIOS
  names, and its DHCP hostname is the device's hostname, not `raspberrypi` or
  `debian`. Check by capturing from the attacker computer for two minutes after
  a sensor reboot.
- Remove known defaults. For Cowrie, check hostname, users, `hosts`, kernel and
  `/proc` text, command output, SSH banner, host keys and algorithm order. For
  Conpot, replace every template identity and serial.
- Real formats: the camera snapshot is a real JPEG with a changing timestamp.
  Use original or generated pictures.
- Pages and errors look like one product. Links work. Values change sensibly.
- Changing a login in the dashboard makes every service that uses it accept the
  new one and reject the old one. Add a test.
- Malformed, oversized and slow input does not crash the device.
- Every meaningful interaction creates a log with the real attacker IP.
- From Stage 5 on: the device applies and confirms each adaptation action it
  declares, with a test. Add this to the demo-set devices in Stage 5 and to the
  template.
- Swapping this device in and out from the dashboard works, and leaves nothing
  of the previous device behind.

Video streaming over RTSP is optional later work and needs approval.

### 8.3 Honest limits (put these in the docs)
- No honeypot is guaranteed to fool an expert.
- Devices use the Linux network stack, so operating-system scans may reveal
  Linux. Give devices believable Linux-based embedded identities. Do not claim
  to defeat OS detection.
- VirtualBox bridging over Wi-Fi most likely makes the sensor VMs (and the Main
  PC) show the same hardware address, and its maker may show a PC network card
  rather than an embedded device. That cannot be fixed on Wi-Fi. Check it from
  the attacker computer in Stage 0 and write down what is seen. On the Pi, use a
  random locally administered address instead of the Raspberry Pi vendor prefix.
- Only four devices are visible at once. A scan will see four devices plus the
  central VM and the attacker's own machines.
- Emulated protocols are partial. Each device README lists what is missing.

## 9. Log format

One versioned JSON format, with a written schema and a test:

`schema_version, event_id, event_time, received_time, sensor_id, device_id,
device_ip, src_ip, src_port, dst_port, transport, protocol, connection_id,
event_type, outcome, username, password, command, method, path, user_agent,
details, policy_action, policy_id`

`event_type` is one of: `connect, disconnect, auth_attempt, command,
http_request, read, write, upload_attempt, download_attempt, error`. Fields that
do not apply are left out. `received_time` is set centrally. Cap every
attacker-supplied value. Invalid records go to a visible dead-letter index.
Never overwrite raw events. Passwords entered by attackers are lab evidence.

Health checks, swap events and sensor traffic go to a separate index and must
never appear as attacks.

## 10. Detection

A session is one source IP's activity across all devices, closed after a
configurable quiet period (start at 60 s). Detect on open sessions too; do not
wait for them to close.

1. **Rules:** about 15 to 25 readable YAML rules (scan, brute force, default
   login, suspicious command, download attempt, process write, and so on). Each
   has a plain description, severity, MITRE ATT&CK ID verified against the
   official site, and one matching and one non-matching test.
2. **ML:** start with logistic regression on a short list of session features.
   Show the main features behind each result.
3. **Anomaly:** Isolation Forest trained on benign sessions. Alone, it creates
   only a low-severity "unusual behaviour" detection.
4. **Combine:** merge matching results and show which engines agreed. Link rule
   results to the exact events.

Rules must work with no trained model. The UI says when ML or anomaly detection
is not ready.

**Training:** one command builds data from labelled simulator runs, including
varied benign traffic. Vary speed, order and credentials so the model cannot just
memorise one script. Split by whole run, never by individual event. Report
per-class precision, recall, F1, false positives, data counts and model version.
A new model replaces the old one only if it passes a written comparison. The UI
and report say **"trained and tested on lab-generated data"**.

## 11. Adaptation (reinforcement learning)

Keep it small and explainable: a contextual bandit using Thompson sampling.

- **Context:** attack stage (`recon, credentials, intrusion, manipulation`) and
  area (`it, ot`).
- **Actions:** `observe` (no change), `tarpit` (slower replies), `deny_auth`
  (reject logins, even correct ones), `read_only` (reject changes), `quarantine`
  (very limited replies).
- Only valid actions for a context can be chosen. Each device declares which it
  supports. Never display an action as applied until the device confirms it.
  Unsupported actions say so.
- Actions must look like normal device behaviour, such as a login lockout or a
  write-protected error.
- A change applies to one attacker IP, on the running devices that support it,
  and expires. If central is unreachable, it expires and the device returns to
  normal. Swapping a device clears its actions.
- Never apply honeypot actions to sensor or management traffic.
- Write one simple reward formula in `docs/` before coding it. It lowers the
  score when the attacker achieves a goal and raises it when useful new behaviour
  is observed without that success. A quiet or vanished attacker must not
  automatically count as success of the defence. Include tests with examples.
- Limit how much one IP can change the learned scores.
- Record each decision: attacker, context, choices and estimated scores, chosen
  action, exploring or exploiting, which devices confirmed, outcome, reward, and
  score before and after.
- Rate decisions after an outcome window (start at 5 minutes).

**Making learning visible honestly:**
- Starting scores may come from repeated runs or a clearly documented simulation.
  Label which, and keep them apart from live learning.
- **Demo mode:** turns exploration off and shortens the outcome window to about
  60 s. A badge shows it is on.
- **Reset to starting scores** requires confirmation. It also clears active
  actions and per-attacker fake device state on every sensor, and shows when each
  sensor has confirmed. Raw logs and decision history are kept.
- A short demo shows reaction and score updates. It does not prove that the
  learner is better than fixed rules. Do not claim that without a fair test.
- Do not script a pretend decision for the demo. If the chosen demo cannot
  reliably show a changed result from the real starting scores, report why.

## 12. Attack simulator

Small and effective. It runs on the **attacker computer**, with plain Python
(current stable version) on any operating system, and needs no Nmap. (Nmap is
used separately for the checks in 8.2.)

| Scenario | Needs this device running | What it does |
| --- | --- | --- |
| `benign` | any | Ordinary low-volume visits (the comparison case) |
| `recon` | any | Finds open services and banners on the running devices |
| `camera-takeover` | `ip-camera` | Default login, snapshot, setting change |
| `telnet-botnet` | `dvr-recorder` | Logins, commands, download attempt (harmless test URL) |
| `ssh-intrusion` | `edge-server` | Repeated logins, then commands |
| `plc-tamper` | `industrial-plc` | Reads Modbus values, then changes a setpoint |
| `building-attack` | `building-controller` | Discovers, then writes a control |

**Targets come from the dashboard.** Settings, Simulator pack, exports `lab.json`
(the running devices and their current IPs, central's lab address, and a token).
Copy it to the attacker computer by USB or file share. `simulator sync` refreshes
the list over the token-protected simulator API (see 4.3) after a swap or an IP
change. No IP is typed by hand.

Commands:
- `targets`: shows what is running and where.
- `list`, and `run <scenario>`: prints each step and whether it succeeded. If the
  needed device is not running, it says which device to activate and stops. It
  never silently skips a scenario.
- `demo <scenario>`: runs once, waits for a confirmed adaptation (with a timeout),
  runs again, and shows a before/after table. It reports failure honestly.
- `preflight`: safely contacts every running device and confirms that its log
  reached the central system. Use this before the demo.

The simulator only attacks IPs listed in `lab.json` that are inside a private
address range, and refuses anything else. It uses no destructive or real malware
payloads.

## 13. Dashboard

Keep the old dashboard's look: colours, type and overall style. Reorganise it into
exactly six pages:

| Page | Answers | Content |
| --- | --- | --- |
| Overview | Is it working? What just happened? | Up to four key numbers, the four sensors' health and active devices, latest detections and adaptations |
| Live Feed | What is arriving now? | Streaming logs; filters; pause |
| Investigate | What did this attacker do? | Attacker list, then one timeline of events, detections and decisions |
| Adaptive Defence | How is the system adapting? | Active actions, decisions with reasons, learned scores, demo badge |
| Honeypots | What runs where? | Four sensor cards (status, lab IP, running device), the catalogue of 16 devices, **Run on** a sensor, **Apply demo set**, edit device settings, start, stop, restart, Add sensor |
| Settings | How is the system set up? | Network, Simulator pack, demo mode and reset, detection engines and models, clear data |

- One main purpose per page. Details open in a side panel or tab.
- Plain labels. Explain necessary technical terms in a short tooltip.
- Same table, card, status and button components everywhere.
- Every empty or unhealthy state says why, if known, and what to do next.
- A swap is one click plus a confirmation, takes under about 30 s, shows its
  progress and confirms from the sensor before it says "running".
- Check for overlap, clipping and clutter with real screenshots at laptop width.
  Show them to the owner for approval.
- No experiments, evaluation, detection-lab, observability, network-monitoring,
  user-role, audit or alert pages. No Zeek.

## 14. Installation

One command per role, then manage everything in the dashboard.

- **Main PC:** the owner installs VirtualBox. One PowerShell command then checks
  requirements (Windows edition, CPU, RAM, free disk, hypervisor state,
  VirtualBox version), creates the host-only network, creates the central VM and
  three sensor VMs from one image, starts them headless and waits for central.
  It asks before changing the firewall or power settings. It opens the dashboard
  at its host-only address and registers a startup task so the VMs start when the
  owner signs in.
- **Sensor VMs:** the same script gets a one-time join code for each from central
  and passes it in, so the owner does nothing extra. If that cannot be made
  reliable, show the codes and the exact commands instead.
- **Pi:** in Honeypots, choose **Add sensor**. Copy one command with a one-time,
  expiring join code and run it on the Pi. The command also verifies that it is
  talking to the right central before running anything as root.
- **Demo set:** one button applies the default demo set from section 7.
- Provide `doctor` for every machine (clear pass/fail checks with fixes), safe
  re-install, start, stop, update, backup of settings, and uninstall. Uninstall
  removes the VMs only after a confirmation.
- Services start again after a reboot, without internet.
- The Main PC must be plugged in, must not sleep, and should have Wi-Fi power
  saving turned off during a demo. `doctor` checks and the guide says so.

Resource targets, to be measured:
- Main PC: at least 2.5 GB of RAM free with all four VMs running and the dashboard
  open.
- Pi: under 1.5 GB used with the running device under simulator load.
- If a target is missed, stop and ask. The first candidate to cut is Logstash
  (Filebeat then sends straight to Elasticsearch), but that needs approval.

## 15. Build stages

Every stage ends with: tests run, real output shown, owner steps completed, docs
updated, a commit, a short plain-language summary, and STOP. A stage that needs
hardware is not complete until the owner has run the hardware checks.

### Stage 0: facts and network proof (no product code)
First ask, in one short list: Pi model and OS; Main PC CPU, free disk space and
how it is connected; the phone (and its hotspot behaviour) or router; the
attacker computer's OS; Windows security settings that may keep the hypervisor on
(guide the owner to check; change nothing). Then use throwaway VMs and
containers to prove, on the real lab network:
1. VirtualBox runs at normal speed on the Main PC (no slow compatibility mode)
   with no Docker Desktop or WSL2 installed.
2. A bridged VM gets its own lab IP over Wi-Fi, reachable from the attacker
   computer and the Pi, and can reach them. Try it with all seven machines
   connected to the real hotspot or router.
3. A container in a VM with its port published on the lab adapter is reachable
   from the attacker computer, TCP and UDP, and its log shows the attacker's real
   IP.
4. The container cannot start outbound connections (to the attacker computer, the
   Main PC, central, the internet, DNS) and cannot reach its own sensor host, yet
   replies still work.
5. Management is not visible from the attacker computer: a full port scan of the
   sensor's lab IP shows only the device's ports.
6. A sensor VM reaches central over the host-only network. The Pi reaches central
   over the lab. The Main PC's browser reaches a test page on the host-only
   address, and the attacker computer does not.
7. What the attacker computer sees: the hardware addresses of the VMs, and
   broadcast names after a sensor reboot (see 8.2 and 8.3).
8. Behaviour when the hotspot or router restarts or hands out new IPs.
9. All of it still works after a reboot and with the internet disconnected,
   including correct time on the Pi.
10. Memory with four idle VMs and the central stack running, on the Main PC and
    on the Pi.
Save results and the chosen methods in `docs/DECISIONS.md`. If a check fails,
stop.

### Stage 1: smallest full loop
Main PC script, central VM, join the Pi, a basic `ip-camera`, and logs flowing to
a basic Live Feed. **Done when:** a visit from the attacker computer appears
within 5 s with the correct IP; logs created while central is stopped arrive after
it restarts, without duplicates; unauthenticated senders are rejected.

### Stage 2: perfect one device
Finish `ip-camera` to every point in section 8, including dashboard settings and
running it on both the Pi and a sensor VM. Create `devices/_template` from it.
**Done when:** the owner has explored it, reviewed the Nmap output and approved
it.

### Stage 3: three sensor VMs and the rest of the demo set
Create the three sensor VMs from one image and join them. Build `dvr-recorder`,
`industrial-plc` and `edge-server`, one at a time, each passing section 8. Add
Run on and Apply demo set to the Honeypots page. **Done when:** the four demo-set
devices run together, one per sensor; swapping a device between sensors from the
dashboard works; and the resource targets in section 14 are recorded.

### Stage 4: rules and investigation
Sessions, rules, detections, the Investigate page, and these scenarios:
`benign, recon, camera-takeover, telnet-botnet, ssh-intrusion, plc-tamper`.
**Done when:** attacks are detected with reasons within 15 s and `benign` raises
no medium or higher detection.

### Stage 5: adaptation. FIRST DEMO-READY MILESTONE
Learner, actions on the demo-set devices, Adaptive Defence page, demo mode and
`demo` command. **Done when:** the full loop in section 1 works three times in a
row from a reset state on real hardware. Tag the commit `demo-1`. From now on,
this demo must keep passing.

### Stage 6: ML and anomaly detection
Data collection, training, evaluation report and combined results.
**Done when:** it is reproducible from one command, split by run, honestly
labelled, and rules still work if models are removed.

### Stage 7: industrial and building devices
Run the Conpot trial, then add `s7-plc`, `tank-gauge`, `vfd-drive`, `air-handler`,
`building-controller` and `hmi-panel` one at a time. Add `building-attack`.
**Done when:** all six pass section 8 and `preflight`, each running on the Pi and
on a sensor VM, or the dashboard shows why a combination is blocked.

### Stage 8: the remaining devices
Add `home-router`, `iot-gateway`, `nas`, `office-printer`, `voip-phone` and
`workstation` one at a time. Retrain the models with data from the new devices.
**Done when:** all 16 pass section 8 and `preflight`, with the same sensor
coverage as Stage 7.

### Stage 9: finish
Dashboard cleanup, failure handling, security checks, `SETUP.md`, `DEMO.md`
(exact demo steps, what to say, what to do if something fails) and a simple
architecture diagram. **Done when:** a fresh installation from the docs works, and
the full offline demo passes after rebooting every machine. Tag `final`.

## 16. Out of scope
More than one device running on a sensor, all 16 running at once, `macvlan`,
`ipvlan` or extra IPs, Docker Desktop, WSL2 or Hyper-V on the Main PC, public
internet exposure, real vendor imitation, executing or detonating files, cloud
deployment, Kubernetes, Kibana, Zeek, Tailscale, experiment laboratory, user
roles, audit pages, alerts, and extra scenarios beyond section 12.
