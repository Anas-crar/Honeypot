# TRAPSIG: permanent rules

TRAPSIG is a solo final-year project: 16 realistic honeypot devices are built, four
run at a time (one per sensor), and they send logs to one central system, which
detects attacks and adapts how the devices respond.

The full specification is `docs/BUILD_SPEC.md`. Read all of it before your first
plan, and re-read the relevant sections before each stage. `docs/PROGRESS.md`
says which stage is current. If `docs/PROGRESS.md` or `docs/DECISIONS.md` does
not exist yet, create it.

## How to work
- Build ONE stage at a time, in the order in the spec. Plan first, wait for the
  owner's approval, build, verify, report, then STOP. Never start the next stage
  on your own.
- The spec is the scope. Ask before adding a feature, service, top-level folder,
  database or framework that it does not name.
- If the spec is wrong, impossible or unclear, say so, give your recommendation,
  and ask. Record the answer in `docs/DECISIONS.md`.
- Check current official documentation before using a third-party tool. Pin exact
  versions. Never invent options or APIs from memory.
- At the end of each stage, update `docs/PROGRESS.md` and commit.

## Talk to the owner simply
- Assume he is new to Docker, Linux, VirtualBox and networking unless he says
  otherwise.
- Use these machine names: **Main PC** (Windows 11 Home), **central VM**,
  **sensor VM A, B, C**, **Pi**, **attacker computer**. For every manual step,
  say which machine to use, give the exact command, and show what success looks
  like.
- When you need output from a machine you cannot reach, ask him to run the
  command and paste the result.

## Simplicity (the old project failed here)
- The thing an attacker connects to is called a **device**. Never use "persona".
- One folder per device. All 16 folders have the same layout.
- One way to run: the central system in its own VM on the Main PC, and identical
  sensors (three VMs and the Pi). No second "local mode" or "legacy mode".
- Only four devices run at once, one per sensor. Do not add support for more.
- `device.yaml` is the single source of truth for a device. No password, model
  name, port or IP may also be hard-coded elsewhere.
- The owner never hand-edits environment variables. Installers generate secrets
  and settings.
- Add shared code only when at least two devices use it. Prefer a maintained
  library over hand-written protocol code.
- Keep files small and named for what they do. Delete dead code immediately.

## Honesty
- Never say something works unless you ran it. Show the command and real output.
- Label every result as: tested here, tested by the owner on hardware, or not
  tested. A simulated or local test is not a hardware test.
- No fake, seeded or placeholder data in the dashboard. Show a clear empty state.
- Never weaken, skip or delete a test just to make it pass. Report the failure.
- Never invent accuracy numbers. Models trained on lab data are labelled so.

## Safety (never trade these for realism)
- Private lab network only. No port forwarding, public hosting or tunnels.
- Never execute attacker input. No real shell, no eval, no attacker data in a
  shell command or file path.
- Device containers must not be able to open outbound connections or reach their
  own sensor host. Prove it with a test for every device.
- Cap input sizes, connection time, connections per source and UDP reply size
  and rate.
- Management services (SSH, the sensor agent, the dashboard) must not be visible
  from the lab network, as the spec describes.
- Do not install Docker Desktop, WSL2 or Hyper-V on the Main PC. Do not change
  Windows security settings, the firewall, power settings or the host network
  without explaining the change and getting approval.
- Invented brands only. Never copy a real company's name, logo, login page or
  MAC address prefix.
- Treat all attacker-supplied text as untrusted in logs and the UI.
- Never commit secrets, keys, tokens or captured data.
- Never run destructive commands without explaining them and getting approval.
