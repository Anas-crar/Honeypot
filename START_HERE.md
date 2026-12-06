# Start here

## The plan in one picture

```text
Main PC (Windows 11 Home, 16 GB, Wi-Fi) running VirtualBox
  |- central VM   Elasticsearch, Logstash, API, dashboard
  |- sensor VM A  \
  |- sensor VM B   |  each runs ONE honeypot at a time
  |- sensor VM C  /
Raspberry Pi      runs ONE honeypot at a time
Attacker computer runs the attack scripts

16 honeypots are built. Only 4 run at once, one per sensor.
You choose which 4 from the dashboard.
```

## Set up the project (once)

1. Create a new, empty folder called `trapsig`. This is the rebuild. Leave your
   old repository untouched.
2. Put the files like this:

   ```text
   trapsig/
     AGENTS.md
     docs/
       BUILD_SPEC.md
   ```

3. Optional but useful, for the UI style. Inside `trapsig`, run:

   ```text
   git init
   git clone https://github.com/namelessweakl1ng/honeypot-framework reference/old-project
   ```

4. Create a file called `.gitignore` containing the line `reference/`.
5. Open the `trapsig` folder in Antigravity. Choose Gemini 4 Hydrogen, with a high
   thinking level.
6. Do not give the agent unrestricted terminal access (such as a "Turbo"
   preset). Use a setting that asks you before commands that reach outside the
   project, or before every command.
7. Use planning mode (`/plan`, if your version has it) and read each plan before
   you approve it.

`START_HERE.md` is for you. It does not need to go in the project.

## Before you start

**On the Main PC**
- Do **not** install Docker Desktop or turn on WSL2 or Hyper-V. They can make
  VirtualBox extremely slow. The agent will tell you when to install
  VirtualBox.
- Have at least 60 GB of free disk space. Keep the PC plugged in.
- Do not change Windows security settings unless the agent explains why and you
  agree.

**The network**
- A **spare Wi-Fi router** (no internet needed) is the most reliable choice. A
  phone hotspot may work, but some phones limit how many devices can connect or
  stop them talking to each other. Stage 0 tests this.
- Seven machines must be connected at once: Main PC, central VM, three sensor
  VMs, Pi and attacker computer.

**The attacker computer**
- Any computer works. Install current Python and Nmap when the agent asks.

**Know these, Stage 0 will ask**
- Pi model and its operating system.
- Main PC processor and free disk space.
- Attacker computer operating system.
- Your phone model if you plan to use its hotspot.

## Message 1: paste this first

```text
We are building TRAPSIG from zero. Read AGENTS.md and all of docs/BUILD_SPEC.md.

Do not write any product code yet. First:
1. Explain the project back to me in simple words, in under 200 words.
2. List anything in the spec that is contradictory, risky or likely impossible.
   Check the current official docs for the tools involved.
3. Plan Stage 0 only. Start by asking me for the hardware and network facts that
   Stage 0 needs.

Then stop and wait for my answers. I am working alone and may be new to Docker,
VirtualBox and networking, so for each step tell me which machine to use (Main
PC, central VM, sensor VM, Pi or attacker computer), the exact command, and what
I should see.
```

## Message 2: start each new stage

Use this only after you have checked the previous stage yourself. A new
conversation for each stage keeps the agent focused.

```text
Read AGENTS.md, docs/BUILD_SPEC.md, docs/PROGRESS.md and docs/DECISIONS.md.
I approve moving to Stage <NUMBER>. Check that the previous stage still works,
then plan this stage only. List the files you will create or change, the checks
that prove it is done, and what I must do on real hardware. Wait for approval.
```

## Message 3: check a stage before you accept it

Paste this into a **new** conversation.

```text
Act as a strict reviewer. Do not change any files. Read AGENTS.md and
docs/BUILD_SPEC.md, then check Stage <NUMBER> against its "Done when" line and
every related requirement. Run the checks yourself where you can. Report:
PASS, FAIL or NOT TESTED for each item, with the command and real output.
Also look for: fake or hard-coded data, settings that are ignored, tells that
reveal a honeypot, safety rule violations, skipped tests and needless complexity.
```

## Message 4: when something breaks

```text
This is broken: <what I did, what I expected, what happened, error text>.
Machine: <Main PC, central VM, sensor VM A/B/C, Pi or attacker computer>.
Find the root cause before changing anything. Show your evidence in simple words.
Make the smallest fix, add a test that would have caught it, and run it. Do not
rewrite unrelated code or add a workaround that hides the error.
```

## Message 5: when it starts getting complicated

```text
Stop adding code. Compare the project with AGENTS.md and docs/BUILD_SPEC.md.
List every extra feature, duplicate, unused file, unneeded layer, second way of
doing the same thing, and hard-coded setting. Propose what to delete or merge and
what could break. Wait for my approval.
```

## Your one job at each stage

Run the checks yourself before you say "approved". If the agent says something
works but shows no real output, treat it as not tested.
