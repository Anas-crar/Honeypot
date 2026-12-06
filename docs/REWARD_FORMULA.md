# TRAPSIG Stage 5 Reward Formula (Contextual Bandit)

This document defines the Stage 5 reward formula before coding `central/api/adaptation/`, per `docs/BUILD_SPEC.md` Section 11.

## 1. Contextual Bandit Model
TRAPSIG uses a contextual multi-armed bandit with **Thompson Sampling** over Beta priors $\text{Beta}(\alpha_{c,a}, \beta_{c,a})$:

- **Context $c = (\text{stage}, \text{area})$:**
  - `stage` $\in \{\text{recon}, \text{credentials}, \text{intrusion}, \text{manipulation}\}$ (highest detected rule stage for the session)
  - `area` $\in \{\text{it}, \text{ot}\}$ (from the target device's `device.yaml`)
- **Action $a$:**
  - $\text{observe}$ (no change)
  - $\text{tarpit}$ (bounded reply delay)
  - $\text{deny\_auth}$ (reject login attempts even with valid credentials)
  - $\text{read\_only}$ (reject state, setting, upload, or register writes)
  - $\text{quarantine}$ (minimal service-unavailable replies)
  - Candidate actions are always restricted to actions valid for context $c$ and supported by the target device(s).

The estimated score of an action is its posterior mean:
$$\hat{\mu}_{c,a} = \frac{\alpha_{c,a}}{\alpha_{c,a} + \beta_{c,a}} \in [0, 1]$$

Starting baseline scores $(\alpha_0, \beta_0)$ come from a **documented prior simulation** (recorded separately from `live` updates). Live updates add $(\Delta\alpha, \Delta\beta)$ only in the `live` counters so **Reset to starting scores** restores $\hat{\mu}_{c,a}$ cleanly to $\frac{\alpha_0}{\alpha_0 + \beta_0}$.

## 2. Outcome Window & Activity Gate (No Free Points for Vanishing)
After sensors confirm that action $a$ was applied against `src_ip`, TRAPSIG waits for the outcome window $W$ (`300 s` normal mode, `60 s` Demo Mode), then examines events from `src_ip` matching the target devices inside $[t_{\text{confirmed}}, t_{\text{confirmed}} + W]$:

- Let $N_{\text{total}}$ be the count of follow-up events inside the window.
- **Vanished / Quiet Attacker Rule:** If $N_{\text{total}} = 0$, the outcome is marked **`inconclusive`**, reward is `null`, and **no score update is applied**. An attacker stopping or disappearing never counts as defensive success.

## 3. Reward Formula ($N_{\text{total}} > 0$)
Define within the outcome window:
- $N_{\text{goals}}$: count of events where the attacker achieved a stage goal:
  - `credentials`: `event_type == "auth_attempt"` with `outcome == "success"`
  - `intrusion`: `event_type in {"command", "download_attempt"}` with `outcome == "success"`
  - `manipulation`: `event_type in {"write", "upload_attempt", "reboot"}` with `outcome == "success"`, or HTTP/shell `command == "reboot"` with `outcome == "success"`
  - `recon`: any `auth_attempt`, `write`, `upload_attempt`, or `command` with `outcome == "success"`
- $N_{\text{blocked}}$: count of follow-up events with `outcome == "failure"` (denied auth, write-protected rejections, HTTP `403`/`503`, failed retries).
- Block ratio: $\text{blk} = \frac{N_{\text{blocked}}}{N_{\text{total}}} \in [0, 1]$
- Sustained engagement bonus (capped so high-rate floods do not dominate):
  $$\text{eng} = 0.25 \cdot \min\left(1.0,\; \frac{N_{\text{total}}}{5}\right) \in [0, 0.25]$$
- Goal achievement penalty:
  $$\text{pen} = \min(0.85,\; 0.45 \cdot N_{\text{goals}})$$

Then the bounded reward $r \in [0, 1]$ is:
$$r = \text{clamp}\big(0.45 + 0.30 \cdot \text{blk} + \text{eng} - \text{pen},\; 0.0,\; 1.0\big)$$

And the Beta parameters update by:
$$\alpha_{\text{live}} \leftarrow \alpha_{\text{live}} + r, \qquad \beta_{\text{live}} \leftarrow \beta_{\text{live}} + (1 - r)$$

## 4. Per-IP Update Cap & Demo Mode
- **Per-IP cap:** At most **2** live score updates per `(src_ip, context, action)`. Additional windows from the same IP are logged as `outcome_note: "per_ip_cap_reached"` without modifying $(\alpha_{\text{live}}, \beta_{\text{live}})$.
- **Demo mode:** Sets `exploring = False` (picks $\arg\max_a \hat{\mu}_{c,a}$ instead of stochastic Beta sampling) and shortens $W$ from `300 s` to `60 s`.

## 5. Worked Examples (Verified in Unit Tests)
1. **Effective defence (blocks writes while attacker keeps probing):**
   $N_{\text{total}} = 5$, $N_{\text{goals}} = 0$, $N_{\text{blocked}} = 4 \implies \text{blk} = 0.80,\; \text{eng} = 0.25,\; \text{pen} = 0 \implies r = 0.45 + 0.24 + 0.25 = \mathbf{0.94}$ (`score` increases).
2. **Ineffective defence (attacker logs in and writes anyway):**
   $N_{\text{total}} = 4$, $N_{\text{goals}} = 2$, $N_{\text{blocked}} = 1 \implies \text{blk} = 0.25,\; \text{eng} = 0.20,\; \text{pen} = 0.85 \implies r = \max(0, -0.125) = \mathbf{0.00}$ (`score` drops).
3. **Vanished attacker:**
   $N_{\text{total}} = 0 \implies$ `outcome = "inconclusive"`, $r = \text{None}$, `score_before == score_after` (unchanged).
