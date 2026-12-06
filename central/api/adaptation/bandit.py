"""Thompson Sampling contextual bandit + documented reward evaluation (Stage 5)."""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

STAGES = ("recon", "credentials", "intrusion", "manipulation")
AREAS = ("it", "ot")
ACTIONS = ("observe", "tarpit", "deny_auth", "read_only", "quarantine")

OUTCOME_WINDOW_NORMAL_S = 300
OUTCOME_WINDOW_DEMO_S = 60
DEFAULT_ACTION_TTL_S = 300
MAX_UPDATES_PER_IP_PER_CONTEXT = 2

VALID_CONTEXT_ACTIONS: dict[tuple[str, str], list[str]] = {
    ("recon", "it"): ["observe", "tarpit", "quarantine"],
    ("recon", "ot"): ["observe", "tarpit"],
    ("credentials", "it"): ["observe", "tarpit", "deny_auth", "quarantine"],
    ("credentials", "ot"): ["observe", "tarpit", "deny_auth"],
    ("intrusion", "it"): ["observe", "tarpit", "deny_auth", "read_only", "quarantine"],
    ("intrusion", "ot"): ["observe", "tarpit", "read_only", "quarantine"],
    ("manipulation", "it"): ["observe", "read_only", "deny_auth", "quarantine"],
    ("manipulation", "ot"): ["observe", "read_only", "quarantine"],
}

# Documented simulated baseline priors Beta(alpha_0, beta_0). Kept distinct from live updates.
BASELINE_PRIORS: dict[tuple[str, str], dict[str, tuple[float, float]]] = {
    ("recon", "it"): {"observe": (2.0, 2.0), "tarpit": (2.8, 1.5), "quarantine": (1.8, 2.4)},
    ("recon", "ot"): {"observe": (2.0, 2.0), "tarpit": (2.6, 1.6)},
    ("credentials", "it"): {"observe": (1.4, 2.8), "tarpit": (2.4, 1.8), "deny_auth": (3.2, 1.2), "quarantine": (2.2, 2.0)},
    ("credentials", "ot"): {"observe": (1.4, 2.8), "tarpit": (2.3, 1.8), "deny_auth": (3.0, 1.3)},
    ("intrusion", "it"): {"observe": (1.2, 3.0), "tarpit": (2.0, 2.2), "deny_auth": (2.6, 1.7), "read_only": (2.8, 1.5), "quarantine": (3.1, 1.3)},
    ("intrusion", "ot"): {"observe": (1.2, 3.0), "tarpit": (2.0, 2.2), "read_only": (3.1, 1.3), "quarantine": (2.4, 1.9)},
    ("manipulation", "it"): {"observe": (1.1, 3.2), "read_only": (3.3, 1.2), "deny_auth": (2.6, 1.7), "quarantine": (2.9, 1.5)},
    ("manipulation", "ot"): {"observe": (1.1, 3.2), "read_only": (3.4, 1.1), "quarantine": (2.5, 1.8)},
}


def context_key(stage: str, area: str) -> str:
    st = stage if stage in STAGES else "recon"
    ar = area if area in AREAS else "it"
    return f"{st}|{ar}"


@dataclass
class BanditState:
    """Mutable live scores separated cleanly from starting simulation baseline."""

    live_deltas: dict[str, dict[str, list[float]]] = field(default_factory=dict)
    live_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    ip_update_counts: dict[str, int] = field(default_factory=dict)
    demo_mode: bool = False
    reset_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "live_deltas": self.live_deltas,
            "live_counts": self.live_counts,
            "ip_update_counts": self.ip_update_counts,
            "demo_mode": self.demo_mode,
            "reset_count": self.reset_count,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BanditState":
        return cls(
            live_deltas={str(k): {str(ak): [float(av[0]), float(av[1])] for ak, av in v.items()} for k, v in (data.get("live_deltas") or {}).items()},
            live_counts={str(k): {str(ak): int(av) for ak, av in v.items()} for k, v in (data.get("live_counts") or {}).items()},
            ip_update_counts={str(k): int(v) for k, v in (data.get("ip_update_counts") or {}).items()},
            demo_mode=bool(data.get("demo_mode", False)),
            reset_count=int(data.get("reset_count", 0)),
        )


def _alpha_beta(state: BanditState, stage: str, area: str, action: str) -> tuple[float, float, float, float]:
    priors = BASELINE_PRIORS.get((stage, area), {})
    a0, b0 = priors.get(action, (1.5, 1.5))
    ckey = context_key(stage, area)
    da, db = (state.live_deltas.get(ckey, {}).get(action) or [0.0, 0.0])
    return a0, b0, a0 + da, b0 + db


def estimated_score(alpha: float, beta: float) -> float:
    return round(alpha / max(1e-9, alpha + beta), 4)


def scores_snapshot(state: BanditState) -> list[dict[str, Any]]:
    """Return every (context, action) entry separating baseline simulation from live updates."""
    rows: list[dict[str, Any]] = []
    for (stage, area), valid_actions in VALID_CONTEXT_ACTIONS.items():
        ckey = context_key(stage, area)
        for action in valid_actions:
            a0, b0, alpha, beta = _alpha_beta(state, stage, area, action)
            rows.append({
                "context": ckey,
                "stage": stage,
                "area": area,
                "action": action,
                "baseline_source": "documented_simulation",
                "baseline_score": estimated_score(a0, b0),
                "current_score": estimated_score(alpha, beta),
                "live_updates": int(state.live_counts.get(ckey, {}).get(action, 0)),
                "alpha": round(alpha, 3),
                "beta": round(beta, 3),
            })
    return rows


def select_action(
    state: BanditState,
    *,
    stage: str,
    area: str,
    supported_actions: set[str] | list[str],
    rng: random.Random | None = None,
) -> dict[str, Any]:
    """Select an action via Thompson Sampling (or greedy in Demo Mode) among valid supported choices."""
    st = stage if stage in STAGES else "recon"
    ar = area if area in AREAS else "it"
    valid_actions = VALID_CONTEXT_ACTIONS[(st, ar)]
    sup_set = set(supported_actions) | {"observe"}
    candidates = [a for a in valid_actions if a in sup_set] or ["observe"]
    unsupported = [a for a in valid_actions if a not in sup_set]

    sampler = rng or random.Random()
    choices: list[dict[str, Any]] = []
    for action in candidates:
        a0, b0, alpha, beta = _alpha_beta(state, st, ar, action)
        est = estimated_score(alpha, beta)
        draw = est if state.demo_mode else round(sampler.betavariate(alpha, beta), 4)
        choices.append({
            "action": action,
            "baseline_score": estimated_score(a0, b0),
            "estimated_score": est,
            "sampled_score": draw,
            "live_updates": int(state.live_counts.get(context_key(st, ar), {}).get(action, 0)),
        })

    greedy = max(choices, key=lambda c: (c["estimated_score"], c["action"] != "observe"))
    chosen = greedy if state.demo_mode else max(choices, key=lambda c: (c["sampled_score"], c["action"] != "observe"))
    exploring = (not state.demo_mode) and (chosen["action"] != greedy["action"])

    return {
        "context": context_key(st, ar),
        "stage": st,
        "area": ar,
        "chosen_action": chosen["action"],
        "score_before": chosen["estimated_score"],
        "exploring": exploring,
        "demo_mode": state.demo_mode,
        "choices": choices,
        "unsupported_actions": unsupported,
    }


def _is_goal_event(stage: str, ev: dict[str, Any]) -> bool:
    if ev.get("outcome") != "success":
        return False
    etype = str(ev.get("event_type", ""))
    cmd = str(ev.get("command", "")).lower()
    if stage == "credentials":
        return etype == "auth_attempt"
    if stage == "intrusion":
        return etype in ("command", "download_attempt")
    if stage == "manipulation":
        return etype in ("write", "upload_attempt", "reboot") or (etype == "command" and "reboot" in cmd)
    return etype in ("auth_attempt", "write", "upload_attempt", "command")


def compute_reward(stage: str, follow_up_events: list[dict[str, Any]]) -> dict[str, Any]:
    """Apply the documented reward formula from docs/REWARD_FORMULA.md."""
    n_total = len(follow_up_events)
    if n_total == 0:
        return {
            "outcome": "inconclusive",
            "reward": None,
            "events_total": 0,
            "goals_achieved": 0,
            "blocked_events": 0,
            "note": "No follow-up activity in outcome window; vanished attacker does not count as success.",
        }

    n_goals = sum(1 for ev in follow_up_events if _is_goal_event(stage, ev))
    n_blocked = sum(1 for ev in follow_up_events if ev.get("outcome") == "failure")

    blk = n_blocked / n_total
    eng = 0.25 * min(1.0, n_total / 5.0)
    pen = min(0.85, 0.45 * n_goals)
    raw = 0.45 + 0.30 * blk + eng - pen
    reward = round(max(0.0, min(1.0, raw)), 4)

    if n_goals == 0 and reward >= 0.65:
        outcome = "effective"
    elif n_goals > 0 and reward <= 0.35:
        outcome = "attacker_succeeded"
    else:
        outcome = "mixed"

    return {
        "outcome": outcome,
        "reward": reward,
        "events_total": n_total,
        "goals_achieved": n_goals,
        "blocked_events": n_blocked,
        "note": f"{n_total} follow-up event(s), {n_blocked} blocked/failed, {n_goals} attacker goal(s).",
    }


def apply_reward_update(
    state: BanditState,
    *,
    src_ip: str,
    stage: str,
    area: str,
    action: str,
    outcome_info: dict[str, Any],
) -> dict[str, Any]:
    """Update live Beta counters unless inconclusive or per-IP update cap is reached."""
    ckey = context_key(stage, area)
    _, _, alpha_before, beta_before = _alpha_beta(state, stage, area, action)
    score_before = estimated_score(alpha_before, beta_before)

    reward = outcome_info.get("reward")
    if reward is None:
        return {"score_before": score_before, "score_after": score_before, "score_updated": False, "note": outcome_info.get("note", "")}

    cap_key = f"{src_ip}|{ckey}|{action}"
    used = state.ip_update_counts.get(cap_key, 0)
    if used >= MAX_UPDATES_PER_IP_PER_CONTEXT:
        return {
            "score_before": score_before,
            "score_after": score_before,
            "score_updated": False,
            "note": f"Per-IP cap ({MAX_UPDATES_PER_IP_PER_CONTEXT}) reached for {src_ip} in {ckey}.",
        }

    r_val = float(reward)
    ctx_deltas = state.live_deltas.setdefault(ckey, {})
    cur = ctx_deltas.setdefault(action, [0.0, 0.0])
    cur[0] += r_val
    cur[1] += 1.0 - r_val

    ctx_cnts = state.live_counts.setdefault(ckey, {})
    ctx_cnts[action] = ctx_cnts.get(action, 0) + 1
    state.ip_update_counts[cap_key] = used + 1

    _, _, alpha_after, beta_after = _alpha_beta(state, stage, area, action)
    score_after = estimated_score(alpha_after, beta_after)
    return {
        "score_before": score_before,
        "score_after": score_after,
        "score_updated": True,
        "note": outcome_info.get("note", ""),
    }


def reset_live_scores(state: BanditState) -> BanditState:
    """Clear live learned deltas & per-IP caps while preserving baseline simulation scores."""
    state.live_deltas.clear()
    state.live_counts.clear()
    state.ip_update_counts.clear()
    state.reset_count += 1
    return state
