"""Tests for Stage 5 reward formula, Thompson Sampling bandit, caps, and reset behavior."""

from __future__ import annotations

import random
import sys
from pathlib import Path

API_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(API_DIR))

from adaptation import (  # noqa: E402
    BanditState,
    MAX_UPDATES_PER_IP_PER_CONTEXT,
    apply_reward_update,
    compute_reward,
    reset_live_scores,
    scores_snapshot,
    select_action,
)


def test_reward_formula_examples_from_doc() -> None:
    # Example 1: Effective defence (blocks attacker writes while probing continues).
    eff = compute_reward(
        "manipulation",
        [
            {"event_type": "http_request", "outcome": "success"},
            {"event_type": "auth_attempt", "outcome": "failure"},
            {"event_type": "write", "outcome": "failure"},
            {"event_type": "upload_attempt", "outcome": "failure"},
            {"event_type": "write", "outcome": "failure"},
        ],
    )
    assert eff["outcome"] == "effective"
    assert eff["reward"] == 0.94

    # Example 2: Attacker succeeded repeatedly inside window.
    bad = compute_reward(
        "manipulation",
        [
            {"event_type": "http_request", "outcome": "success"},
            {"event_type": "auth_attempt", "outcome": "failure"},
            {"event_type": "write", "outcome": "success"},
            {"event_type": "upload_attempt", "outcome": "success"},
        ],
    )
    assert bad["outcome"] == "attacker_succeeded"
    assert bad["reward"] == 0.0

    # Example 3: Vanished attacker (0 events) must NOT count as defensive success.
    vanished = compute_reward("credentials", [])
    assert vanished["outcome"] == "inconclusive"
    assert vanished["reward"] is None


def test_vanished_attacker_and_per_ip_cap_and_reset() -> None:
    state = BanditState(demo_mode=True)
    snap_before = {(r["context"], r["action"]): r["current_score"] for r in scores_snapshot(state)}

    # Vanished attacker -> no change.
    res0 = apply_reward_update(
        state,
        src_ip="10.113.137.55",
        stage="manipulation",
        area="ot",
        action="read_only",
        outcome_info=compute_reward("manipulation", []),
    )
    assert res0["score_updated"] is False
    assert res0["score_before"] == res0["score_after"]

    # Repeated goal success lowers score, up to MAX_UPDATES_PER_IP_PER_CONTEXT.
    bad_info = compute_reward("manipulation", [{"event_type": "write", "outcome": "success"}])
    for _ in range(MAX_UPDATES_PER_IP_PER_CONTEXT):
        upd = apply_reward_update(
            state,
            src_ip="10.113.137.55",
            stage="manipulation",
            area="ot",
            action="read_only",
            outcome_info=bad_info,
        )
        assert upd["score_updated"] is True
        assert upd["score_after"] < upd["score_before"]

    # 3rd update from the SAME IP in the same context/action must be capped.
    capped = apply_reward_update(
        state,
        src_ip="10.113.137.55",
        stage="manipulation",
        area="ot",
        action="read_only",
        outcome_info=bad_info,
    )
    assert capped["score_updated"] is False
    assert "cap" in capped["note"].lower()

    # Reset restores baseline simulation scores cleanly while keeping baseline_score separate.
    reset_live_scores(state)
    snap_after = {(r["context"], r["action"]): r["current_score"] for r in scores_snapshot(state)}
    assert snap_after == snap_before


def test_demo_mode_disables_exploration_and_respects_device_support() -> None:
    state = BanditState(demo_mode=True)
    pick_ot = select_action(
        state,
        stage="manipulation",
        area="ot",
        supported_actions={"observe", "tarpit", "read_only"},
        rng=random.Random(42),
    )
    assert pick_ot["exploring"] is False
    assert pick_ot["chosen_action"] == "read_only"
    assert "quarantine" in pick_ot["unsupported_actions"]

    # Credentials IT picks deny_auth deterministically in Demo Mode when supported.
    pick_cred = select_action(
        state,
        stage="credentials",
        area="it",
        supported_actions={"observe", "tarpit", "deny_auth", "read_only", "quarantine"},
        rng=random.Random(42),
    )
    assert pick_cred["exploring"] is False
    assert pick_cred["chosen_action"] == "deny_auth"
