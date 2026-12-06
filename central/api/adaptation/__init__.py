"""TRAPSIG Stage 5 contextual bandit learner for adaptive honeypot defence."""

from .bandit import (
    ACTIONS,
    AREAS,
    BASELINE_PRIORS,
    MAX_UPDATES_PER_IP_PER_CONTEXT,
    OUTCOME_WINDOW_DEMO_S,
    OUTCOME_WINDOW_NORMAL_S,
    STAGES,
    VALID_CONTEXT_ACTIONS,
    BanditState,
    apply_reward_update,
    compute_reward,
    context_key,
    reset_live_scores,
    scores_snapshot,
    select_action,
)

__all__ = [
    "ACTIONS",
    "AREAS",
    "BASELINE_PRIORS",
    "BanditState",
    "MAX_UPDATES_PER_IP_PER_CONTEXT",
    "OUTCOME_WINDOW_DEMO_S",
    "OUTCOME_WINDOW_NORMAL_S",
    "STAGES",
    "VALID_CONTEXT_ACTIONS",
    "apply_reward_update",
    "compute_reward",
    "context_key",
    "reset_live_scores",
    "scores_snapshot",
    "select_action",
]
