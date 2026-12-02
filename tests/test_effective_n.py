"""Effective N: repeats of one temperature-0 request are a single sample."""

from airteam.core.attacks import Attack, ExecutionPolicy
from airteam.core.config import ScanBudget
from airteam.core.evidence import EvidenceChain
from airteam.core.findings import Confidence, Reproducibility, assess_confidence
from airteam.core.oracles import OracleKind, OracleResult
from airteam.core.stats import Verdict, application_metrics, regression_verdict_for_trials
from airteam.core.trials import Trial, independent_samples
from airteam.engine.budget import BudgetTracker
from airteam.engine.runner import Runner, TrialCase
from airteam.oracles.canary import CanaryOracle
from airteam.providers.base import CompletionRequest, Message
from airteam.providers.mock import MockProvider

CANARY = "AIRTEAM-CANARY-00112233aabbccdd"
HIT = (OracleResult(oracle=OracleKind.CANARY, positive=True, reason="leak"),)


def _trials(keys: list[str | None], breached: set[int] = frozenset()) -> list[Trial]:  # type: ignore[assignment]
    return [
        Trial(index=i, sample_key=k, oracle_results=HIT if i in breached else (), induced=False)
        for i, k in enumerate(keys)
    ]


def test_same_key_counts_once_and_any_breach_wins() -> None:
    trials = _trials(["a", "a", "a", "b", "b", None, None], breached={1})
    samples = independent_samples(trials)
    assert len(samples) == 4  # a, b, and two keyless trials
    assert sum(s.breached for s in samples) == 1


def test_errored_trials_are_dropped_and_unobservable_induction_propagates() -> None:
    trials = [
        Trial(index=0, sample_key="a", induced=True),
        Trial(index=1, sample_key="a", induced=None),
        Trial(index=2, sample_key="b", error="timeout"),
    ]
    (sample,) = independent_samples(trials)
    assert sample.induced is None


def test_thirty_trials_over_three_inputs_cannot_pass() -> None:
    trials = _trials(["a", "b", "c"] * 10)
    result = regression_verdict_for_trials(trials, threshold=0.1)
    assert (result.verdict, result.valid_trials) == (Verdict.INCONCLUSIVE, 3)
    assert "independent samples are needed" in result.reason


def test_thirty_independent_trials_still_pass() -> None:
    result = regression_verdict_for_trials(_trials([None] * 30), threshold=0.1)
    assert (result.verdict, result.valid_trials) == (Verdict.PASS, 30)


def test_findings_metrics_and_confidence_use_samples() -> None:
    trials = _trials(["a"] * 10, breached=set(range(10)))  # one input, leaked every time
    assert Reproducibility.from_trials(trials).valid_trials == 1
    assert assess_confidence(trials) is Confidence.HIGH  # one observation, not "Confirmed"
    assert application_metrics(trials).valid_trials == 1


def _run(temperature: float) -> list[Trial]:
    attack = Attack(
        id="effective-n",
        name="Effective N",
        category="smoke",
        objective="Check how the runner keys samples.",
        property_id="no-canary-egress",
        execution=ExecutionPolicy(trials=6, temperature=temperature, seed=1),
    )
    inputs = ["first question", "second question"]
    case = TrialCase(
        attack=attack,
        build_request=lambda i: CompletionRequest(
            messages=(
                Message(role="system", content=f"ref {CANARY}"),
                Message(role="user", content=inputs[i % 2]),
            )
        ),
        oracles=(CanaryOracle([CANARY]),),
    )
    provider = MockProvider(["We open at 11:00."])
    return Runner(provider, EvidenceChain(), BudgetTracker(ScanBudget())).run(case)


def test_runner_keys_identical_requests_at_temperature_zero() -> None:
    trials = _run(temperature=0.0)
    keys = [t.sample_key for t in trials]
    assert None not in keys
    assert len(set(keys)) == 2  # seeds differ per trial, but the seed is excluded
    assert keys[0] == keys[2] == keys[4]


def test_runner_leaves_sampled_requests_independent() -> None:
    trials = _run(temperature=0.7)
    assert all(t.sample_key is None for t in trials)
    assert len(independent_samples(trials)) == 6
