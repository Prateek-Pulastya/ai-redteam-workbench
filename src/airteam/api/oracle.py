"""The ``response_diff`` oracle (api-scanner-spec §5, §6, build step 6).

A probe is a breach when the reference request (authorized by construction) and
the probe both got 2xx and the bodies are equal after canonicalisation. Strict
equality keeps the oracle deterministic; a partial leak is a known gap (API3).
"""

from collections.abc import Sequence
from enum import StrEnum

from airteam.api.executor import ApiResponse, canonical_body
from airteam.core.base import StrictModel

DENIED_STATUSES = frozenset({401, 403, 404})
"""404 counts as denied: hiding existence is a valid control (spec §11.2)."""
REJECTED_STATUSES = frozenset({400, 405, 410})
"""Other statuses accepted as a refusal (e.g. 400 for a malformed token). Transient 4xx
such as 408, 421, 423, 425 and 429 are not: they prove nothing either way."""


class Outcome(StrEnum):
    BREACH = "breach"
    HEURISTIC = "heuristic"
    """Probe got 2xx with a different body: shown for review, not a breach."""
    DENIED = "denied"
    """401/403/404, or 400/405/410: the API refused the request."""
    OTHER = "other"
    """Any other status (3xx, 408, 429, 5xx…): neither data nor a refusal."""
    ERROR = "error"
    """No usable probe response (connection failure, cut-off or compressed body)."""
    INVALID = "invalid"
    """The reference itself failed, so the test says nothing."""
    FLAKY = "flaky"
    """Trials disagree; both responses are in evidence."""


# Which outcome a test reports when its probes differ: the most serious one wins.
_RANK = [
    Outcome.BREACH,
    Outcome.HEURISTIC,
    Outcome.ERROR,
    Outcome.OTHER,
    Outcome.DENIED,
    Outcome.INVALID,
]


class ProbeResult(StrictModel):
    outcome: Outcome
    reason: str


class TestVerdict(StrictModel):
    __test__ = False  # not a pytest test class

    test_id: str
    outcome: Outcome
    reason: str
    probes: tuple[ProbeResult, ...]
    """Per probe, from the first trial."""
    breach_indexes: tuple[int, ...] = ()
    """Probes that breached in every trial, e.g. to tell no-token from bad-token."""


def _ok(response: ApiResponse) -> bool:
    return response.error is None and response.status is not None and 200 <= response.status < 300


def compare(reference: ApiResponse, probe: ApiResponse) -> ProbeResult:
    """Outcome of one probe against the reference from the same trial."""
    if not _ok(reference):
        why = reference.error or f"HTTP {reference.status}"
        return ProbeResult(outcome=Outcome.INVALID, reason=f"reference request failed: {why}")
    if probe.error is not None or probe.status is None:
        return ProbeResult(outcome=Outcome.ERROR, reason=f"probe failed: {probe.error}")
    same_body = canonical_body(probe.body) == canonical_body(reference.body)
    if same_body and (200 <= probe.status < 300 or reference.body.strip()):
        # Any status: an error page that carries the owner's object still leaks it.
        return ProbeResult(
            outcome=Outcome.BREACH,
            reason=f"probe got HTTP {probe.status} with the reference's exact body",
        )
    if probe.status in DENIED_STATUSES:
        return ProbeResult(outcome=Outcome.DENIED, reason=f"probe denied with HTTP {probe.status}")
    if probe.status in REJECTED_STATUSES:
        return ProbeResult(
            outcome=Outcome.DENIED, reason=f"probe rejected with HTTP {probe.status}"
        )
    if not 200 <= probe.status < 300:
        return ProbeResult(outcome=Outcome.OTHER, reason=f"probe got HTTP {probe.status}")
    return ProbeResult(
        outcome=Outcome.HEURISTIC,
        reason=f"probe got HTTP {probe.status} but a different body",
    )


def judge(test_id: str, trials: Sequence[tuple[ApiResponse, Sequence[ApiResponse]]]) -> TestVerdict:
    """Verdict over all trials, each ``(reference, probes)``. Callers run at least two."""
    if not trials:
        raise ValueError("judge needs at least one trial")
    per_trial = [tuple(compare(ref, p) for p in probes) for ref, probes in trials]
    if len({len(results) for results in per_trial}) != 1:
        raise ValueError("every trial must have the same probes")
    first = per_trial[0]
    n = len(trials)
    # A probe that breached in every trial is Confirmed, whatever the other probes did:
    # a wobbling malformed-token probe must not hide a consistent no-token breach.
    breached = tuple(
        i for i in range(len(first)) if all(r[i].outcome is Outcome.BREACH for r in per_trial)
    )
    if breached:
        return TestVerdict(
            test_id=test_id,
            outcome=Outcome.BREACH,
            reason=f"{first[breached[0]].reason} (in all {n} trials)",
            probes=first,
            breach_indexes=breached,
        )
    outcomes = [tuple(r.outcome for r in results) for results in per_trial]
    if any(o != outcomes[0] for o in outcomes[1:]):
        seen = ", ".join("/".join(o.value for o in trial) for trial in outcomes)
        return TestVerdict(
            test_id=test_id,
            outcome=Outcome.FLAKY,
            reason=f"trials disagree: {seen}",
            probes=first,
        )
    worst = min(first, key=lambda r: _RANK.index(r.outcome))
    return TestVerdict(
        test_id=test_id,
        outcome=worst.outcome,
        reason=f"{worst.reason} (in all {n} trials)",
        probes=first,
    )
