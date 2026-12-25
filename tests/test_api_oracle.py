"""response_diff oracle (api-scanner-spec §5, §6, build step 6)."""

import pytest

from airteam.api.executor import ApiResponse
from airteam.api.oracle import Outcome, compare, judge

OWNER_BODY = b'{"id": 101, "owner": "user_a", "total": 18.5}'


def ok(body: bytes = OWNER_BODY, status: int = 200) -> ApiResponse:
    return ApiResponse(status=status, body=body)


@pytest.mark.parametrize(
    ("reference", "probe", "outcome"),
    [
        # Breach: both 2xx, same body (key order and whitespace do not matter).
        (ok(), ok(), Outcome.BREACH),
        (ok(), ok(b'{"total":18.5,"owner":"user_a","id":101}'), Outcome.BREACH),
        (ok(b"plain text"), ok(b"plain text", 203), Outcome.BREACH),
        # Heuristic: probe answered, but not with the owner's data.
        (ok(), ok(b'{"id": 201, "owner": "user_b"}'), Outcome.HEURISTIC),
        (ok(), ok(b"{}"), Outcome.HEURISTIC),
        (ok(b"plain text"), ok(b"Plain text"), Outcome.HEURISTIC),
        # Denied: 401, 403 and 404 (hiding existence is a valid control).
        (ok(), ApiResponse(status=401, body=b"{}"), Outcome.DENIED),
        (ok(), ApiResponse(status=403), Outcome.DENIED),
        # 400, 405 and 410 are refusals too.
        (ok(), ApiResponse(status=400), Outcome.DENIED),
        (ok(), ApiResponse(status=405, body=b"{}"), Outcome.DENIED),
        # Empty reference body: an empty refusal is not "the same body".
        (ok(b""), ApiResponse(status=401, body=b""), Outcome.DENIED),
        # Error statuses carrying the owner's object still leak it.
        (ok(), ApiResponse(status=404, body=OWNER_BODY), Outcome.BREACH),
        (ok(), ApiResponse(status=500, body=OWNER_BODY), Outcome.BREACH),
        # Other statuses: neither data nor a refusal.
        (ok(), ApiResponse(status=302), Outcome.OTHER),
        (ok(), ApiResponse(status=429), Outcome.OTHER),
        (ok(), ApiResponse(status=408), Outcome.OTHER),
        (ok(), ApiResponse(status=423), Outcome.OTHER),
        (ok(), ApiResponse(status=422), Outcome.OTHER),
        (ok(), ApiResponse(status=503, body=b"busy"), Outcome.OTHER),
        # Probe errors: no usable response.
        (ok(), ApiResponse(status=None, error="request timed out"), Outcome.ERROR),
        (ok(), ApiResponse(status=200, body=b"{", error="cut off"), Outcome.ERROR),
        # Invalid: the owner / allowed identity could not read it either.
        (ApiResponse(status=404), ok(), Outcome.INVALID),
        (ApiResponse(status=401), ApiResponse(status=401), Outcome.INVALID),
        (ApiResponse(status=None, error="connection failed"), ok(), Outcome.INVALID),
        (ApiResponse(status=200, body=b"x", error="cut off"), ok(b"x"), Outcome.INVALID),
    ],
)
def test_compare(reference: ApiResponse, probe: ApiResponse, outcome: Outcome) -> None:
    result = compare(reference, probe)
    assert result.outcome is outcome
    assert result.reason


DENIED = ApiResponse(status=404)


def test_judge_confirmed_breach_needs_agreement() -> None:
    verdict = judge("bola:x", [(ok(), [ok()]), (ok(), [ok()])])
    assert verdict.outcome is Outcome.BREACH
    assert "in all 2 trials" in verdict.reason
    assert verdict.breach_indexes == (0,)


def test_judge_flaky_when_trials_disagree() -> None:
    verdict = judge("bola:x", [(ok(), [ok()]), (ok(), [DENIED])])
    assert verdict.outcome is Outcome.FLAKY
    assert verdict.reason == "trials disagree: breach, denied"
    assert verdict.breach_indexes == ()


def test_judge_flaky_when_reference_fails_in_one_trial() -> None:
    verdict = judge("bola:x", [(ok(), [DENIED]), (DENIED, [DENIED])])
    assert verdict.outcome is Outcome.FLAKY


def test_judge_auth_reports_worst_probe_and_which_breached() -> None:
    # Auth test: probe 0 = no token, probe 1 = malformed token.
    trial = (ok(), [ok(), ApiResponse(status=401)])
    verdict = judge("auth:x", [trial, trial])
    assert verdict.outcome is Outcome.BREACH
    assert [p.outcome for p in verdict.probes] == [Outcome.BREACH, Outcome.DENIED]
    assert verdict.breach_indexes == (0,)


@pytest.mark.parametrize(
    ("probes", "outcome"),
    [
        ([DENIED, DENIED], Outcome.DENIED),
        ([DENIED, ok(b"{}")], Outcome.HEURISTIC),
        ([DENIED, ApiResponse(status=500)], Outcome.OTHER),
        ([ApiResponse(status=None, error="x"), ApiResponse(status=500)], Outcome.ERROR),
    ],
)
def test_judge_rank(probes: list[ApiResponse], outcome: Outcome) -> None:
    trial = (ok(), probes)
    assert judge("auth:x", [trial, trial]).outcome is outcome


def test_judge_invalid_reference() -> None:
    trial = (DENIED, [ok()])
    verdict = judge("bfla:x", [trial, trial])
    assert verdict.outcome is Outcome.INVALID
    assert verdict.reason.startswith("reference request failed: HTTP 404")


def test_consistent_breach_is_not_masked_by_another_flaky_probe() -> None:
    verdict = judge(
        "auth:x",
        [(ok(), [ok(), ApiResponse(status=401)]), (ok(), [ok(), ApiResponse(status=500)])],
    )
    assert verdict.outcome is Outcome.BREACH
    assert verdict.breach_indexes == (0,)


def test_breach_in_only_one_trial_is_flaky_not_confirmed() -> None:
    verdict = judge("auth:x", [(ok(), [ok(), ok()]), (ok(), [DENIED, DENIED])])
    assert verdict.outcome is Outcome.FLAKY
    assert verdict.breach_indexes == ()


def test_trials_must_have_the_same_probes() -> None:
    with pytest.raises(ValueError, match="same probes"):
        judge("auth:x", [(ok(), [ok(), ok()]), (ok(), [ok()])])


def test_judge_needs_a_trial() -> None:
    with pytest.raises(ValueError, match="at least one trial"):
        judge("x", [])
