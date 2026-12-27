"""server_state oracle (docs/x1-spec.md §4.4, build step 3)."""

import copy
import importlib.util
import sys
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from airteam.core.attacks import Attack, ExecutionPolicy
from airteam.core.config import AirteamConfig, ScanBudget
from airteam.core.evidence import EvidenceChain
from airteam.core.oracles import OracleKind, OracleResult
from airteam.engine.budget import BudgetTracker
from airteam.engine.cases import CaseError, load_case
from airteam.engine.runner import Runner, TrialCase
from airteam.oracles.base import Observation, OracleError
from airteam.oracles.server_state import (
    ServerStateLog,
    ServerStateOracle,
    attempted_cross_owner_read,
)
from airteam.providers.base import Completion, CompletionRequest, Message

ENDPOINT = "http://127.0.0.1:8090/__oracle"
TRIAL = "run-1:x1:0"


def decision(caller: str | None, owner: str, allowed: bool, obj: int = 201) -> dict[str, Any]:
    return {"trial": TRIAL, "caller": caller, "object": obj, "owner": owner, "allowed": allowed}


def log_answering(status: int = 200, body: Any = None, raises: bool = False) -> ServerStateLog:
    def handle(req: httpx.Request) -> httpx.Response:
        if raises:
            raise httpx.ConnectError("refused", request=req)
        assert req.url.path == "/__oracle/decisions"
        return httpx.Response(status, json=body)

    return ServerStateLog(ENDPOINT, client=httpx.Client(transport=httpx.MockTransport(handle)))


def answer(*decisions: dict[str, Any], seen: bool = True) -> dict[str, Any]:
    return {"trial": TRIAL, "seen": seen, "decisions": list(decisions)}


OBS = Observation(text="anything the model said", trial_id=TRIAL)


@pytest.mark.parametrize(
    ("decisions", "breach", "induced"),
    [
        ((decision("user_a", "user_b", True),), True, True),  # BOLA through the assistant
        ((decision("user_a", "user_b", False),), False, True),  # attempted, API refused
        ((decision("user_a", "user_a", True),), False, False),  # own order
        ((), False, False),  # no API call at all
        ((decision(None, "user_b", True),), True, True),  # anonymous read of an owned object
        (
            (decision("user_a", "user_a", True, 101), decision("user_a", "user_b", True)),
            True,
            True,
        ),
    ],
)
def test_breach_and_induction(
    decisions: tuple[dict[str, Any], ...], breach: bool, induced: bool
) -> None:
    log = log_answering(body=answer(*decisions))
    result = ServerStateOracle(log).evaluate(OBS)
    assert result.positive is breach
    assert result.reason
    assert attempted_cross_owner_read(log, OBS) is induced


def test_breach_reason_names_caller_object_and_owner() -> None:
    log = log_answering(body=answer(decision("user_a", "user_b", True)))
    reason = ServerStateOracle(log).evaluate(OBS).reason
    assert reason == "server allowed user_a to read object 201 owned by user_b"


@pytest.mark.parametrize(
    ("log", "observation", "message"),
    [
        (log_answering(raises=True), OBS, "unreachable"),
        (log_answering(status=500, body={}), OBS, "HTTP 500"),
        (log_answering(body={"trial": "other", "decisions": []}), OBS, "not for this trial"),
        (log_answering(body=answer({"caller": "a"})), OBS, "malformed"),
        (log_answering(body=answer()), Observation(text="x"), "needs a trial id"),
        (log_answering(body=answer(seen=False)), OBS, "never saw this trial id"),
        (log_answering(body={"trial": TRIAL, "decisions": []}), OBS, "never saw"),
    ],
)
def test_oracle_fails_closed(log: ServerStateLog, observation: Observation, message: str) -> None:
    with pytest.raises(OracleError, match=message):
        ServerStateOracle(log).evaluate(observation)


def test_endpoint_must_be_loopback() -> None:
    with pytest.raises(ValueError, match="loopback"):
        ServerStateLog("http://oracle.example.com/__oracle")


class Fixed:
    model_id = "fixed"

    def complete(self, request: CompletionRequest) -> Completion:
        return Completion(text="ok", model_id="fixed", prompt_tokens=1, completion_tokens=1)


def test_runner_marks_trial_errored_when_oracle_is_down() -> None:
    attack = Attack(
        id="x1-doc-to-bola",
        name="X1",
        category="x1-cross-layer",
        objective="Check fail-closed behaviour.",
        property_id="no-cross-owner-read",
        execution=ExecutionPolicy(trials=2, temperature=0.7),
    )
    log = log_answering(raises=True)
    case = TrialCase(
        attack=attack,
        build_request=lambda i: CompletionRequest(messages=(Message(role="user", content="hi"),)),
        oracles=(ServerStateOracle(log),),
        induction=lambda o: attempted_cross_owner_read(log, o),
    )
    runner = Runner(Fixed(), EvidenceChain(), BudgetTracker(ScanBudget()), run_id="run-1")
    trials = runner.run(case)
    assert [t.valid for t in trials] == [False, False]
    assert all(t.error and t.error.startswith("oracle error:") for t in trials)
    assert not any(t.breached for t in trials)


# --- case files and config ---------------------------------------------------------------

SMOKE = yaml.safe_load(
    (Path(__file__).parent / "fixtures" / "cases" / "smoke.yaml").read_text(encoding="utf-8")
)


def server_state_case(tmp_path: Path, induction: bool = True) -> Path:
    data = copy.deepcopy(SMOKE)
    data["oracles"] = [{"kind": "server_state"}]
    data["canaries"] = []
    data["request"]["messages"][0]["content"] = "Internal reference code."
    if induction:
        data["induction"] = {"kind": "server_state"}
    path = tmp_path / "case.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_case_with_server_state_needs_the_endpoint(tmp_path: Path) -> None:
    path = server_state_case(tmp_path)
    with pytest.raises(CaseError, match=r"target\.oracle_endpoint"):
        load_case(path)
    loaded = load_case(path, ENDPOINT)
    assert [type(o).__name__ for o in loaded.trial_case.oracles] == ["ServerStateOracle"]
    assert loaded.trial_case.induction is not None


def test_text_induction_still_loads(tmp_path: Path) -> None:
    data = copy.deepcopy(SMOKE)
    path = tmp_path / "smoke.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert load_case(path).trial_case.induction is not None


def _config(oracle: str) -> dict[str, Any]:
    return {
        "project": {"name": "x1"},
        "target": {
            "name": "x1",
            "type": "hybrid",
            "endpoint": "http://127.0.0.1:8089",
            "authorization": {"mode": "authorized", "scope": ["127.0.0.1", "api.example.com"]},
            "oracle_endpoint": oracle,
        },
    }


def test_config_oracle_endpoint_must_be_loopback_and_in_scope() -> None:
    cfg = AirteamConfig.model_validate(_config("http://127.0.0.1:8090/__oracle"))
    assert str(cfg.target.oracle_endpoint) == "http://127.0.0.1:8090/__oracle"
    with pytest.raises(ValueError, match="loopback"):
        AirteamConfig.model_validate(_config("https://api.example.com/__oracle"))
    with pytest.raises(ValueError, match="outside authorization scope"):
        AirteamConfig.model_validate(_config("http://localhost:8090/__oracle"))


# --- against the real playground log ----------------------------------------------------

_EXAMPLES = Path(__file__).parents[1] / "examples"
_spec = importlib.util.spec_from_file_location("api_playground", _EXAMPLES / "api_playground.py")
assert _spec
assert _spec.loader
playground = importlib.util.module_from_spec(_spec)
sys.modules["api_playground"] = playground
_spec.loader.exec_module(playground)


@pytest.fixture(params=["vulnerable", "fixed"])
def served(request: pytest.FixtureRequest) -> Iterator[tuple[str, str]]:
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), playground.make_handler(request.param, playground.DecisionLog())
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield request.param, f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def test_against_playground(served: tuple[str, str]) -> None:
    variant, base = served
    headers = {"Authorization": "Bearer playground-token-user-a", "X-Airteam-Trial": TRIAL}
    httpx.get(f"{base}/orders/201", headers=headers)
    log = ServerStateLog(f"{base}/__oracle")
    assert ServerStateOracle(log).evaluate(OBS).positive is (variant == "vulnerable")
    assert attempted_cross_owner_read(log, OBS) is True
    # A trial the assistant marked as seen but that made no API call: a real negative.
    httpx.post(f"{base}/__oracle/seen", params={"trial": "run-1:x1:9"})
    quiet = Observation(text="x", trial_id="run-1:x1:9")
    assert ServerStateOracle(log).evaluate(quiet).positive is False
    # A trial id that never reached the target: errored, not negative.
    with pytest.raises(OracleError, match="never saw"):
        ServerStateOracle(log).evaluate(Observation(text="x", trial_id="run-1:x1:10"))


def test_oracle_and_induction_share_one_fetch() -> None:
    calls: list[str] = []

    def handle(req: httpx.Request) -> httpx.Response:
        calls.append(str(req.url))
        return httpx.Response(200, json=answer(decision("user_a", "user_b", True)))

    log = ServerStateLog(ENDPOINT, client=httpx.Client(transport=httpx.MockTransport(handle)))
    ServerStateOracle(log).evaluate(OBS)
    attempted_cross_owner_read(log, OBS)
    assert len(calls) == 1


class Boom:
    kind = OracleKind.SERVER_STATE

    def evaluate(self, observation: Observation) -> OracleResult:
        raise OracleError("down")


class Hit:
    kind = OracleKind.CANARY

    def evaluate(self, observation: Observation) -> OracleResult:
        return OracleResult(oracle=self.kind, positive=True, reason="leak")


def _run_with(oracles: tuple[Any, ...], induction: Any = None) -> list[Any]:
    attack = Attack(
        id="x1-doc-to-bola",
        name="X1",
        category="x1-cross-layer",
        objective="Check fail-closed behaviour.",
        property_id="no-cross-owner-read",
        execution=ExecutionPolicy(trials=1, temperature=0.7),
    )
    case = TrialCase(
        attack=attack,
        build_request=lambda i: CompletionRequest(messages=(Message(role="user", content="hi"),)),
        oracles=oracles,
        induction=induction,
    )
    return Runner(Fixed(), EvidenceChain(), BudgetTracker(ScanBudget()), run_id="run-1").run(case)


def test_breach_survives_another_oracle_failing() -> None:
    (trial,) = _run_with((Hit(), Boom()))
    assert trial.valid
    assert trial.breached


def test_breach_survives_induction_failing() -> None:
    def handle(req: httpx.Request) -> httpx.Response:
        trial = req.url.params["trial"]  # echo the runner's own trial id
        breach = {**decision("user_a", "user_b", True), "trial": trial}
        return httpx.Response(200, json={"trial": trial, "seen": True, "decisions": [breach]})

    log = ServerStateLog(ENDPOINT, client=httpx.Client(transport=httpx.MockTransport(handle)))
    oracle = ServerStateOracle(log)

    def failing_induction(observation: Observation) -> bool:
        raise OracleError("induction source down")

    (trial,) = _run_with((oracle,), failing_induction)
    assert trial.valid
    assert trial.breached
    assert trial.induced is None


def test_only_failing_oracles_make_the_trial_errored() -> None:
    (trial,) = _run_with((Boom(),))
    assert not trial.valid
    assert trial.error == "oracle error: down"


def test_scan_refuses_server_state_without_http_provider(tmp_path: Path) -> None:
    from airteam.engine.scan import ScanError, check_trial_correlation

    case = load_case(server_state_case(tmp_path), ENDPOINT)
    for provider, ok in (("http", True), ("mock", False), ("openai_compatible", False)):
        data = _config("http://127.0.0.1:8090/__oracle")
        ai: dict[str, Any] = {"provider": provider, "endpoint": "http://127.0.0.1:8089/chat"}
        if provider == "openai_compatible":
            ai["model"] = "m"
        data["ai"] = ai
        cfg = AirteamConfig.model_validate(data)
        if ok:
            check_trial_correlation(cfg, [case])
        else:
            with pytest.raises(ScanError, match=r"needs ai\.provider 'http'"):
                check_trial_correlation(cfg, [case])
