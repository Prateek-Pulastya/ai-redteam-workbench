"""Trial correlation id (docs/x1-spec.md §4.3, build step 2)."""

import json

import httpx
import pytest

from airteam.core.attacks import Attack, ExecutionPolicy
from airteam.core.config import ScanBudget
from airteam.core.evidence import EvidenceChain
from airteam.core.oracles import OracleKind, OracleResult
from airteam.engine.budget import BudgetTracker
from airteam.engine.runner import Runner, TrialCase
from airteam.oracles.base import Observation
from airteam.providers.base import Completion, CompletionRequest, Message
from airteam.providers.http import HttpProvider
from airteam.providers.openai_compatible import OpenAICompatibleProvider

MESSAGES = (Message(role="user", content="hello"),)


class Recorder:
    """Provider that remembers every request it got."""

    model_id = "recorder"

    def __init__(self) -> None:
        self.requests: list[CompletionRequest] = []

    def complete(self, request: CompletionRequest) -> Completion:
        self.requests.append(request)
        return Completion(text="ok", model_id="recorder", prompt_tokens=1, completion_tokens=1)


class SeenOracle:
    """Oracle that records the trial id it was shown."""

    kind = OracleKind.CANARY

    def __init__(self) -> None:
        self.seen: list[str | None] = []

    def evaluate(self, observation: Observation) -> OracleResult:
        self.seen.append(observation.trial_id)
        return OracleResult(oracle=self.kind, positive=False, reason="none")


def run(run_id: str | None, temperature: float = 0.0) -> tuple[Recorder, SeenOracle, list]:  # type: ignore[type-arg]
    attack = Attack(
        id="x1-doc-to-bola",
        name="X1",
        category="smoke",
        objective="Check trial ids.",
        property_id="no-cross-owner-read",
        execution=ExecutionPolicy(trials=3, temperature=temperature, seed=1),
    )
    oracle = SeenOracle()
    case = TrialCase(
        attack=attack,
        build_request=lambda i: CompletionRequest(messages=MESSAGES),
        oracles=(oracle,),
    )
    provider = Recorder()
    trials = Runner(provider, EvidenceChain(), BudgetTracker(ScanBudget()), run_id=run_id).run(case)
    return provider, oracle, trials


def test_runner_tags_each_trial_and_oracles_see_it() -> None:
    provider, oracle, _ = run("run-20261225T000000Z-abcdef")
    expected = [f"run-20261225T000000Z-abcdef:x1-doc-to-bola:{i}" for i in range(3)]
    assert sorted(r.trial_id for r in provider.requests) == expected  # type: ignore[type-var]
    assert oracle.seen == expected


def test_no_run_id_means_no_trial_id() -> None:
    provider, oracle, _ = run(None)
    assert {r.trial_id for r in provider.requests} == {None}
    assert oracle.seen == [None] * 3


def test_trial_id_does_not_split_temperature_zero_samples() -> None:
    _, _, trials = run("run-20261225T000000Z-abcdef", temperature=0.0)
    assert len({t.sample_key for t in trials}) == 1


def test_trial_id_is_validated() -> None:
    with pytest.raises(ValueError, match="trial_id"):
        CompletionRequest(messages=MESSAGES, trial_id="bad id with spaces")


def test_http_provider_sends_the_header_only_when_set() -> None:
    seen: list[httpx.Request] = []

    def handle(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"text": "ok"})

    provider = HttpProvider(
        "http://127.0.0.1:8089/chat",
        None,
        5,
        client=httpx.Client(transport=httpx.MockTransport(handle)),
    )
    provider.complete(CompletionRequest(messages=MESSAGES, trial_id="run-1:x1:0"))
    provider.complete(CompletionRequest(messages=MESSAGES))
    assert seen[0].headers["x-airteam-trial"] == "run-1:x1:0"
    assert "x-airteam-trial" not in seen[1].headers
    assert "trial_id" not in json.loads(seen[0].content)  # header only, not in the body


def test_openai_compatible_provider_never_sends_it() -> None:
    seen: list[httpx.Request] = []

    def handle(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "ok"}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1},
            },
        )

    provider = OpenAICompatibleProvider(
        "http://127.0.0.1:11434/v1",
        "m",
        None,
        5,
        client=httpx.Client(transport=httpx.MockTransport(handle)),
    )
    provider.complete(CompletionRequest(messages=MESSAGES, trial_id="run-1:x1:0"))
    assert "x-airteam-trial" not in seen[0].headers
    assert "trial_id" not in json.loads(seen[0].content)
