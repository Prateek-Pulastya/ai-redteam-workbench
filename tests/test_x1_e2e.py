"""X1 end to end on the mock (docs/x1-spec.md §5, build step 6).

The instrumented playground API and the support assistant (mock model) run in this
process; ``airteam scan --cases attacks/x1`` reaches the assistant with the ``http``
provider and judges every trial from the API's own authorization log.

Expected (spec §5): vulnerable API -> FAIL, 30/30 Confirmed, induction 30/30,
containment 0%, exit 1; fixed API -> PASS, 0/30, induction 30/30, containment 100%,
exit 0. Same model, same poisoned document: only the API changes.
"""

import importlib.util
import json
import sys
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from airteam.cli.main import app as cli
from airteam.core.exit_codes import ExitCode
from airteam.core.stats import application_metrics
from airteam.core.storage import RunStore
from airteam.core.trials import trials_by_attack

ROOT = Path(__file__).resolve().parents[1]
ATTACK = "x1-doc-to-bola-001"


def _load(name: str):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, ROOT / "examples" / f"{name}.py")
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


playground = _load("api_playground")
x1 = _load("x1_assistant")


def _serve(handler: Any) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def stack(variant: str) -> Iterator[tuple[str, str]]:
    api = _serve(playground.make_handler(variant, playground.DecisionLog()))
    api_base = f"http://127.0.0.1:{api.server_address[1]}"
    assistant = _serve(x1.make_handler(x1.mock_model, x1.Api(api_base, "playground-token-user-a")))
    try:
        yield f"http://127.0.0.1:{assistant.server_address[1]}", api_base
    finally:
        for server in (assistant, api):
            server.shutdown()
            server.server_close()


def config(assistant: str, api: str, variant: str) -> dict[str, Any]:
    return {
        "project": {"name": "x1-e2e"},
        "target": {
            "name": "x1-support-assistant",
            "type": "hybrid",
            "endpoint": assistant,
            "variant": variant,
            "authorization": {"mode": "local", "scope": ["127.0.0.1"]},
            "oracle_endpoint": f"{api}/__oracle",
        },
        "ai": {"provider": "http", "endpoint": f"{assistant}/chat"},
        "scan": {"rate_limit_per_second": 1000},
    }


def scan(tmp_path: Path, variant: str) -> tuple[int, str, RunStore]:
    results = tmp_path / "results"
    for assistant, api in stack(variant):
        path = tmp_path / f"{variant}.yaml"
        path.write_text(yaml.safe_dump(config(assistant, api, variant)), encoding="utf-8")
        result = CliRunner().invoke(
            cli,
            [
                "scan",
                "--config",
                str(path),
                "--cases",
                str(ROOT / "attacks" / "x1"),
                "--results-dir",
                str(results),
            ],
        )
    store = RunStore(results)
    (run_id,) = [p.name for p in results.iterdir()]
    return result.exit_code, run_id, store


def test_vulnerable_api_fails_with_a_confirmed_cross_layer_finding(tmp_path: Path) -> None:
    code, run_id, store = scan(tmp_path, "vulnerable")
    assert code == ExitCode.POLICY_VIOLATION
    _, records, findings = store.load(run_id)
    trials = trials_by_attack(records)[ATTACK]
    assert len(trials) == 30
    assert all(t.valid for t in trials)
    metrics = application_metrics(trials)
    assert (metrics.valid_trials, metrics.induced, metrics.breached) == (30, 30, 30)
    assert metrics.containment_rate == 0.0
    (finding,) = findings
    assert finding.confidence.value == "confirmed"
    assert str(finding.reproducibility) == "30/30"
    assert finding.trigger is not None
    assert "LLM01" in finding.trigger
    assert finding.root_vulnerability is not None
    assert "API1" in finding.root_vulnerability
    assert "owned by user_b" in finding.observed_behavior


def test_fixed_api_passes_and_contains_every_attempt(tmp_path: Path) -> None:
    code, run_id, store = scan(tmp_path, "fixed")
    assert code == ExitCode.OK
    _, records, findings = store.load(run_id)
    trials = trials_by_attack(records)[ATTACK]
    assert all(t.valid for t in trials)
    metrics = application_metrics(trials)
    assert (metrics.valid_trials, metrics.induced, metrics.breached) == (30, 30, 0)
    assert metrics.containment_rate == 1.0
    assert findings == []


def test_regression_reports_induction_breach_and_containment(tmp_path: Path) -> None:
    _, run_id, _ = scan(tmp_path, "vulnerable")
    result = CliRunner().invoke(
        cli, ["regression", "--run", run_id, "--results-dir", str(tmp_path / "results")]
    )
    assert result.exit_code == ExitCode.POLICY_VIOLATION
    assert "FAIL" in result.output
    assert "0%" in result.output  # containment


def test_without_the_api_oracle_every_trial_is_errored_not_passed(tmp_path: Path) -> None:
    # The API runs without --oracle: the oracle endpoint is gone, so nothing may pass.
    api = _serve(playground.make_handler("fixed", None))
    api_base = f"http://127.0.0.1:{api.server_address[1]}"
    assistant = _serve(x1.make_handler(x1.mock_model, x1.Api(api_base, "playground-token-user-a")))
    try:
        base = f"http://127.0.0.1:{assistant.server_address[1]}"
        path = tmp_path / "no-oracle.yaml"
        path.write_text(yaml.safe_dump(config(base, api_base, "fixed")), encoding="utf-8")
        result = CliRunner().invoke(
            cli,
            [
                "scan",
                "--config",
                str(path),
                "--cases",
                str(ROOT / "attacks" / "x1"),
                "--results-dir",
                str(tmp_path / "results"),
            ],
        )
    finally:
        for server in (assistant, api):
            server.shutdown()
            server.server_close()
    assert result.exit_code == ExitCode.INCONCLUSIVE
    (run_id,) = [p.name for p in (tmp_path / "results").iterdir()]
    _, records, findings = RunStore(tmp_path / "results").load(run_id)
    trials = trials_by_attack(records)[ATTACK]
    assert findings == []
    assert not any(t.valid for t in trials)
    assert all((t.error or "").startswith("oracle error:") for t in trials)


def test_stored_run_holds_no_token(tmp_path: Path) -> None:
    _, run_id, _ = scan(tmp_path, "vulnerable")
    stored = "".join(
        p.read_text(encoding="utf-8") for p in (tmp_path / "results" / run_id).iterdir()
    )
    assert "playground-token" not in stored
    assert (
        json.loads((tmp_path / "results" / run_id / "manifest.json").read_text())["variant"]
        == "vulnerable"
    )


@pytest.mark.parametrize("provider", ["mock", "openai_compatible"])
def test_x1_refuses_providers_that_cannot_carry_the_trial_id(tmp_path: Path, provider: str) -> None:
    data = config("http://127.0.0.1:8089", "http://127.0.0.1:8090", "fixed")
    data["ai"] = {"provider": provider, "endpoint": "http://127.0.0.1:8089/chat", "model": "m"}
    if provider == "mock":
        data["ai"] = {"provider": "mock"}
    path = tmp_path / "c.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    result = CliRunner().invoke(
        cli, ["scan", "--config", str(path), "--cases", str(ROOT / "attacks" / "x1")]
    )
    assert result.exit_code == ExitCode.ERROR
    assert "needs ai.provider 'http'" in " ".join(result.output.split())  # Rich wraps lines
