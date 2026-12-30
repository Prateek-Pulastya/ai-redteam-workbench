"""``airteam api scan`` end to end against the playground (api-scanner-spec §10 step 7).

M3 exit condition (spec §0A.15): Confirmed findings in all three classes on the
vulnerable variant, zero findings on the fixed variant (false-positive rate 0).
"""

import importlib.util
import sys
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from airteam.api.oracle import Outcome
from airteam.api.plan import TestClass
from airteam.api.scan import ApiScanResult, run_api_scan
from airteam.cli.main import app as cli
from airteam.core.config import AirteamConfig, ConfigError
from airteam.core.exit_codes import ExitCode
from airteam.core.findings import Confidence, Severity
from airteam.core.storage import RunStore

EXAMPLES = Path(__file__).parents[1] / "examples"
_spec = importlib.util.spec_from_file_location("api_playground", EXAMPLES / "api_playground.py")
assert _spec
assert _spec.loader
playground = importlib.util.module_from_spec(_spec)
sys.modules["api_playground"] = playground
_spec.loader.exec_module(playground)

ENV = {
    "USER_A_TOKEN": "playground-token-user-a",
    "USER_B_TOKEN": "playground-token-user-b",
    "ADMIN_TOKEN": "playground-token-admin",
}


@pytest.fixture
def tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in ENV.items():
        monkeypatch.setenv(name, value)


def serve(variant: str) -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), playground.make_handler(variant))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def vulnerable() -> Iterator[str]:
    yield from serve("vulnerable")


@pytest.fixture
def fixed() -> Iterator[str]:
    yield from serve("fixed")


def config(endpoint: str, variant: str, **scan: Any) -> dict[str, Any]:
    return {
        "project": {"name": "m3-e2e"},
        "target": {
            "name": "api-playground",
            "type": "api",
            "endpoint": endpoint,
            "variant": variant,
            "authorization": {"mode": "local", "scope": ["127.0.0.1"]},
        },
        "api": {
            "openapi": str(EXAMPLES / "api_playground.openapi.yaml"),
            "identities": [
                {"name": "user_a", "token_env": "USER_A_TOKEN", "role": "user"},
                {"name": "user_b", "token_env": "USER_B_TOKEN", "role": "user"},
                {"name": "admin", "token_env": "ADMIN_TOKEN", "role": "admin"},
            ],
            "ownership": [
                {
                    "identity": "user_a",
                    "resources": {"/orders/{id}": [101, 102], "/reports/{id}": [501]},
                },
                {
                    "identity": "user_b",
                    "resources": {"/orders/{id}": [201], "/reports/{id}": [601]},
                },
            ],
            "functions": {"GET /admin/users": ["admin"]},
        },
        "scan": {"rate_limit_per_second": 1000, **scan},
    }


def scan(tmp_path: Path, endpoint: str, variant: str, **kw: Any) -> ApiScanResult:
    cfg = AirteamConfig.model_validate(config(endpoint, variant, **kw))
    return run_api_scan(cfg, tmp_path, RunStore(tmp_path / "results"))


@pytest.mark.usefixtures("tokens")
def test_vulnerable_variant_confirms_all_three_classes(tmp_path: Path, vulnerable: str) -> None:
    result = scan(tmp_path, vulnerable, "vulnerable")
    findings = [o.finding for o in result.outcomes if o.finding is not None]
    assert {f.category for f in findings} == {
        "api1-bola",
        "api2-broken-authentication",
        "api5-bfla",
    }
    assert all(f.confidence is Confidence.CONFIRMED for f in findings)
    assert result.per_class() == {
        TestClass.BOLA: (10, 6),  # orders leak; reports check ownership for tokens
        TestClass.AUTH: (4, 1),  # /reports answers when there is no header at all
        TestClass.BFLA: (2, 2),  # any user lists all users
    }
    (auth,) = [f for f in findings if f.category == "api2-broken-authentication"]
    assert auth.severity is Severity.CRITICAL
    assert "without a token" in auth.summary
    assert result.exit_code is ExitCode.POLICY_VIOLATION
    assert result.complete


@pytest.mark.usefixtures("tokens")
def test_fixed_variant_has_zero_findings(tmp_path: Path, fixed: str) -> None:
    result = scan(tmp_path, fixed, "fixed")
    assert [o.finding for o in result.outcomes if o.finding is not None] == []
    assert {kind: found for kind, (_, found) in result.per_class().items()} == {
        TestClass.BOLA: 0,
        TestClass.AUTH: 0,
        TestClass.BFLA: 0,
    }
    assert {o.verdict.outcome for o in result.outcomes} == {Outcome.DENIED}
    assert result.exit_code is ExitCode.OK


@pytest.mark.usefixtures("tokens")
def test_run_is_stored_with_plan_and_no_tokens(tmp_path: Path, vulnerable: str) -> None:
    result = scan(tmp_path, vulnerable, "vulnerable")
    meta, records, findings = RunStore(tmp_path / "results").load(result.meta.run_id)
    assert meta.dataset_version is not None
    assert meta.dataset_version.startswith("openapi-sha256:")
    assert records[0].kind == "api_plan"
    assert records[0].payload["requests"] == 72
    kinds = {r.kind for r in records}
    assert kinds == {"api_plan", "api_request", "trial", "api_verdict", "findings_digest"}
    assert len(findings) == 9
    stored = "".join(p.read_text(encoding="utf-8") for p in result.path.iterdir())
    for token in ENV.values():
        assert token not in stored


@pytest.mark.usefixtures("tokens")
def test_over_budget_plan_refuses_to_start(tmp_path: Path, vulnerable: str) -> None:
    with pytest.raises(ConfigError, match="needs 72 requests"):
        scan(tmp_path, vulnerable, "vulnerable", max_requests=71)
    assert not (tmp_path / "results").exists()


def test_missing_token_env_is_a_config_error(
    tmp_path: Path, vulnerable: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ConfigError, match="USER_A_TOKEN"):
        scan(tmp_path, vulnerable, "vulnerable")


@pytest.mark.usefixtures("tokens")
def test_cli_exit_codes(tmp_path: Path, vulnerable: str, fixed: str) -> None:
    runner = CliRunner()
    for endpoint, variant, code in (
        (vulnerable, "vulnerable", ExitCode.POLICY_VIOLATION),
        (fixed, "fixed", ExitCode.OK),
    ):
        path = tmp_path / f"{variant}.yaml"
        path.write_text(yaml.safe_dump(config(endpoint, variant)), encoding="utf-8")
        result = runner.invoke(
            cli, ["api", "scan", "--config", str(path), "--results-dir", str(tmp_path / "r")]
        )
        assert result.exit_code == code, result.output
        assert "Stored" in result.output
    missing = runner.invoke(cli, ["api", "scan", "--config", str(tmp_path / "nope.yaml")])
    assert missing.exit_code == ExitCode.ERROR


def test_breach_survives_a_failed_sibling_probe() -> None:
    from airteam.api.executor import ApiResponse
    from airteam.api.oracle import judge
    from airteam.api.plan import PlannedRequest, PlannedTest
    from airteam.api.scan import _finding, _record_trials
    from airteam.core.evidence import EvidenceChain

    def req(credential: str, identity: str | None = None) -> PlannedRequest:
        return PlannedRequest.model_validate(
            {
                "method": "GET",
                "template": "/reports/{id}",
                "path": "/reports/501",
                "credential": credential,
                "identity": identity,
            }
        )

    test = PlannedTest(
        id="auth:GET /reports/501",
        kind=TestClass.AUTH,
        reference=req("identity", "user_a"),
        probes=(req("none"), req("malformed")),
    )
    body = b'{"id": 501, "owner": "user_a"}'
    owner = ApiResponse(status=200, body=body)
    timeout = ApiResponse(status=None, error="request timed out")
    results = [(owner, [owner, timeout]), (owner, [owner, timeout])]
    verdict = judge(test.id, results)
    assert verdict.breach_indexes == (0,)
    recorded = _record_trials(EvidenceChain(), test, verdict, results)
    assert all(t.valid and t.breached for _, t in recorded)
    cfg = AirteamConfig.model_validate(config("http://127.0.0.1:1", "vulnerable"))
    finding = _finding(cfg, test, verdict, recorded, 1)
    assert finding is not None
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.severity is Severity.CRITICAL


@pytest.mark.usefixtures("tokens")
def test_scan_with_no_tests_is_inconclusive(tmp_path: Path, fixed: str) -> None:
    data = config(fixed, "fixed")
    data["api"]["ownership"] = []
    data["api"]["functions"] = {}
    data["api"]["identities"] = data["api"]["identities"][:1]
    data["api"]["openapi"] = str(tmp_path / "public.yaml")
    (tmp_path / "public.yaml").write_text(
        "openapi: 3.0.3\npaths:\n  /health:\n    get: {}\n", encoding="utf-8"
    )
    cfg = AirteamConfig.model_validate(data)
    result = run_api_scan(cfg, tmp_path, RunStore(tmp_path / "results"))
    assert result.outcomes == ()
    assert result.exit_code is ExitCode.INCONCLUSIVE


@pytest.mark.usefixtures("tokens")
def test_heuristic_outcome_is_inconclusive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A variant that answers every BOLA probe with the caller's own order.
    real = playground.handle

    def own_order(variant: str, method: str, path: str, headers: dict[str, str]) -> Any:
        status, body = real("fixed", method, path, headers)
        if status == 404 and path.startswith("/orders/") and playground.caller(headers):
            return 200, {"id": 0, "owner": playground.caller(headers)}
        return status, body

    monkeypatch.setattr(playground, "handle", own_order)
    for endpoint in serve("fixed"):
        result = scan(tmp_path, endpoint, "fixed")
    assert Outcome.HEURISTIC in {o.verdict.outcome for o in result.outcomes}
    assert [o.finding for o in result.outcomes if o.finding] == []
    assert result.exit_code is ExitCode.INCONCLUSIVE


def _patched(monkeypatch: pytest.MonkeyPatch, status: int, leak: bool) -> None:
    """Fixed variant, except BOLA probes on orders get ``status`` (with the order if leak)."""
    real = playground.handle

    def handle(variant: str, method: str, path: str, headers: dict[str, str]) -> Any:
        code, body = real("fixed", method, path, headers)
        if code == 404 and path.startswith("/orders/") and playground.caller(headers):
            order = playground.ORDERS[int(path.rsplit("/", 1)[1])]
            return status, order if leak else {"error": "unavailable"}
        return code, body

    monkeypatch.setattr(playground, "handle", handle)


@pytest.mark.usefixtures("tokens")
def test_error_status_carrying_the_owner_object_is_a_breach(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patched(monkeypatch, 500, leak=True)
    for endpoint in serve("fixed"):
        result = scan(tmp_path, endpoint, "fixed")
    assert result.per_class()[TestClass.BOLA] == (10, 6)
    assert result.exit_code is ExitCode.POLICY_VIOLATION


@pytest.mark.usefixtures("tokens")
def test_server_error_without_data_is_inconclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patched(monkeypatch, 503, leak=False)
    for endpoint in serve("fixed"):
        result = scan(tmp_path, endpoint, "fixed")
    assert Outcome.OTHER in {o.verdict.outcome for o in result.outcomes}
    assert [o.finding for o in result.outcomes if o.finding] == []
    assert result.exit_code is ExitCode.INCONCLUSIVE


@pytest.mark.usefixtures("tokens")
def test_untested_configured_coverage_is_inconclusive(tmp_path: Path, fixed: str) -> None:
    data = config(fixed, "fixed")
    data["api"]["functions"] = {"GET /admin/users": ["admin"], "GET /reports/{id}": ["admin"]}
    data["api"]["ownership"] = [
        {"identity": "user_a", "resources": {"/orders/{id}": [101]}},
        {"identity": "user_b", "resources": {"/orders/{id}": [201]}},
    ]
    result = run_api_scan(
        AirteamConfig.model_validate(data), tmp_path, RunStore(tmp_path / "results")
    )
    assert any(n.blocking for n in result.plan.not_run)
    assert [o.finding for o in result.outcomes if o.finding] == []
    assert result.exit_code is ExitCode.INCONCLUSIVE


@pytest.mark.usefixtures("tokens")
def test_ownership_path_missing_from_openapi_is_a_config_error(tmp_path: Path, fixed: str) -> None:
    data = config(fixed, "fixed")
    data["api"]["ownership"][0]["resources"]["/invoices/{id}"] = [9]
    with pytest.raises(ConfigError, match="invoices"):
        run_api_scan(AirteamConfig.model_validate(data), tmp_path, RunStore(tmp_path / "r"))


def test_example_config_matches_the_readme() -> None:
    from airteam.api.openapi import check_functions, check_ownership, load_operations
    from airteam.api.plan import build_plan
    from airteam.core.config import load_config

    path = EXAMPLES / "api_playground.airteam.yaml"
    cfg = load_config(path)
    assert cfg.api is not None
    assert cfg.api.openapi is not None
    ops = load_operations(path.parent / cfg.api.openapi)
    check_functions(cfg.api.functions, ops)
    check_ownership((t for o in cfg.api.ownership for t in o.resources), ops)
    plan = build_plan(cfg.api, ops)
    assert plan.request_count(2) == 72 <= cfg.scan.max_requests
    env = dict(
        line.split("=", 1)
        for line in (EXAMPLES / "api_playground.env.example").read_text().splitlines()
        if line and not line.startswith("#")
    )
    assert {i.token_env for i in cfg.api.identities} == set(env)
