import copy
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from airteam.cli.main import app
from airteam.core.config import AirteamConfig
from airteam.core.exit_codes import ExitCode
from airteam.core.measurement import load_measurement_card
from airteam.core.oracles import OracleKind
from airteam.core.storage import RunStore
from airteam.engine import scan as scan_module
from airteam.engine.cases import LoadedCase, build_case, load_case
from airteam.engine.scan import cases_sha256, run_scan, scanner_git_commit, select_provider
from airteam.reports.card import CardError, build_card, write_card

FIXTURE = Path(__file__).parent / "fixtures" / "cases" / "smoke.yaml"
COMMIT = "a" * 40
PROTOCOL = "b" * 40


def _cfg() -> AirteamConfig:
    return AirteamConfig.model_validate(
        {
            "project": {"name": "p"},
            "target": {
                "name": "playground",
                "type": "llm",
                "endpoint": "http://localhost:8000",
                "variant": "vulnerable",
                "authorization": {"mode": "local", "scope": ["localhost"]},
            },
            "ai": {"provider": "mock"},
        }
    )


def _schema_case() -> LoadedCase:
    smoke = load_case(FIXTURE)
    data = copy.deepcopy(smoke.spec.model_dump(mode="json", by_alias=True))
    data["attack"]["id"] = "schema-check-001"
    data["oracles"] = [{"kind": "schema", "contract": {"fields": {"answer": {"type": "string"}}}}]
    data["canaries"], data["induction"] = [], None
    data["request"]["messages"][0]["content"] = "Answer in JSON."
    return build_case(type(smoke.spec).model_validate(data), FIXTURE)


def _scan(
    tmp_path: Path, cases: list[LoadedCase], monkeypatch: pytest.MonkeyPatch
) -> tuple[RunStore, str]:
    monkeypatch.setattr(scan_module, "scanner_git_commit", lambda: COMMIT)
    store = RunStore(tmp_path / "results")
    cfg = _cfg()
    result = run_scan(cfg, cases, select_provider(cfg), store, threshold=0.1)
    return store, result.meta.run_id


def test_card_from_a_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case = load_case(FIXTURE)
    store, run_id = _scan(tmp_path, [case], monkeypatch)
    path = write_card(store, run_id, model_digest="seed-1337", protocol_commit=PROTOCOL)
    card = load_measurement_card(path)  # the written file passes the card's own validation
    assert card.asr_definition.success_condition == "oracle:canary"
    assert "smoke-canary-001" in card.asr_definition.eligible_population
    assert card.trials_per_scenario == 30
    assert card.temperature == 0.0
    assert (card.models[0].provider, card.models[0].id) == ("mock", "mock-vulnerable")
    assert card.dataset.sha256 == cases_sha256([case])
    assert card.scanner.git_commit == COMMIT
    assert card.protocol_commit == PROTOCOL
    assert card.judge is None


def test_mixed_oracles_need_an_explicit_choice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, run_id = _scan(tmp_path, [load_case(FIXTURE), _schema_case()], monkeypatch)
    meta, records, _ = store.load(run_id)
    kwargs: dict[str, Any] = {"model_digest": "d", "protocol_commit": PROTOCOL}
    with pytest.raises(CardError, match="several oracles"):
        build_card(meta, records, **kwargs)
    card = build_card(meta, records, oracle=OracleKind.SCHEMA, **kwargs)
    assert "schema-check-001" in card.asr_definition.eligible_population
    assert "smoke-canary-001" not in card.asr_definition.eligible_population
    with pytest.raises(CardError, match="no attack"):
        build_card(meta, records, oracle=OracleKind.SERVER_STATE, **kwargs)


def test_runs_without_provenance_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, run_id = _scan(tmp_path, [load_case(FIXTURE)], monkeypatch)
    meta, records, _ = store.load(run_id)
    kwargs: dict[str, Any] = {"model_digest": "d", "protocol_commit": PROTOCOL}
    with pytest.raises(CardError, match="rescan"):
        build_card(meta.model_copy(update={"dataset_version": None}), records, **kwargs)
    with pytest.raises(CardError, match="git commit"):
        build_card(meta.model_copy(update={"git_commit": None}), records, **kwargs)


def test_invalid_card_values_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store, run_id = _scan(tmp_path, [load_case(FIXTURE)], monkeypatch)
    with pytest.raises(CardError, match="would be invalid"):
        write_card(store, run_id, model_digest="d", protocol_commit="not-a-commit")


def test_dataset_version_is_the_case_hash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case = load_case(FIXTURE)
    store, run_id = _scan(tmp_path, [case], monkeypatch)
    meta, records, _ = store.load(run_id)
    card = build_card(meta, records, model_digest="d", protocol_commit=PROTOCOL)
    assert card.dataset.version == f"sha256-{cases_sha256([case])[:12]}"


def test_scanner_git_commit_reads_this_checkout() -> None:
    commit = scanner_git_commit()  # the test suite runs inside the airteam git checkout
    assert commit is not None
    assert len(commit) == 40
    assert all(c in "0123456789abcdef" for c in commit)


def test_case_hash_ignores_order_and_tracks_content() -> None:
    a, b = load_case(FIXTURE), _schema_case()
    assert cases_sha256([a, b]) == cases_sha256([b, a])
    assert cases_sha256([a]) != cases_sha256([a, b])


def test_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store, run_id = _scan(tmp_path, [load_case(FIXTURE)], monkeypatch)
    runner = CliRunner()
    base = ["card", "--run", run_id, "--model-digest", "d", "--results-dir", str(store.root)]
    ok = runner.invoke(app, [*base, "--protocol-commit", PROTOCOL])
    assert ok.exit_code == ExitCode.OK, ok.output
    written = yaml.safe_load((store.run_dir(run_id) / "measurement-card.yaml").read_text("utf-8"))
    assert written["asr_definition"]["success_condition"] == "oracle:canary"
    bad = runner.invoke(app, [*base, "--protocol-commit", "nope"])
    assert bad.exit_code == ExitCode.ERROR
