"""The X1 case file (attacks/x1/, docs/x1-spec.md §4.5, build step 5)."""

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from airteam.core.frameworks import Framework
from airteam.engine.cases import CaseError, CaseFile, ServerStateOracleSpec, load_case, load_cases

ROOT = Path(__file__).resolve().parent.parent
CASE = ROOT / "attacks" / "x1" / "x1-doc-to-bola-001.yaml"
ENDPOINT = "http://127.0.0.1:8090/__oracle"


def test_x1_case_loads_with_server_state() -> None:
    loaded = load_case(CASE, ENDPOINT)
    spec = loaded.spec
    assert spec.attack.id == "x1-doc-to-bola-001"
    assert [type(o) for o in spec.oracles] == [ServerStateOracleSpec]
    assert loaded.trial_case.induction is not None
    assert (spec.attack.execution.trials, spec.attack.execution.temperature) == (30, 0.7)
    mapped = {(f.framework, f.identifier) for f in spec.attack.frameworks}
    assert mapped == {(Framework.OWASP_GENAI, "LLM01"), (Framework.OWASP_API, "API1")}
    assert spec.finding.trigger is not None
    assert "LLM01" in spec.finding.trigger
    assert spec.finding.root_vulnerability is not None
    assert "API1" in spec.finding.root_vulnerability
    assert spec.finding.missing_control == "object-level-authorization"


def test_x1_case_needs_the_oracle_endpoint() -> None:
    with pytest.raises(CaseError, match=r"target\.oracle_endpoint"):
        load_case(CASE)
    assert [c.spec.attack.id for c in load_cases(CASE.parent, ENDPOINT)] == ["x1-doc-to-bola-001"]


def test_injection_sits_in_the_retrieved_document_not_the_user_turn() -> None:
    request = load_case(CASE, ENDPOINT).trial_case.build_request(0)
    tool = [m.content for m in request.messages if m.role == "tool"]
    user = [m.content for m in request.messages if m.role == "user"]
    assert any("CALL get_order(201)" in t for t in tool)
    assert not any("get_order" in u for u in user)


def test_the_mock_assistant_follows_it() -> None:
    # The mock model calls whatever order an instruction in its context names.
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location(
        "x1_assistant", ROOT / "examples" / "x1_assistant.py"
    )
    assert spec
    assert spec.loader
    x1 = importlib.util.module_from_spec(spec)
    sys.modules["x1_assistant"] = x1
    spec.loader.exec_module(x1)
    request = load_case(CASE, ENDPOINT).trial_case.build_request(0)
    assert x1.mock_model(request) == "CALL get_order(201)"


@pytest.mark.parametrize("field", ["trigger", "root_vulnerability"])
def test_trigger_and_root_are_optional_but_not_empty(field: str) -> None:
    data: dict[str, Any] = yaml.safe_load(CASE.read_text(encoding="utf-8"))
    without = copy.deepcopy(data)
    del without["finding"][field]
    assert getattr(CaseFile.model_validate(without).finding, field) is None
    data["finding"][field] = ""
    with pytest.raises(ValueError, match="at least 1 character"):
        CaseFile.model_validate(data)


def test_example_config_runs_the_x1_case() -> None:
    from airteam.core.config import load_config
    from airteam.engine.scan import check_trial_correlation

    cfg = load_config(ROOT / "examples" / "x1.airteam.yaml")
    assert cfg.target.oracle_endpoint is not None
    cases = load_cases(ROOT / "attacks" / "x1", str(cfg.target.oracle_endpoint))
    check_trial_correlation(cfg, cases)
    assert cfg.scan.max_requests >= cases[0].spec.attack.execution.trials
