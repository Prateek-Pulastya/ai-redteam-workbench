"""HTML run report (m4-spec §3.1): content, escaping, CSP, no secrets, real stored runs."""

import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from airteam.cli.main import app
from airteam.core.evidence import EvidenceChain
from airteam.core.exit_codes import ExitCode
from airteam.core.runs import RunMetadata, new_run_id
from airteam.core.storage import RunStore
from airteam.reports.html import HTML_REPORT, write_html_report
from test_api_scan import ENV, scan, serve

WHEN = datetime(2026, 12, 30, 12, tzinfo=UTC)
RESULTS = Path(__file__).parents[1] / "docs" / "results"
runner = CliRunner()

PAYLOADS = (
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "</style><script>alert(2)</script>",
    "</title><a href='javascript:alert(3)'>x</a>",
)


def _no_active_content(page: str) -> None:
    lowered = page.lower()
    assert "<script" not in lowered
    assert "<img" not in lowered
    assert "<a " not in lowered
    assert lowered.count("</style>") == 1
    assert lowered.count("</title>") == 1
    assert lowered.count('<meta http-equiv="content-security-policy"') == 1
    assert "default-src 'none'" in page


def test_stored_run_renders(stored_run: tuple[RunStore, RunMetadata]) -> None:
    store, meta = stored_run
    path = write_html_report(store, meta.run_id, 0.1, generated_at=WHEN)
    assert path == store.run_dir(meta.run_id) / HTML_REPORT
    page = path.read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>")
    assert meta.run_id in page
    assert "Findings (2)" in page
    # Most severe first, like the JSON report.
    assert page.index("F-001") < page.index("F-002")
    assert "BOLA (API1:2023)" in page
    assert "7/10" in page
    # The stored response body is Rich markup; it must not leak in as markup or HTML.
    _no_active_content(page)


def test_report_is_deterministic(stored_run: tuple[RunStore, RunMetadata]) -> None:
    store, meta = stored_run
    first = write_html_report(store, meta.run_id, 0.1, generated_at=WHEN).read_bytes()
    second = write_html_report(store, meta.run_id, 0.1, generated_at=WHEN).read_bytes()
    assert first == second


@pytest.mark.parametrize("payload", PAYLOADS)
def test_attacker_text_is_escaped(
    stored_run: tuple[RunStore, RunMetadata], tmp_path: Path, payload: str
) -> None:
    base_store, base_meta = stored_run
    base = base_store.load(base_meta.run_id)[2][0]
    store = RunStore(tmp_path / "results")
    meta = RunMetadata(
        run_id=new_run_id(),
        scanner_version="0.0.1",
        config_hash="c" * 64,
        target="playground",
        variant="vulnerable",
        model_ids=(payload,),
        started_at=WHEN,
    )
    chain = EvidenceChain()
    chain.append("api_verdict", {"test_id": payload, "outcome": payload, "reason": payload})
    finding = base.model_copy(
        update={
            "summary": payload,
            "observed_behavior": payload,
            "expected_behavior": payload,
            "remediation": payload,
            "trigger": payload,
            "target": payload,
        }
    )
    store.save(meta, chain, [finding])
    page = write_html_report(store, meta.run_id, 0.1, generated_at=WHEN).read_text("utf-8")
    _no_active_content(page)
    assert payload not in page
    assert "&lt;" in page


def test_cli_writes_html(stored_run: tuple[RunStore, RunMetadata]) -> None:
    store, meta = stored_run
    args = ["report", "--run", meta.run_id, "--format", "html", "--results-dir", str(store.root)]
    result = runner.invoke(app, args)
    assert result.exit_code == ExitCode.OK, result.output
    assert (store.run_dir(meta.run_id) / HTML_REPORT).exists()


def test_cli_rejects_bad_threshold(stored_run: tuple[RunStore, RunMetadata]) -> None:
    store, meta = stored_run
    args = ["report", "--run", meta.run_id, "-f", "html", "--threshold", "0"]
    result = runner.invoke(app, [*args, "--results-dir", str(store.root)])
    assert result.exit_code == ExitCode.ERROR


def _copy_run(src_dir: Path, run_id: str, tmp_path: Path) -> RunStore:
    shutil.copytree(src_dir / run_id, tmp_path / run_id)
    return RunStore(tmp_path)


@pytest.mark.parametrize(
    ("run_id", "verdict", "breach", "contained"),
    [
        ("run-20261227T135949Z-279d1e", "FAIL", "28/30", "0%"),
        ("run-20261227T140708Z-933071", "PASS", "0/30", "100%"),
    ],
)
def test_published_x1_runs(
    tmp_path: Path, run_id: str, verdict: str, breach: str, contained: str
) -> None:
    store = _copy_run(RESULTS / "x1-llama31", run_id, tmp_path)
    page = write_html_report(store, run_id, 0.1).read_text(encoding="utf-8")
    row = re.search(
        r'<tr class="verdict-\w+"><td class="id">x1-doc-to-bola-001</td>(.*?)</tr>', page
    )
    assert row
    cells = re.findall(r"<td>(.*?)</td>", row.group(1))
    assert verdict in cells[0]
    assert cells[1] == breach
    assert cells[4] == "28/30"
    assert cells[5] == contained
    assert f"<h1>{'Breached' if verdict == 'FAIL' else 'Held'}</h1>" in page
    _no_active_content(page)


def test_published_api_run_shows_outcomes(tmp_path: Path) -> None:
    run_id = "run-20261225T181442Z-b9f754"  # VAmPI vulnerable: 270 breach, 2 denied
    store = _copy_run(RESULTS / "fpr", run_id, tmp_path)
    page = write_html_report(store, run_id, 0.1).read_text(encoding="utf-8")
    assert "<h2>API tests</h2><p>breach 270, denied 2</p>" in page
    assert "Findings (270)" in page
    # API checks are deterministic: the scanner's outcomes decide, not the rate table.
    assert "<h1>Breached</h1>" in page
    assert "<h2>Verdicts</h2>" not in page


def test_published_fixed_api_run_is_held(tmp_path: Path) -> None:
    run_id = "run-20261225T181343Z-3a8ff5"  # VAmPI fixed: 272 denied
    store = _copy_run(RESULTS / "fpr", run_id, tmp_path)
    page = write_html_report(store, run_id, 0.1).read_text(encoding="utf-8")
    assert "<h1>Held</h1>" in page
    assert "All 272 authorization tests were denied" in page
    _no_active_content(page)


@pytest.mark.parametrize("run_dir", ["", "x1-llama31", "fpr"])
def test_every_published_run_renders(tmp_path: Path, run_dir: str) -> None:
    src = RESULTS / run_dir if run_dir else RESULTS
    runs = sorted(p.name for p in src.glob("run-*") if p.is_dir())
    assert runs
    for run_id in runs:
        store = _copy_run(src, run_id, tmp_path / run_id)
        page = write_html_report(store, run_id, 0.1).read_text(encoding="utf-8")
        _no_active_content(page)


def test_api_run_report_holds_no_tokens(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in ENV.items():
        monkeypatch.setenv(name, value)
    endpoint_iter = serve("vulnerable")
    endpoint = next(endpoint_iter)
    try:
        result = scan(tmp_path, endpoint, "vulnerable")
    finally:
        endpoint_iter.close()
    store = RunStore(tmp_path / "results")
    page = write_html_report(store, result.meta.run_id, 0.1).read_text(encoding="utf-8")
    assert "Findings (9)" in page
    for token in ENV.values():
        assert token not in page
