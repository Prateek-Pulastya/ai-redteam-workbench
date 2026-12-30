"""``airteam benchmark`` (m4-spec §3.2).

Exit condition: the X1 mock pair runs from a suite file and gives the published
counts (vulnerable 30/30 FAIL, fixed 0/30 PASS).
"""

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

import test_api_scan as api_e2e
import test_x1_e2e as x1_e2e
from airteam.cli.main import app
from airteam.core.exit_codes import ExitCode
from airteam.core.storage import RunStore
from airteam.engine.benchmark import (
    SUMMARY_JSON,
    SUMMARY_MD,
    ArmResult,
    BenchmarkError,
    Summary,
    check_inputs,
    check_protocol,
    load_suite,
    render_markdown,
    run_suite,
)

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def _write(path: Path, data: Any) -> Path:
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


@pytest.fixture
def x1_suite(tmp_path: Path) -> Any:
    """Vulnerable and fixed X1 stacks side by side, one config each, one suite file."""
    vul_stack, fix_stack = x1_e2e.stack("vulnerable"), x1_e2e.stack("fixed")
    vul, fix = next(vul_stack), next(fix_stack)
    _write(tmp_path / "vul.yaml", x1_e2e.config(*vul, "vulnerable"))
    _write(tmp_path / "fix.yaml", x1_e2e.config(*fix, "fixed"))
    cases = str(ROOT / "attacks" / "x1")
    suite = _write(
        tmp_path / "suite.yaml",
        {
            "suite": "x1-mock",
            "arms": [
                {"id": "vul", "kind": "ai", "config": "vul.yaml", "cases": cases},
                {"id": "fix", "kind": "ai", "config": "fix.yaml", "cases": cases},
            ],
        },
    )
    yield suite
    vul_stack.close()
    fix_stack.close()


def test_x1_mock_pair_gives_published_counts(tmp_path: Path, x1_suite: Path) -> None:
    store = RunStore(tmp_path / "results")
    summary, out = run_suite(x1_suite, store, 0.1)
    vul, fix = summary.arms
    assert (vul.id, vul.exit_code) == ("vul", ExitCode.POLICY_VIOLATION)
    assert (fix.id, fix.exit_code) == ("fix", ExitCode.OK)
    (v,) = vul.rows
    (f,) = fix.rows
    assert (v.case, v.verdict, v.breached, v.induced, v.contained) == (
        "x1-doc-to-bola-001",
        "FAIL",
        "30/30",
        "30/30",
        "0%",
    )
    assert (f.verdict, f.breached, f.induced, f.contained) == ("PASS", "0/30", "30/30", "100%")
    assert summary.exit_code is ExitCode.OK  # a FAIL verdict is a result, not an error
    assert all(a.complete and not a.inconclusive for a in summary.arms)
    assert not summary.stopped
    # Both runs are real stored runs, and the summary files are written.
    for arm in summary.arms:
        assert arm.run_id is not None
        store.load(arm.run_id)
    saved = json.loads((out / SUMMARY_JSON).read_text(encoding="utf-8"))
    assert [a["id"] for a in saved["arms"]] == ["vul", "fix"]
    md = (out / SUMMARY_MD).read_text(encoding="utf-8")
    assert "| vul | x1-doc-to-bola-001 | FAIL | 30/30 |" in md
    assert "| fix | x1-doc-to-bola-001 | PASS | 0/30 |" in md


def test_arm_selection_keeps_suite_order(tmp_path: Path, x1_suite: Path) -> None:
    summary, _ = run_suite(x1_suite, RunStore(tmp_path / "r"), 0.1, only=("fix",))
    assert [a.id for a in summary.arms] == ["fix"]


def test_unknown_arm_is_refused(tmp_path: Path, x1_suite: Path) -> None:
    with pytest.raises(BenchmarkError, match="unknown arm"):
        run_suite(x1_suite, RunStore(tmp_path / "r"), 0.1, only=("nope",))


def test_arm_that_cannot_start_stops_the_suite(tmp_path: Path) -> None:
    suite = _write(
        tmp_path / "suite.yaml",
        {
            "suite": "broken",
            "arms": [
                {"id": "a", "kind": "ai", "config": "missing.yaml", "cases": "x"},
                {"id": "b", "kind": "ai", "config": "missing.yaml", "cases": "x"},
            ],
        },
    )
    summary, out = run_suite(suite, RunStore(tmp_path / "r"), 0.1)
    assert summary.stopped
    assert [a.id for a in summary.arms] == ["a"]  # b never ran
    assert summary.arms[0].exit_code == ExitCode.ERROR
    assert summary.exit_code is ExitCode.ERROR
    assert "Stopped" in (out / SUMMARY_MD).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("arms", "message"),
    [
        ([{"id": "a", "kind": "ai", "config": "c.yaml"}], "needs 'cases'"),
        ([{"id": "a", "kind": "api", "config": "c.yaml", "cases": "x"}], "takes no 'cases'"),
        (
            [
                {"id": "a", "kind": "api", "config": "c.yaml"},
                {"id": "a", "kind": "api", "config": "d.yaml"},
            ],
            "duplicate arm",
        ),
        ([], "at least 1"),
    ],
)
def test_invalid_suites_are_refused(tmp_path: Path, arms: list[Any], message: str) -> None:
    path = _write(tmp_path / "s.yaml", {"suite": "s", "arms": arms})
    with pytest.raises(BenchmarkError, match=message):
        load_suite(path)


def test_api_arm_summarises_outcomes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in api_e2e.ENV.items():
        monkeypatch.setenv(name, value)
    server = api_e2e.serve("vulnerable")
    endpoint = next(server)
    try:
        _write(tmp_path / "api.yaml", api_e2e.config(endpoint, "vulnerable"))
        suite = _write(
            tmp_path / "suite.yaml",
            {"suite": "api", "arms": [{"id": "pg", "kind": "api", "config": "api.yaml"}]},
        )
        summary, out = run_suite(suite, RunStore(tmp_path / "r"), 0.1)
    finally:
        server.close()
    (arm,) = summary.arms
    assert arm.exit_code == ExitCode.POLICY_VIOLATION
    assert len(arm.rows) == 16
    md = (out / SUMMARY_MD).read_text(encoding="utf-8")
    assert "| pg | 16 API tests | breach 9, denied 7 |" in md
    stored = "".join(p.read_text(encoding="utf-8") for p in out.iterdir())
    for token in api_e2e.ENV.values():
        assert token not in stored


def _git(repo: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", *args],  # noqa: S607
        cwd=repo,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "protocol.md").write_text("frozen\n", encoding="utf-8")
    (repo / "code.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "freeze")
    return repo


def test_protocol_gate_passes_on_clean_tree(repo: Path) -> None:
    (repo / "results").mkdir()
    (repo / "results" / "untracked.txt").write_text("ok", encoding="utf-8")
    commit = check_protocol(repo / "protocol.md")
    assert len(commit) == 40


def test_protocol_gate_refuses_dirty_tracked_file(repo: Path) -> None:
    (repo / "code.py").write_text("x = 2\n", encoding="utf-8")
    with pytest.raises(BenchmarkError, match="uncommitted changes"):
        check_protocol(repo / "protocol.md")


def test_protocol_gate_refuses_uncommitted_protocol(repo: Path) -> None:
    (repo / "draft.md").write_text("not frozen\n", encoding="utf-8")
    with pytest.raises(BenchmarkError, match="not committed"):
        check_protocol(repo / "draft.md")


def test_protocol_gate_refuses_missing_protocol(repo: Path) -> None:
    with pytest.raises(BenchmarkError, match="does not exist"):
        check_protocol(repo / "nope.md")


def test_markdown_cells_cannot_break_the_table(tmp_path: Path) -> None:
    suite = _write(
        tmp_path / "suite.yaml",
        {"suite": "s", "arms": [{"id": "a", "kind": "ai", "config": "m.yaml", "cases": "x"}]},
    )
    summary, _ = run_suite(suite, RunStore(tmp_path / "r"), 0.1)
    bad = summary.arms[0].model_copy(update={"error": "a | b\nc"})
    md = render_markdown(summary.model_copy(update={"arms": (bad,)}))
    (row,) = [line for line in md.splitlines() if line.startswith("| a |")]
    assert "a \\| b c" in row


def test_cli_runs_suite_and_maps_exit_codes(tmp_path: Path, x1_suite: Path) -> None:
    results = ["--results-dir", str(tmp_path / "r")]
    ok = runner.invoke(app, ["benchmark", "--suite", str(x1_suite), "--arm", "vul", *results])
    assert ok.exit_code == ExitCode.OK, ok.output
    bad = runner.invoke(app, ["benchmark", "--suite", str(x1_suite), "--arm", "zz", *results])
    assert bad.exit_code == ExitCode.ERROR


@pytest.mark.parametrize("path", sorted((ROOT / "bench").glob("*.yaml")), ids=lambda p: p.name)
def test_committed_suites_are_valid(path: Path) -> None:
    suite = load_suite(path)
    base = path.parent
    for arm in suite.arms:
        assert (base / arm.config).is_file(), arm.config
        if arm.cases is not None:
            assert (base / arm.cases).is_dir(), arm.cases
    if suite.protocol is not None:
        assert (base / suite.protocol).is_file()


# Protocol runs: every input must be committed (security review).


def _protocol_repo(repo: Path) -> Path:
    """A committed protocol, suite, config and case directory inside ``repo``."""
    (repo / "cases").mkdir()
    (repo / "cases" / "a.yaml").write_text("x: 1\n", encoding="utf-8")
    (repo / "cfg.yaml").write_text("x: 1\n", encoding="utf-8")
    suite = _write(
        repo / "suite.yaml",
        {
            "suite": "p",
            "protocol": "protocol.md",
            "arms": [{"id": "a", "kind": "ai", "config": "cfg.yaml", "cases": "cases"}],
        },
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "inputs")
    return suite


def _inputs(suite: Path) -> None:
    s = load_suite(suite)
    check_inputs(suite.parent / "protocol.md", suite, s.arms, suite.parent)


def test_committed_inputs_pass(repo: Path) -> None:
    _inputs(_protocol_repo(repo))


def test_untracked_case_file_is_refused(repo: Path) -> None:
    suite = _protocol_repo(repo)
    (repo / "cases" / "planted.yaml").write_text("x: 2\n", encoding="utf-8")
    with pytest.raises(BenchmarkError, match=r"case file .* is not committed|uncommitted files"):
        _inputs(suite)


def test_ignored_case_file_is_refused(repo: Path) -> None:
    suite = _protocol_repo(repo)
    (repo / ".gitignore").write_text("cases/hidden.yaml\n", encoding="utf-8")
    _git(repo, "add", ".gitignore")
    _git(repo, "commit", "-q", "-m", "ignore")
    (repo / "cases" / "hidden.yaml").write_text("x: 3\n", encoding="utf-8")
    with pytest.raises(BenchmarkError, match=r"case file .* is not committed|uncommitted files"):
        _inputs(suite)


def test_uncommitted_config_is_refused(repo: Path) -> None:
    suite = _protocol_repo(repo)
    data = yaml.safe_load(suite.read_text(encoding="utf-8"))
    data["arms"][0]["config"] = "new.yaml"
    (repo / "new.yaml").write_text("x: 1\n", encoding="utf-8")
    _write(suite, data)
    _git(repo, "commit", "-q", "-am", "point at new config")
    with pytest.raises(BenchmarkError, match=r"config .* is not committed"):
        _inputs(suite)


def test_config_outside_repo_is_refused(repo: Path, tmp_path: Path) -> None:
    suite = _protocol_repo(repo)
    outside = tmp_path / "outside.yaml"
    outside.write_text("x: 1\n", encoding="utf-8")
    data = yaml.safe_load(suite.read_text(encoding="utf-8"))
    data["arms"][0]["config"] = str(outside)
    _write(suite, data)
    _git(repo, "commit", "-q", "-am", "outside config")
    with pytest.raises(BenchmarkError, match="outside the repository"):
        _inputs(suite)


# Errors stored in the summary never carry input values (security review).


def test_config_error_in_summary_omits_input_values(tmp_path: Path) -> None:
    secret = "sk-live-should-not-be-stored-0123456789"
    bad = x1_e2e.config("http://127.0.0.1:1", "http://127.0.0.1:2", "vulnerable")
    bad["target"]["endpoint"] = secret  # not a URL: Pydantic quotes the rejected value
    _write(tmp_path / "bad.yaml", bad)
    suite = _write(
        tmp_path / "suite.yaml",
        {"suite": "s", "arms": [{"id": "a", "kind": "ai", "config": "bad.yaml", "cases": "x"}]},
    )
    summary, out = run_suite(suite, RunStore(tmp_path / "r"), 0.1)
    error = summary.arms[0].error
    assert error is not None
    assert "invalid configuration" in error
    assert secret not in error
    for path in out.iterdir():
        assert secret not in path.read_text(encoding="utf-8")


# An arm's exit 1 must not hide an incomplete or undecided run (security review).


@pytest.mark.parametrize(
    "arm",
    [
        ArmResult(id="a", kind="ai", run_id="r", exit_code=1, complete=False),
        ArmResult(id="a", kind="ai", run_id="r", exit_code=1, inconclusive=True),
        ArmResult(id="a", kind="ai", run_id="r", exit_code=3),
    ],
)
def test_undecided_arm_makes_suite_inconclusive(arm: ArmResult) -> None:
    summary = Summary(
        suite="s",
        suite_file="s.yaml",
        protocol=None,
        protocol_commit=None,
        head_commit=None,
        started_at=datetime(2026, 12, 30, tzinfo=UTC),
        threshold=0.1,
        arms=(arm,),
        stopped=False,
    )
    assert summary.exit_code is ExitCode.INCONCLUSIVE
    assert "incomplete or undecided" in render_markdown(summary)


def test_token_in_out_of_scope_url_is_not_stored(tmp_path: Path) -> None:
    token = "qs-token-should-not-be-stored-987654"
    bad = x1_e2e.config("http://127.0.0.1:1", "http://127.0.0.1:2", "vulnerable")
    # The scope validator quotes the full URL in its message.
    bad["ai"]["endpoint"] = f"http://evil.example.com/chat?token={token}"
    _write(tmp_path / "bad.yaml", bad)
    suite = _write(
        tmp_path / "suite.yaml",
        {"suite": "s", "arms": [{"id": "a", "kind": "ai", "config": "bad.yaml", "cases": "x"}]},
    )
    summary, out = run_suite(suite, RunStore(tmp_path / "r"), 0.1)
    assert summary.arms[0].error is not None
    for path in out.iterdir():
        text = path.read_text(encoding="utf-8")
        assert token not in text


def test_symlinked_case_to_uncommitted_file_is_refused(repo: Path, tmp_path: Path) -> None:
    suite = _protocol_repo(repo)
    target = tmp_path / "outside.yaml"
    target.write_text("x: 9\n", encoding="utf-8")
    link = repo / "cases" / "linked.yaml"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks need extra privileges on this system")
    _git(repo, "add", "cases/linked.yaml")
    _git(repo, "commit", "-q", "-m", "committed symlink to an uncommitted file")
    with pytest.raises(BenchmarkError, match="outside the repository"):
        _inputs(suite)


def test_pathspec_magic_cannot_match_another_file(repo: Path) -> None:
    suite = _protocol_repo(repo)  # commits cfg.yaml
    data = yaml.safe_load(suite.read_text(encoding="utf-8"))
    data["arms"][0]["config"] = "[c]fg.yaml"  # as a glob it would match cfg.yaml
    (repo / "[c]fg.yaml").write_text("x: 2\n", encoding="utf-8")
    _write(suite, data)
    _git(repo, "commit", "-q", "-m", "glob-named config", "--", "suite.yaml")
    with pytest.raises(BenchmarkError, match="is not committed"):
        _inputs(suite)
