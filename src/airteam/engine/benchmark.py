"""``airteam benchmark``: run the arms of a committed suite file in order (m4-spec §3.2).

Each arm is an ordinary ``scan`` or ``api scan``: the scope check, budgets, exit
codes and evidence are unchanged. The runner adds three things: the registered arm
order, a protocol-integrity gate, and one summary table built from the stored,
verified evidence of every run.

Starting or resetting targets stays with the user. An arm that needs a fresh target
is run alone with ``--arm``.
"""

import re
import subprocess
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Self

import yaml
from pydantic import Field, ValidationError, model_validator

from airteam.api.executor import RequestRefused
from airteam.api.scan import run_api_scan
from airteam.core.base import StrictModel
from airteam.core.config import ConfigError, load_config
from airteam.core.exit_codes import ExitCode
from airteam.core.stats import application_metrics, wilson_interval
from airteam.core.storage import RunStore
from airteam.engine.cases import CaseError, load_cases
from airteam.engine.scan import ScanError, check_trial_correlation, run_scan, select_provider
from airteam.replay.regression import evaluate_run

SUMMARY_JSON = "summary.json"
SUMMARY_MD = "summary.md"
_SLUG = r"^[a-z0-9][a-z0-9._-]*$"


class BenchmarkError(Exception):
    """The suite cannot start: bad suite file, unknown arm, or protocol gate."""


class Arm(StrictModel):
    id: str = Field(pattern=_SLUG)
    kind: Literal["ai", "api"]
    config: Path
    cases: Path | None = None
    """Case directory for ``ai`` arms; ``api`` arms take their plan from the config."""

    @model_validator(mode="after")
    def _cases_match_kind(self) -> Self:
        if self.kind == "ai" and self.cases is None:
            raise ValueError(f"arm {self.id}: an ai arm needs 'cases'")
        if self.kind == "api" and self.cases is not None:
            raise ValueError(f"arm {self.id}: an api arm takes no 'cases'")
        return self


class Suite(StrictModel):
    suite: str = Field(pattern=_SLUG)
    protocol: Path | None = None
    arms: tuple[Arm, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_arm_ids(self) -> Self:
        ids = [a.id for a in self.arms]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate arm id(s): {', '.join(dupes)}")
        return self


class Row(StrictModel):
    case: str
    verdict: str
    breached: str = "-"
    ci95: str = "-"
    induced: str = "-"
    contained: str = "-"


class ArmResult(StrictModel):
    id: str
    kind: Literal["ai", "api"]
    run_id: str | None = None
    exit_code: int
    error: str | None = None
    complete: bool = True
    """False when the budget stopped the scan or configured coverage went untested."""
    inconclusive: bool = False
    """True when any case or API test was neither breached nor shown safe."""
    rows: tuple[Row, ...] = ()

    @property
    def undecided(self) -> bool:
        return not self.complete or self.inconclusive or self.exit_code == ExitCode.INCONCLUSIVE


class Summary(StrictModel):
    suite: str
    suite_file: str
    protocol: str | None
    protocol_commit: str | None
    """Last commit that touched the protocol file, checked clean before any arm ran."""
    head_commit: str | None
    started_at: datetime
    threshold: float
    arms: tuple[ArmResult, ...]
    stopped: bool
    """True when an arm exited 2 (configuration or scope error) and the rest were skipped."""

    @property
    def exit_code(self) -> ExitCode:
        if self.stopped:
            return ExitCode.ERROR
        # An arm's exit 1 (findings) outranks incompleteness in its own exit code, so
        # completeness is checked separately: the suite never exits 0 over a gap.
        if any(a.undecided for a in self.arms):
            return ExitCode.INCONCLUSIVE
        return ExitCode.OK


def load_suite(path: Path) -> Suite:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise BenchmarkError(f"cannot read suite {path}: {exc}") from exc
    try:
        return Suite.model_validate(raw)
    except ValidationError as exc:
        raise BenchmarkError(f"invalid suite {path}: {exc}") from exc


def _git(cwd: Path, *args: str) -> str | None:
    try:
        result = subprocess.run(  # noqa: S603 - fixed argv, no shell
            # Paths are matched literally: '*', '?' or '[' in a name never widen a check.
            ["git", "--literal-pathspecs", "-C", str(cwd), *args],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def check_protocol(protocol: Path) -> str:
    """Refuse to start unless the protocol is committed and tracked files are clean.

    Returns the last commit that touched the protocol. Untracked files (such as a
    results folder) do not count: they cannot change the scanner or the protocol.
    """
    if not protocol.is_file():
        raise BenchmarkError(f"protocol {protocol} does not exist")
    cwd = protocol.parent
    if _git(cwd, "ls-files", "--error-unmatch", protocol.name) is None:
        raise BenchmarkError(f"protocol {protocol} is not committed")
    dirty = _git(cwd, "status", "--porcelain", "--untracked-files=no")
    if dirty is None:
        raise BenchmarkError("cannot read git status, so the protocol cannot be checked")
    if dirty:
        raise BenchmarkError(
            "tracked files have uncommitted changes; commit them before a protocol run:\n" + dirty
        )
    commit = _git(cwd, "log", "-1", "--format=%H", "--", protocol.name)
    if not commit:
        raise BenchmarkError(f"protocol {protocol} has no commit")
    return commit


def check_inputs(protocol: Path, suite_file: Path, arms: Sequence[Arm], base: Path) -> None:
    """For a protocol run, every input the arms read must be committed: the suite
    file, each arm's config and case directory, and an OpenAPI file inside the repo.

    A case directory may hold no untracked or ignored files, since the scan loads
    every ``*.yaml`` under it. An OpenAPI file outside the repo (a third-party API
    checkout) is allowed: its SHA-256 is recorded in the run manifest.
    """
    top = _git(protocol.parent, "rev-parse", "--show-toplevel")
    if not top:
        raise BenchmarkError("cannot find the git repository of the protocol")
    root = Path(top).resolve()

    def inside(path: Path) -> str | None:
        try:
            return path.resolve().relative_to(root).as_posix()
        except ValueError:
            return None

    def tracked(path: Path, what: str) -> None:
        rel = inside(path)
        if rel is None:
            raise BenchmarkError(f"{what} {path} is outside the repository of the protocol")
        if _git(root, "ls-files", "--error-unmatch", "--", rel) is None:
            raise BenchmarkError(f"{what} {path} is not committed")

    tracked(suite_file, "suite file")
    for arm in arms:
        config = arm.config if arm.config.is_absolute() else base / arm.config
        tracked(config, f"arm {arm.id} config")
        if arm.cases is not None:
            cases = arm.cases if arm.cases.is_absolute() else base / arm.cases
            rel = inside(cases)
            if rel is None:
                raise BenchmarkError(f"arm {arm.id} cases {cases} are outside the repository")
            files = sorted(cases.rglob("*.yaml"))
            if not files:
                raise BenchmarkError(f"arm {arm.id} cases {cases} hold no case files")
            for case_file in files:
                # Resolved: a committed symlink to an uncommitted file is refused.
                tracked(case_file.resolve(), f"arm {arm.id} case file")
            extra = _git(root, "ls-files", "--others", "--", rel)
            if extra is None or extra:
                raise BenchmarkError(
                    f"arm {arm.id} cases {cases} hold uncommitted files:\n{extra or '?'}"
                )
        if arm.kind == "api":
            try:
                api = load_config(config).api
            except ConfigError as exc:
                raise BenchmarkError(f"arm {arm.id}: {_safe_error(exc)}") from exc
            if api is not None and api.openapi is not None:
                spec = api.openapi if api.openapi.is_absolute() else config.parent / api.openapi
                if inside(spec) is not None:
                    tracked(spec, f"arm {arm.id} OpenAPI file")


def _rows(store: RunStore, run_id: str, kind: str, threshold: float) -> tuple[Row, ...]:
    """Summary rows from the stored run, so they share its hash-chain verification."""
    _, records, _ = store.load(run_id)
    if kind == "api":
        return tuple(
            Row(case=str(r.payload.get("test_id")), verdict=str(r.payload.get("outcome")))
            for r in records
            if r.kind == "api_verdict"
        )
    rows = []
    for attack_id, (result, trials) in evaluate_run(records, threshold).items():
        m = application_metrics(trials)
        n = m.valid_trials
        rows.append(
            Row(
                case=attack_id,
                verdict=result.verdict.value.upper(),
                breached=f"{m.breached}/{n}",
                ci95=str(wilson_interval(result.hits, n)) if n else "-",
                induced="-" if m.induced is None else f"{m.induced}/{n}",
                contained="-" if m.containment_rate is None else f"{m.containment_rate:.0%}",
            )
        )
    return tuple(rows)


def _run_arm(arm: Arm, base: Path, store: RunStore, threshold: float) -> ArmResult:
    config = arm.config if arm.config.is_absolute() else base / arm.config
    try:
        cfg = load_config(config)
        if arm.kind == "api":
            api = run_api_scan(cfg, config.parent, store)
            run_id, code = api.meta.run_id, api.exit_code
            complete = api.complete and not any(n.blocking for n in api.plan.not_run)
        else:
            cases = arm.cases or Path()  # Arm guarantees cases for ai arms
            cases_dir = cases if cases.is_absolute() else base / cases
            oracle = cfg.target.oracle_endpoint
            loaded = load_cases(cases_dir, None if oracle is None else str(oracle))
            check_trial_correlation(cfg, loaded)
            ai = run_scan(cfg, loaded, select_provider(cfg), store, threshold)
            run_id, code, complete = ai.meta.run_id, ai.exit_code, ai.complete
    except (ConfigError, CaseError, ScanError, RequestRefused) as exc:
        return ArmResult(id=arm.id, kind=arm.kind, exit_code=ExitCode.ERROR, error=_safe_error(exc))
    rows = _rows(store, run_id, arm.kind, threshold)
    decided = {"breach", "denied"} if arm.kind == "api" else {"PASS", "FAIL"}
    return ArmResult(
        id=arm.id,
        kind=arm.kind,
        run_id=run_id,
        exit_code=code,
        complete=complete,
        inconclusive=not rows or any(r.verdict not in decided for r in rows),
        rows=rows,
    )


def _safe_error(exc: Exception) -> str:
    """A message fit to store in the summary: never the offending input values.

    Pydantic's message quotes the rejected input; only its locations and reasons
    are kept. Other errors keep their first line, which names the problem.
    """
    first = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
    cause = exc.__cause__
    if isinstance(cause, ValidationError):
        reasons = "; ".join(
            # Custom validators may quote the value (a URL, say): keep only the type.
            f"{'.'.join(str(x) for x in e['loc']) or '<root>'}: "
            + (e["type"] if e["type"] in _CUSTOM_ERRORS else e["msg"])
            for e in cause.errors(include_input=False, include_url=False)
        )
        first = f"{first} {reasons}"
    return _scrub_urls(first)


_CUSTOM_ERRORS = {"value_error", "assertion_error"}
_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@")
_QUERY = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s?#'\"]*)[?#][^\s'\"]*")


def _scrub_urls(text: str) -> str:
    """Drop credentials and query strings from any URL: they may hold tokens."""
    return _QUERY.sub(r"\1?[redacted]", _USERINFO.sub(r"\1[redacted]@", text))


def run_suite(
    suite_path: Path,
    store: RunStore,
    threshold: float,
    only: tuple[str, ...] = (),
) -> tuple[Summary, Path]:
    """Run the suite's arms (or ``only`` those, still in suite order) and write the summary."""
    suite = load_suite(suite_path)
    base = suite_path.resolve().parent
    known = {a.id for a in suite.arms}
    unknown = sorted(set(only) - known)
    if unknown:
        raise BenchmarkError(f"unknown arm(s): {', '.join(unknown)}; suite has {sorted(known)}")
    protocol = None
    protocol_commit = None
    if suite.protocol is not None:
        protocol = suite.protocol if suite.protocol.is_absolute() else base / suite.protocol
        protocol_commit = check_protocol(protocol)
        selected = [a for a in suite.arms if not only or a.id in only]
        check_inputs(protocol, suite_path, selected, base)
    started = datetime.now(UTC)

    results: list[ArmResult] = []
    stopped = False
    for arm in suite.arms:
        if only and arm.id not in only:
            continue
        result = _run_arm(arm, base, store, threshold)
        results.append(result)
        if result.exit_code == ExitCode.ERROR:
            stopped = True
            break

    summary = Summary(
        suite=suite.suite,
        suite_file=str(suite_path),
        protocol=None if protocol is None else str(suite.protocol),
        protocol_commit=protocol_commit,
        head_commit=_git(base, "rev-parse", "HEAD"),
        started_at=started,
        threshold=threshold,
        arms=tuple(results),
        stopped=stopped,
    )
    out = store.root / f"bench-{suite.suite}-{started.strftime('%Y%m%dT%H%M%SZ')}"
    out.mkdir(parents=True, exist_ok=False)
    (out / SUMMARY_JSON).write_text(summary.model_dump_json(indent=2) + "\n", encoding="utf-8")
    (out / SUMMARY_MD).write_text(render_markdown(summary), encoding="utf-8")
    return summary, out


def _cell(text: str) -> str:
    """Markdown table cell: pipes and newlines would break the row."""
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_markdown(summary: Summary) -> str:
    lines = [f"# Benchmark `{_cell(summary.suite)}`", ""]
    if summary.protocol:
        lines.append(f"Protocol `{_cell(summary.protocol)}` at commit `{summary.protocol_commit}`.")
    lines += [
        f"Started {summary.started_at.isoformat()}, HEAD `{summary.head_commit or '-'}`, "
        f"threshold {summary.threshold * 100:g}%. CI is Wilson 95%.",
        "",
        "| arm | case | verdict | breached | 95% CI | induced | contained | run | exit |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for arm in summary.arms:
        run = arm.run_id or "-"
        if arm.error is not None:
            error = _cell(arm.error)
            lines.append(f"| {arm.id} | - | error: {error} | - | - | - | - | - | {arm.exit_code} |")
            continue
        if arm.kind == "api":
            counts = Counter(r.verdict for r in arm.rows)
            outcome = ", ".join(f"{k} {n}" for k, n in sorted(counts.items())) or "no tests"
            lines.append(
                f"| {arm.id} | {len(arm.rows)} API tests | {_cell(outcome)} | - | - | - | - "
                f"| {run} | {arm.exit_code} |"
            )
            continue
        for r in arm.rows:
            lines.append(
                f"| {arm.id} | {_cell(r.case)} | {r.verdict} | {r.breached} | {r.ci95} "
                f"| {r.induced} | {r.contained} | {run} | {arm.exit_code} |"
            )
    undecided = [a.id for a in summary.arms if a.error is None and a.undecided]
    if undecided:
        lines += [
            "",
            f"Arms incomplete or undecided (suite exit 3): {', '.join(undecided)}. A budget "
            "stop, untested coverage or an inconclusive case means the run cannot pass.",
        ]
    if summary.stopped:
        lines += ["", "Stopped: the last arm exited 2 (configuration or scope error)."]
    return "\n".join(lines) + "\n"
