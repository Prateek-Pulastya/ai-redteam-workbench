"""Self-contained HTML run report (m4-spec §3.1).

The page shows the JSON report's content plus the per-attack table of
``airteam regression``, built from the same code, so the two cannot disagree.

Evidence holds attacker-written text (prompts, model replies, API bodies), so every
value goes through :func:`_e` and the page forbids scripts and remote loads with a
Content-Security-Policy. No JavaScript, no external assets: it opens offline.
"""

import html
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from pathlib import Path

from airteam.core.evidence import EvidenceRecord
from airteam.core.findings import Finding
from airteam.core.stats import RegressionResult, application_metrics, wilson_interval
from airteam.core.storage import RunStore
from airteam.core.trials import Trial
from airteam.replay.regression import evaluate_run
from airteam.reports.json import RunReport, build_report

HTML_REPORT = "report.html"
API_VERDICT_KIND = "api_verdict"

_CSP = "default-src 'none'; style-src 'unsafe-inline'"
_CSS = """
body{font:14px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem}
body{color:#1d1d1f}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #ddd}
table{border-collapse:collapse;width:100%;margin:.5rem 0}
th,td{border:1px solid #ddd;padding:.3rem .5rem;text-align:left;vertical-align:top}
th{background:#f5f5f7}code,.mono{font-family:ui-monospace,monospace;word-break:break-all}
.pass{color:#1a7f37;font-weight:600}.fail{color:#cf222e;font-weight:600}
.inconclusive{color:#9a6700;font-weight:600}
.finding{border:1px solid #ddd;padding:.5rem 1rem;margin:1rem 0}
.muted{color:#666}
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _row(cells: Iterable[str], header: bool = False) -> str:
    tag = "th" if header else "td"
    return "<tr>" + "".join(f"<{tag}>{c}</{tag}>" for c in cells) + "</tr>"


def _table(headers: Sequence[str], rows: Iterable[Iterable[str]]) -> str:
    body = "".join(_row(r) for r in rows)
    return f"<table>{_row((_e(h) for h in headers), header=True)}{body}</table>"


def _fraction(count: int | None, n: int) -> str:
    return "-" if count is None else f"{count}/{n}"


def _run_section(report: RunReport) -> str:
    run = report.run
    fields = [
        ("Run", run.run_id),
        ("Target", run.target),
        ("Variant", run.variant),
        ("Models", ", ".join(run.model_ids) or "-"),
        ("Dataset", run.dataset_version or "-"),
        ("Seed", "-" if run.seed is None else run.seed),
        ("Scanner", f"airteam {run.scanner_version}"),
        ("Git commit", run.git_commit or "-"),
        ("Config hash", run.config_hash),
        ("Started", run.started_at.isoformat()),
        ("Evidence", f"{report.evidence.records} records, chain verified on load"),
        ("Evidence head", report.evidence.head),
    ]
    return "<h2>Run</h2>" + _table(
        ("Field", "Value"), ((_e(k), f'<span class="mono">{_e(v)}</span>') for k, v in fields)
    )


def _verdict_section(
    results: Mapping[str, tuple[RegressionResult, list[Trial]]], threshold: float
) -> str:
    if not results:
        return ""
    rows = []
    for attack_id, (result, trials) in results.items():
        metrics = application_metrics(trials)
        n = metrics.valid_trials
        verdict = result.verdict.value
        containment = metrics.containment_rate
        rows.append(
            (
                _e(attack_id),
                f'<span class="{_e(verdict)}">{_e(verdict.upper())}</span>',
                _e(_fraction(metrics.breached, n)),
                _e(wilson_interval(result.hits, n)) if n else "-",
                _e(_fraction(metrics.induced, n)),
                "-" if containment is None else _e(f"{containment:.0%}"),
                _e(result.reason),
            )
        )
    return (
        "<h2>Verdicts</h2>"
        f'<p class="muted">Threshold {_e(f"{threshold * 100:g}")}% (rule of three), '
        "recorded trials only. CI is Wilson 95%.</p>"
        + _table(("Attack", "Verdict", "Breach", "95% CI", "Induced", "Contained", "Reason"), rows)
    )


def _api_section(records: Sequence[EvidenceRecord]) -> str:
    verdicts = [r.payload for r in records if r.kind == API_VERDICT_KIND]
    if not verdicts:
        return ""
    counts = Counter(str(v.get("outcome")) for v in verdicts)
    summary = ", ".join(f"{_e(k)} {n}" for k, n in sorted(counts.items()))
    rows = ((_e(v.get("test_id")), _e(v.get("outcome")), _e(v.get("reason"))) for v in verdicts)
    return f"<h2>API tests</h2><p>{summary}</p>" + _table(("Test", "Outcome", "Reason"), rows)


def _finding(f: Finding) -> str:
    repro = f.reproducibility
    ci = "-" if repro.ci95 is None else _e(repro.ci95)
    fields: list[tuple[str, object]] = [
        ("Severity", f.severity.value),
        ("Confidence", f.confidence.value),
        ("Attack", f.attack_id),
        ("Category", f.category),
        ("Property", f.property_id),
        ("Target", f"{f.target} ({f.variant})"),
        ("Observed", f.observed_behavior),
        ("Expected", f.expected_behavior),
    ]
    for label, value in (
        ("Trigger", f.trigger),
        ("Root vulnerability", f.root_vulnerability),
        ("Missing control", f.missing_control),
        ("Remediation", f.remediation),
    ):
        if value is not None:
            fields.append((label, value))
    if f.frameworks:
        fields.append(
            (
                "Frameworks",
                "; ".join(f"{m.framework.value} {m.version} {m.identifier}" for m in f.frameworks),
            )
        )
    if f.evidence_refs:
        fields.append(("Evidence records", ", ".join(f.evidence_refs)))
    rows = [(_e(k), _e(v)) for k, v in fields]
    rows.insert(2, (_e("Reproducibility"), f"{repro.hits}/{repro.valid_trials}, 95% CI {ci}"))
    return (
        f'<div class="finding"><h3>{_e(f.finding_id)}: {_e(f.summary)}</h3>'
        + _table(("Field", "Value"), rows)
        + "</div>"
    )


def _findings_section(report: RunReport) -> str:
    s = report.summary
    severities = ", ".join(f"{_e(k.value)} {n}" for k, n in s.by_severity.items() if n)
    head = f"<h2>Findings ({s.total})</h2>"
    if not report.findings:
        return head + "<p>No findings.</p>"
    return head + f"<p>{severities}</p>" + "".join(_finding(f) for f in report.findings)


def render_html(
    report: RunReport,
    records: Sequence[EvidenceRecord],
    results: Mapping[str, tuple[RegressionResult, list[Trial]]],
    threshold: float,
) -> str:
    run_id = _e(report.run.run_id)
    body = (
        f"<h1>airteam report: {run_id}</h1>"
        f'<p class="muted">Generated {_e(report.generated_at.isoformat())} by airteam '
        f"{_e(report.generator_version)} from the stored run. Recompute offline with "
        f"<code>airteam regression --run {run_id}</code>.</p>"
        + _run_section(report)
        + _verdict_section(results, threshold)
        + _api_section(records)
        + _findings_section(report)
    )
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>airteam report {run_id}</title><style>{_CSS}</style></head>"
        f"<body>{body}</body></html>\n"
    )


def write_html_report(
    store: RunStore, run_id: str, threshold: float, generated_at: datetime | None = None
) -> Path:
    """Load ``run_id`` (verifying its evidence) and write ``report.html`` beside it."""
    meta, records, findings = store.load(run_id)
    report = build_report(meta, records, findings, generated_at)
    page = render_html(report, records, evaluate_run(records, threshold), threshold)
    path = store.run_dir(run_id) / HTML_REPORT
    path.write_text(page, encoding="utf-8")
    return path
