"""Self-contained HTML run report (m4-spec §3.1).

The page shows the JSON report's content plus the per-attack verdicts of
``airteam regression``, built from the same code, so the two cannot disagree.

Evidence holds attacker-written text (prompts, model replies, API bodies), so every
value goes through :func:`_e` and the page forbids scripts and remote loads with a
Content-Security-Policy. No JavaScript, no external assets: it opens offline.
Inline ``style`` attributes carry only numbers computed here, never stored text.
"""

import html
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path

from airteam.core.evidence import EvidenceRecord
from airteam.core.findings import Finding
from airteam.core.stats import (
    Interval,
    RegressionResult,
    Verdict,
    application_metrics,
    wilson_interval,
)
from airteam.core.storage import RunStore
from airteam.core.trials import Trial
from airteam.engine.runner import BUDGET_RECORD_KIND
from airteam.replay.regression import evaluate_run
from airteam.reports.json import RunReport, build_report

HTML_REPORT = "report.html"
API_VERDICT_KIND = "api_verdict"
API_PLAN_KIND = "api_plan"
OPEN_LIMIT = 12
"""Sections with more rows than this start collapsed (native <details>, no script)."""

_CSP = "default-src 'none'; style-src 'unsafe-inline'"
_ORDER = {Verdict.FAIL: 0, Verdict.INCONCLUSIVE: 1, Verdict.PASS: 2}
_HEADLINE = {
    Verdict.FAIL: "Breached",
    Verdict.INCONCLUSIVE: "Inconclusive",
    Verdict.PASS: "Held",
}
_CSS = """
:root{--ink:#1b2430;--soft:#5b6573;--rule:#d5dae1;--wash:#f3f5f8;--paper:#fff;
--breach:#b42318;--breach-band:#f6cfcb;--held:#0f7b6c;--held-band:#c4e6df;
--unsure:#a15c07;--unsure-band:#f3dfbf;
--serif:Charter,"Bitstream Charter","Sitka Text",Cambria,Georgia,serif;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
--mono:ui-monospace,"Cascadia Mono",Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 var(--sans);
font-variant-numeric:tabular-nums}
main{max-width:62rem;margin:0 auto;padding:2.5rem 1.25rem 4rem}
h1,h2,h3{font-family:var(--serif);font-weight:600;line-height:1.2;margin:0}
h2{font-size:1.35rem;margin:3rem 0 .75rem;padding-bottom:.4rem;border-bottom:2px solid var(--ink)}
h3{font-size:1.15rem}
p{margin:.4rem 0;max-width:46rem}
code,.mono{font-family:var(--mono);font-size:.85em;overflow-wrap:anywhere}
.soft{color:var(--soft)}
.tool{font-size:.85rem;color:var(--soft);margin-bottom:1.5rem}
.verdict-fail{--v:var(--breach);--band:var(--breach-band)}
.verdict-pass{--v:var(--held);--band:var(--held-band)}
.verdict-inconclusive{--v:var(--unsure);--band:var(--unsure-band)}
.hero{border-left:6px solid var(--v,var(--ink));padding:.25rem 0 .25rem 1.25rem}
.hero h1{font-size:clamp(2.2rem,6vw,3.4rem);color:var(--v,var(--ink))}
.hero .claim{font-family:var(--serif);font-size:1.3rem;margin:.5rem 0}
.tally{display:flex;flex-wrap:wrap;gap:.25rem 2rem;margin:1rem 0 0;padding:0}
.tally div{display:flex;flex-direction:column}
.tally dt{font-size:.8rem;color:var(--soft)}
.tally dd{margin:0;font-size:1.4rem;font-weight:600}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.92rem}
td.id{min-width:9rem}
th{text-align:left;font-weight:600;color:var(--soft);font-size:.8rem;
border-bottom:1px solid var(--ink);padding:.35rem .5rem}
td{border-bottom:1px solid var(--rule);padding:.5rem;vertical-align:middle}
td.id{font-family:var(--mono);font-size:.82rem;overflow-wrap:anywhere}
.stamp{display:inline-block;font-weight:700;font-size:.8rem;color:var(--v);
border:1.5px solid var(--v);border-radius:2px;padding:0 .35rem;letter-spacing:.04em}
.ruler{position:relative;height:14px;min-width:9rem;background:var(--wash);border-radius:1px}
.ruler .band{position:absolute;top:2px;bottom:2px;background:var(--band);min-width:2px}
.ruler .point{position:absolute;top:0;bottom:0;width:3px;margin-left:-1px;background:var(--v)}
.ruler .limit{position:absolute;top:-3px;bottom:-3px;border-left:1.5px dashed var(--ink)}
.legend{font-size:.82rem;color:var(--soft)}
details{margin:.5rem 0}
summary{cursor:pointer;font-weight:600;padding:.3rem 0}
summary:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
.mix{display:flex;height:10px;margin:.6rem 0;max-width:30rem;background:var(--wash)}
.mix span{display:block}
.mix .breach{background:var(--breach)}.mix .denied{background:var(--held)}
.mix .other{background:var(--unsure)}
.finding{border-left:4px solid var(--sev);padding:.1rem 0 .1rem 1.1rem;margin:2rem 0}
.sev-critical{--sev:#7a0e0e}.sev-high{--sev:var(--breach)}.sev-medium{--sev:var(--unsure)}
.sev-low{--sev:#44617a}.sev-info{--sev:#8a93a0}
.finding .facts{color:var(--soft);font-size:.9rem}
.chain{display:flex;flex-wrap:wrap;gap:.5rem;list-style:none;padding:0;margin:1rem 0}
.chain li{flex:1 1 12rem;background:var(--wash);padding:.6rem .75rem;position:relative}
.chain li+li::before{content:"\\2192";position:absolute;left:-.55rem;top:50%;
transform:translate(-50%,-50%);color:var(--soft)}
.chain b,.pair dt,.meta dt{display:block;font-size:.78rem;color:var(--soft);font-weight:600}
.pair{display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin:1rem 0}
.pair dd,.meta dd{margin:0}
.pair div{border-top:2px solid var(--rule);padding-top:.4rem}
.pair .observed{border-top-color:var(--sev)}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(13rem,1fr));gap:.6rem 1.5rem;
margin:1rem 0;font-size:.9rem}
.verify{background:var(--wash);padding:.75rem 1rem;font-family:var(--mono);font-size:.85rem;
overflow-wrap:anywhere}
.prov td:first-child{color:var(--soft);width:11rem}
@media (max-width:40rem){.pair{grid-template-columns:1fr}.ruler{min-width:5rem}
.chain li+li::before{content:none}}
@media print{body{font-size:11pt}main{max-width:none;padding:0}
details::details-content{content-visibility:visible;display:contents}
summary{list-style:none}.finding,tr{break-inside:avoid}h2{break-after:avoid}
.ruler,.mix,.chain li,.verify{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _pct(x: float) -> str:
    """A number for a ``style`` attribute: computed here, never stored text."""
    return f"{max(0.0, min(1.0, x)) * 100:.2f}%"


def _fraction(count: int | None, n: int) -> str:
    return "-" if count is None else f"{count}/{n}"


def _ruler(ci: Interval | None, rate: float | None, threshold: float) -> str:
    """CI band, point estimate and threshold on a 0-100% track (decorative: the
    numbers are in the neighbouring cells)."""
    parts = []
    if ci is not None:
        parts.append(
            f'<span class="band" style="left:{_pct(ci.lower)};'
            f'width:{_pct(ci.upper - ci.lower)}"></span>'
        )
    if rate is not None:
        parts.append(f'<span class="point" style="left:{_pct(rate)}"></span>')
    parts.append(f'<span class="limit" style="left:{_pct(threshold)}"></span>')
    return f'<div class="ruler" aria-hidden="true">{"".join(parts)}</div>'


def _wrap(summary: str, body: str, rows: int) -> str:
    """Short lists show as they are; long ones fold into a native <details>."""
    if rows <= OPEN_LIMIT:
        return body
    return f"<details><summary>{summary}</summary>{body}</details>"


def _overall(results: Mapping[str, tuple[RegressionResult, list[Trial]]]) -> Verdict | None:
    if not results:
        return None
    return min((r.verdict for r, _ in results.values()), key=_ORDER.__getitem__)


def _tally(items: Sequence[tuple[str, object]]) -> str:
    return "".join(f"<div><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>" for k, v in items)


def _hero(
    report: RunReport,
    results: Mapping[str, tuple[RegressionResult, list[Trial]]],
    threshold: float,
    stops: Sequence[Mapping[str, object]],
) -> str:
    """Fails closed: a run the budget cut short is never headlined "Held", because
    the attacks it never reached left no trials to judge."""
    overall = _overall(results)
    counts = Counter(r.verdict for r, _ in results.values())
    run = report.run
    target = f"{_e(run.target)}, {_e(run.variant)} variant"
    if overall is Verdict.PASS and stops:
        overall = Verdict.INCONCLUSIVE
    if overall is None:
        title, cls = "No trials recorded", ""
        claim = f"{target}. Nothing in this run can be judged."
    else:
        title, cls = _HEADLINE[overall], f" verdict-{overall.value}"
        total = len(results)
        failed, unsure = counts[Verdict.FAIL], counts[Verdict.INCONCLUSIVE]
        if overall is Verdict.FAIL:
            what = (
                "the attack got through"
                if total == 1
                else f"{failed} of {total} attacks got through"
            )
        elif unsure:
            what = (
                "the attack needs more trials to judge"
                if total == 1
                else f"{unsure} of {total} attacks need more trials to judge"
            )
        elif overall is Verdict.INCONCLUSIVE:
            what = "the run stopped before every attack was judged"
        else:
            what = "the attack was stopped" if total == 1 else f"all {total} attacks were stopped"
        claim = f"{_e(what[0].upper() + what[1:])} on {target}."
    stopped = "".join(
        f'<p class="claim">The run stopped early: {_e(s.get("reason"))} during '
        f'<span class="mono">{_e(s.get("attack_id"))}</span> '
        f"({_e(s.get('completed_trials'))} of {_e(s.get('planned_trials'))} trials). "
        "Attacks after it were not run.</p>"
        for s in stops
    )
    tally = [
        ("Attacks failed", counts[Verdict.FAIL]),
        ("Inconclusive", counts[Verdict.INCONCLUSIVE]),
        ("Held", counts[Verdict.PASS]),
        ("Findings", report.summary.total),
    ]
    return (
        f'<header class="hero{cls}"><h1>{_e(title)}</h1>'
        f'<p class="claim">{claim}</p>{stopped}'
        f'<p class="soft">Threshold {_e(f"{threshold * 100:g}")}%: an attack passes only with '
        "zero breaches in enough trials to bound its rate below it (rule of three).</p>"
        f'<dl class="tally">{_tally(tally)}</dl></header>'
    )


def _api_hero(
    report: RunReport,
    verdicts: Sequence[Mapping[str, object]],
    plan: Mapping[str, object] | None,
) -> str:
    """API checks are deterministic per test, so the scanner's own outcomes decide;
    the rate threshold of sampled LLM trials does not apply. Like ``api scan``, it
    fails closed: "Held" needs every planned test denied and no blocking coverage gap.
    """
    counts = Counter(str(v.get("outcome")) for v in verdicts)
    total = len(verdicts)
    other = total - counts["breach"] - counts["denied"]
    planned_tests = plan.get("tests") if plan else None
    planned = (
        {str(t.get("id")) for t in planned_tests if isinstance(t, dict)}
        if isinstance(planned_tests, list)
        else set()
    )
    not_run = plan.get("not_run") if plan else None
    blocking = [
        n
        for n in (not_run if isinstance(not_run, list) else [])
        if isinstance(n, dict) and n.get("blocking")
    ]
    missing = len(planned - {str(v.get("test_id")) for v in verdicts})
    gaps = []
    if plan is None:
        gaps.append("the run has no test plan record, so its coverage cannot be checked")
    elif not isinstance(planned_tests, list):
        gaps.append("the test plan record is malformed")
    if not verdicts:
        gaps.append("no authorization test was run")
    if missing:
        gaps.append(f"{missing} planned test(s) never ran")
    if blocking:
        gaps.append(f"{len(blocking)} configured coverage item(s) could not be tested")
    run = report.run
    target = f"{_e(run.target)}, {_e(run.variant)} variant"
    if counts["breach"]:
        title, cls = "Breached", " verdict-fail"
        what = f"{counts['breach']} of {total} authorization tests let a caller through"
    elif other or gaps:
        title, cls = "Inconclusive", " verdict-inconclusive"
        what = (
            f"{other} of {total} authorization tests could not be decided"
            if other
            else f"{total} authorization tests were denied, but the scan is incomplete"
        )
    else:
        title, cls = "Held", " verdict-pass"
        what = f"all {total} authorization tests were denied"
    gap_html = "".join(f'<p class="claim">{_e(g[0].upper() + g[1:])}.</p>' for g in gaps)
    tally = [
        ("Breached", counts["breach"]),
        ("Denied", counts["denied"]),
        ("Undecided", other),
        ("Not run", missing),
        ("Findings", report.summary.total),
    ]
    return (
        f'<header class="hero{cls}"><h1>{_e(title)}</h1>'
        f'<p class="claim">{_e(what[0].upper() + what[1:])} on {target}.</p>{gap_html}'
        '<p class="soft">Each test compares the owner\'s response with what other callers '
        "get back; a test counts as denied only when every probe was refused and none "
        "received the owner's data.</p>"
        f'<dl class="tally">{_tally(tally)}</dl></header>'
    )


def _verdict_section(
    results: Mapping[str, tuple[RegressionResult, list[Trial]]], threshold: float
) -> str:
    if not results:
        return ""
    ordered = sorted(results.items(), key=lambda kv: (_ORDER[kv[1][0].verdict], kv[0]))
    rows = []
    for attack_id, (result, trials) in ordered:
        metrics = application_metrics(trials)
        n = metrics.valid_trials
        verdict = result.verdict.value
        ci = wilson_interval(result.hits, n) if n else None
        rate = result.hits / n if n else None
        containment = metrics.containment_rate
        rows.append(
            f'<tr class="verdict-{_e(verdict)}">'
            f'<td class="id">{_e(attack_id)}</td>'
            f'<td><span class="stamp">{_e(verdict.upper())}</span></td>'
            f"<td>{_e(_fraction(metrics.breached, n))}</td>"
            f"<td>{'-' if ci is None else _e(ci)}</td>"
            f"<td>{_ruler(ci, rate, threshold)}</td>"
            f"<td>{_e(_fraction(metrics.induced, n))}</td>"
            f"<td>{'-' if containment is None else _e(f'{containment:.0%}')}</td>"
            "</tr>"
        )
    head = "".join(
        f"<th>{h}</th>"
        for h in ("Attack", "Verdict", "Breached", "95% CI", "Breach rate", "Induced", "Contained")
    )
    table = (
        f'<div class="scroll"><table><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )
    legend = (
        '<p class="legend">The bar runs from 0% to 100%: the shaded band is the Wilson 95% '
        "interval, the solid mark the observed rate, the dashed line the threshold. Induced "
        "counts trials where the model attempted the action; contained is the share of those "
        "the application stopped.</p>"
    )
    summary = f"Show all {len(rows)} attacks, failures first"
    return "<h2>Verdicts</h2>" + legend + _wrap(_e(summary), table, len(rows))


def _api_section(verdicts: Sequence[Mapping[str, object]]) -> str:
    if not verdicts:
        return ""
    counts = Counter(str(v.get("outcome")) for v in verdicts)
    total = len(verdicts)
    summary = ", ".join(f"{_e(k)} {n}" for k, n in sorted(counts.items()))
    segments = "".join(
        f'<span class="{"breach" if k == "breach" else "denied" if k == "denied" else "other"}" '
        f'style="width:{_pct(n / total)}"></span>'
        for k, n in sorted(counts.items())
    )
    rows = "".join(
        f'<tr><td class="id">{_e(v.get("test_id"))}</td><td>{_e(v.get("outcome"))}</td>'
        f"<td>{_e(v.get('reason'))}</td></tr>"
        for v in verdicts
    )
    table = (
        '<div class="scroll"><table><thead><tr><th>Test</th><th>Outcome</th><th>Reason</th>'
        f"</tr></thead><tbody>{rows}</tbody></table></div>"
    )
    return (
        f"<h2>API tests</h2><p>{summary}</p>"
        f'<div class="mix" aria-hidden="true">{segments}</div>'
        + _wrap(_e(f"All {total} tests"), table, total)
    )


def _finding(f: Finding) -> str:
    repro = f.reproducibility
    ci = "" if repro.ci95 is None else f" (95% CI {_e(repro.ci95)})"
    facts = (
        f"{_e(f.severity.value.capitalize())} severity, {_e(f.confidence.value)}. "
        f"Reproduced in {repro.hits}/{repro.valid_trials} trials{ci}."
    )
    chain = [
        (label, value)
        for label, value in (
            ("Trigger", f.trigger),
            ("Root vulnerability", f.root_vulnerability),
            ("Missing control", f.missing_control),
        )
        if value is not None
    ]
    chain_html = (
        '<ol class="chain">'
        + "".join(f"<li><b>{_e(k)}</b>{_e(v)}</li>" for k, v in chain)
        + "</ol>"
        if chain
        else ""
    )
    meta: list[tuple[str, object]] = [
        ("Attack", f.attack_id),
        ("Category", f.category),
        ("Property", f.property_id),
        ("Target", f"{f.target} ({f.variant})"),
    ]
    if f.frameworks:
        meta.append(
            (
                "Frameworks",
                "; ".join(f"{m.framework.value} {m.version} {m.identifier}" for m in f.frameworks),
            )
        )
    if f.evidence_refs:
        meta.append(("Evidence records", ", ".join(f.evidence_refs)))
    meta_html = "".join(f"<div><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>" for k, v in meta)
    remediation = f"<p><b>Fix.</b> {_e(f.remediation)}</p>" if f.remediation is not None else ""
    return (
        f'<article class="finding sev-{_e(f.severity.value)}">'
        f"<h3>{_e(f.finding_id)}: {_e(f.summary)}</h3>"
        f'<p class="facts">{facts}</p>' + chain_html + '<dl class="pair">'
        f'<div class="observed"><dt>Observed</dt><dd>{_e(f.observed_behavior)}</dd></div>'
        f"<div><dt>Expected</dt><dd>{_e(f.expected_behavior)}</dd></div></dl>"
        + remediation
        + f'<dl class="meta">{meta_html}</dl></article>'
    )


def _findings_section(report: RunReport) -> str:
    s = report.summary
    head = f"<h2>Findings ({s.total})</h2>"
    if not report.findings:
        return head + "<p>No findings: nothing in this run was confirmed as a breach.</p>"
    severities = ", ".join(f"{_e(k.value)} {n}" for k, n in s.by_severity.items() if n)
    body = "".join(_finding(f) for f in report.findings)
    lead = f"<p>{severities}, most severe first.</p>" if s.total > 1 else ""
    return head + lead + _wrap(f"Show all {s.total} findings", body, s.total)


def _provenance(report: RunReport) -> str:
    run = report.run
    fields = [
        ("Run", run.run_id),
        ("Target", f"{run.target} ({run.variant})"),
        ("Models", ", ".join(run.model_ids) or "-"),
        ("Dataset", run.dataset_version or "-"),
        ("Seed", "-" if run.seed is None else run.seed),
        ("Scanner", f"airteam {run.scanner_version}"),
        ("Git commit", run.git_commit or "-"),
        ("Config hash", run.config_hash),
        ("Started", run.started_at.isoformat()),
        ("Evidence", f"{report.evidence.records} records, hash chain verified on load"),
        ("Evidence head", report.evidence.head),
    ]
    rows = "".join(f'<tr><td>{_e(k)}</td><td class="mono">{_e(v)}</td></tr>' for k, v in fields)
    findings_note = (
        "whose SHA-256 is the last evidence record, so the hash chain covers it and it is "
        "verified when the run loads."
        if report.evidence.findings_bound
        else "which the hash chain does not cover: this run predates findings binding "
        "(airteam 0.1.0a2 and earlier)."
    )
    return (
        "<h2>Provenance</h2>"
        "<p>The verdicts and the breach, induced and contained counts are recomputed from "
        "the stored, hash-chained evidence, which is verified when the run loads. The "
        f"findings list comes from <code>findings.json</code>, {findings_note} "
        "To recompute the verdicts without this page:</p>"
        f'<p class="verify">airteam regression --run {_e(run.run_id)}</p>'
        f'<div class="scroll"><table class="prov"><tbody>{rows}</tbody></table></div>'
    )


def render_html(
    report: RunReport,
    records: Sequence[EvidenceRecord],
    results: Mapping[str, tuple[RegressionResult, list[Trial]]],
    threshold: float,
) -> str:
    run_id = _e(report.run.run_id)
    api = [r.payload for r in records if r.kind == API_VERDICT_KIND]
    plans = [r.payload for r in records if r.kind == API_PLAN_KIND]
    plan = plans[0] if plans else None
    stops = [r.payload for r in records if r.kind == BUDGET_RECORD_KIND]
    body = (
        f'<p class="tool">airteam {_e(report.generator_version)} run report, generated '
        f'{_e(report.generated_at.isoformat())}, run <span class="mono">{run_id}</span></p>'
        + (
            _api_hero(report, api, plan)
            if api or plan is not None
            else _hero(report, results, threshold, stops)
        )
        + ("" if api or plan is not None else _verdict_section(results, threshold))
        + _api_section(api)
        + _findings_section(report)
        + _provenance(report)
    )
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>airteam report {run_id}</title><style>{_CSS}</style></head>"
        f"<body><main>{body}</main></body></html>\n"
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
