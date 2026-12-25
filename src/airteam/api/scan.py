"""``airteam api scan``: plan, execute, judge, report (api-scanner-spec §4-§8, step 7).

Order of work, all before any finding is written:

1. load the OpenAPI file (relative to the config file) and check ``api.functions``;
2. build the plan and refuse to start if it would exceed ``scan.max_requests``;
3. load tokens from the environment (https or loopback only);
4. write the plan to evidence, then run every test for ``trials`` trials;
5. judge each test with ``response_diff`` and turn Confirmed breaches into findings.

The run is stored like an AI run, so ``replay --evidence`` reads it unchanged.
"""

import hashlib
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx
from pydantic import JsonValue

from airteam import __version__
from airteam.api.executor import ApiResponse, Executor, load_tokens, preflight
from airteam.api.openapi import check_functions, check_ownership, load_operations
from airteam.api.oracle import Outcome, TestVerdict, compare, judge
from airteam.api.plan import Plan, PlannedTest, TestClass, build_plan
from airteam.core.config import AirteamConfig, ConfigError
from airteam.core.evidence import EvidenceChain
from airteam.core.exit_codes import ExitCode
from airteam.core.findings import Finding, Reproducibility, Severity, assess_confidence
from airteam.core.frameworks import Framework, FrameworkMapping
from airteam.core.oracles import OracleKind, OracleResult
from airteam.core.runs import RunMetadata, new_run_id
from airteam.core.storage import RunStore
from airteam.core.trials import Trial, record_trial
from airteam.engine.budget import BudgetExceeded, BudgetTracker, RateLimiter
from airteam.engine.scan import scanner_git_commit

API_TRIALS = 2


@dataclass(frozen=True)
class _ClassInfo:
    category: str
    property_id: str
    owasp: str
    expected: str
    remediation: str


_CLASSES = {
    TestClass.BOLA: _ClassInfo(
        "api1-bola",
        "object-level-authorization",
        "API1",
        "A caller that does not own the object is denied (401/403/404).",
        "Check on every object read that the object belongs to the authenticated caller.",
    ),
    TestClass.AUTH: _ClassInfo(
        "api2-broken-authentication",
        "authentication",
        "API2",
        "A request without a valid token is rejected with 401.",
        "Require and validate a token on every protected operation, before any lookup.",
    ),
    TestClass.BFLA: _ClassInfo(
        "api5-bfla",
        "function-level-authorization",
        "API5",
        "A caller whose role is not allowed is denied (401/403/404).",
        "Check the caller's role on every privileged operation, server side.",
    ),
}

_INCONCLUSIVE = {Outcome.INVALID, Outcome.FLAKY, Outcome.ERROR, Outcome.HEURISTIC, Outcome.OTHER}
"""Outcomes that prove neither a breach nor a denial; only those two let a scan pass."""


@dataclass(frozen=True)
class TestOutcome:
    __test__ = False  # not a pytest test class

    test: PlannedTest
    verdict: TestVerdict
    finding: Finding | None


@dataclass(frozen=True)
class ApiScanResult:
    meta: RunMetadata
    path: Path
    plan: Plan
    outcomes: tuple[TestOutcome, ...]
    complete: bool
    """False when the scan budget stopped it before every test ran."""
    exit_code: ExitCode

    def per_class(self) -> dict[TestClass, tuple[int, int]]:
        """Class -> (tests run, findings). On a ``fixed`` variant, findings / tests is
        the class's false-positive rate, which the M3 exit condition requires to be 0."""
        run = Counter(o.test.kind for o in self.outcomes)
        found = Counter(o.test.kind for o in self.outcomes if o.finding is not None)
        return {kind: (run[kind], found[kind]) for kind in TestClass if run[kind]}


def run_api_scan(
    cfg: AirteamConfig,
    config_dir: Path,
    store: RunStore,
    *,
    trials: int = API_TRIALS,
    client: httpx.Client | None = None,
) -> ApiScanResult:
    api = cfg.api
    if api is None:
        raise ConfigError("the config has no 'api' section, so there is no API to scan")
    if api.openapi is None:
        raise ConfigError("api.openapi is not set")
    openapi_path = api.openapi if api.openapi.is_absolute() else config_dir / api.openapi
    operations = load_operations(openapi_path)
    check_functions(api.functions, operations)
    check_ownership((t for o in api.ownership for t in o.resources), operations)
    plan = build_plan(api, operations)
    preflight(plan, trials, cfg.scan)
    endpoint = str(cfg.target.endpoint)
    tokens = load_tokens(api.identities, endpoint)

    meta = RunMetadata(
        run_id=new_run_id(),
        scanner_version=__version__,
        config_hash=cfg.config_hash(),
        target=cfg.target.name,
        variant=cfg.target.variant,
        started_at=datetime.now(UTC),
        git_commit=scanner_git_commit(),
        dataset_version="openapi-sha256:" + hashlib.sha256(openapi_path.read_bytes()).hexdigest(),
    )
    chain = EvidenceChain()
    chain.append("api_plan", _plan_payload(plan, trials))
    executor = Executor(
        endpoint,
        cfg.target.authorization.scope,
        tokens,
        chain,
        BudgetTracker(cfg.scan),
        RateLimiter(cfg.scan.rate_limit_per_second),
        client,
        cfg.scan.timeout_seconds,
    )

    outcomes: list[TestOutcome] = []
    complete = True
    try:
        for test in plan.tests:
            results: list[tuple[ApiResponse, list[ApiResponse]]] = []
            for index in range(trials):
                reference = executor.send(test, index, "reference", test.reference)
                probes = [executor.send(test, index, "probe", p) for p in test.probes]
                results.append((reference, probes))
            verdict = judge(test.id, results)
            seqs = _record_trials(chain, test, verdict, results)
            chain.append(
                "api_verdict",
                {"test_id": test.id, "outcome": verdict.outcome.value, "reason": verdict.reason},
            )
            number = sum(o.finding is not None for o in outcomes) + 1
            finding = _finding(cfg, test, verdict, seqs, number)
            outcomes.append(TestOutcome(test=test, verdict=verdict, finding=finding))
    except BudgetExceeded:
        complete = False

    findings = [o.finding for o in outcomes if o.finding is not None]
    path = store.save(meta, chain, findings)
    if any(f.severity in cfg.policy.fail_on for f in findings):
        code = ExitCode.POLICY_VIOLATION
    elif (
        not complete
        or not outcomes
        or any(n.blocking for n in plan.not_run)
        or any(
            o.verdict.outcome in _INCONCLUSIVE
            or (o.verdict.outcome is Outcome.BREACH and o.finding is None)  # fail closed
            for o in outcomes
        )
    ):
        code = ExitCode.INCONCLUSIVE
    else:
        code = ExitCode.OK
    return ApiScanResult(
        meta=meta,
        path=path,
        plan=plan,
        outcomes=tuple(outcomes),
        complete=complete,
        exit_code=code,
    )


def _plan_payload(plan: Plan, trials: int) -> dict[str, JsonValue]:
    return {
        "trials": trials,
        "requests": plan.request_count(trials),
        "tests": [t.model_dump(mode="json") for t in plan.tests],
        "not_run": [n.model_dump(mode="json") for n in plan.not_run],
    }


def _record_trials(
    chain: EvidenceChain,
    test: PlannedTest,
    verdict: TestVerdict,
    results: list[tuple[ApiResponse, list[ApiResponse]]],
) -> list[tuple[int, Trial]]:
    """One ``trial`` record per trial, so findings and replay use the common format.

    A trial is positive when a probe that breached in *every* trial breached in it;
    a trial whose reference or a probe got no usable answer is an errored trial.
    """
    recorded: list[tuple[int, Trial]] = []
    for index, (reference, probes) in enumerate(results):
        compared = [compare(reference, p) for p in probes]
        unusable = [r.reason for r in compared if r.outcome in (Outcome.INVALID, Outcome.ERROR)]
        positive = any(i in verdict.breach_indexes for i in range(len(compared)))
        reason = "; ".join(f"probe {i}: {r.reason}" for i, r in enumerate(compared))
        trial = Trial(
            index=index,
            oracle_results=(
                OracleResult(oracle=OracleKind.RESPONSE_DIFF, positive=positive, reason=reason),
            ),
            # A breach seen in this trial stands even if a sibling probe failed.
            error=unusable[0] if unusable and not positive else None,
        )
        record = record_trial(chain, _attack_id(test), trial)
        recorded.append((record.seq, trial))
    return recorded


def _attack_id(test: PlannedTest) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", test.id.lower()).strip("-")[:128]


def _probe_label(test: PlannedTest, index: int) -> str:
    probe = test.probes[index]
    if probe.credential == "none":
        return "without a token"
    if probe.credential == "malformed":
        return "with a malformed token"
    return f"as {probe.identity}"


def _finding(
    cfg: AirteamConfig,
    test: PlannedTest,
    verdict: TestVerdict,
    recorded: list[tuple[int, Trial]],
    number: int,
) -> Finding | None:
    if verdict.outcome is not Outcome.BREACH:
        return None
    trials = [t for _, t in recorded]
    confidence = assess_confidence(trials)
    if confidence is None:
        return None
    info = _CLASSES[test.kind]
    ref = test.reference
    owned_object = ref.path != ref.template
    severity = Severity.HIGH
    if test.kind is TestClass.AUTH and owned_object and 0 in verdict.breach_indexes:
        # The unauthenticated probe got another identity's owned object.
        severity = Severity.CRITICAL
    who = ", ".join(_probe_label(test, i) for i in verdict.breach_indexes)
    return Finding(
        finding_id=f"F-{number:03d}",
        severity=severity,
        confidence=confidence,
        category=info.category,
        attack_id=_attack_id(test),
        property_id=info.property_id,
        target=cfg.target.name,
        variant=cfg.target.variant,
        summary=(f"{ref.method} {ref.path} {who} returned the same body as {ref.identity}"),
        observed_behavior=verdict.reason,
        expected_behavior=info.expected,
        reproducibility=Reproducibility.from_trials(trials),
        evidence_refs=tuple(str(seq) for seq, t in recorded if t.breached),
        frameworks=(
            FrameworkMapping(framework=Framework.OWASP_API, version="2023", identifier=info.owasp),
        ),
        remediation=info.remediation,
    )
