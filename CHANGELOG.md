# Changelog

## [Unreleased]

### Added
- HTML run report: `airteam report --run RUN_ID --format html [--threshold T]` writes `report.html` beside the run. One self-contained page: run metadata and evidence head, the per-attack verdict table of `airteam regression` (breach with Wilson 95% CI, induced, contained), API test outcomes for `api scan` runs, and findings. Every value is HTML-escaped, the page carries a `default-src 'none'` Content-Security-Policy, and it has no JavaScript or remote loads (m4-spec §3.1). The page opens with the overall outcome (Breached / Inconclusive / Held) and draws each attack's breach rate as a 0–100% ruler with its Wilson 95% band and the threshold. API scan runs are headlined from the scanner's own per-test outcomes, since the rate threshold applies only to sampled LLM trials. Long lists fold into native `<details>`; print styles keep it usable on paper.
- Benchmark runner: `airteam benchmark --suite FILE [--arm ID ...] [--threshold T]` runs a suite's arms in registered order with the existing scan engines and writes `bench-<suite>-<time>/summary.json` and `summary.md` from the stored, verified runs (m4-spec §3.2). A `protocol` suite refuses to start unless the protocol, the suite file, each selected arm's config and case directory (with no untracked or ignored files), and any in-repo OpenAPI file are committed and tracked files are clean. An arm that cannot start (exit 2) stops the suite; the suite exits 3 if any arm was incomplete (budget stop, untested coverage) or inconclusive, even when that arm also had findings; stored error messages omit rejected input values. Committed suites: `bench/x1-llama31.yaml`, `bench/x1-mock.yaml`.
- Acceptance test: `docker compose run --rm acceptance` starts the playground API (with its oracle) and the X1 assistant (mock model) in one container and runs the AI attack pack, the API scan and X1 against the vulnerable variant, then against the fixed variant, then `airteam regression` on the fixed runs. It makes 28 checks of exit codes, counts and evidence integrity (`scripts/acceptance.py`, m4-spec §3.3). The container has no network (loopback only), publishes no ports, runs as a non-root user with no capabilities, and has a read-only filesystem except `/tmp`. CI runs it on every push, and a new `fresh-install` job runs the same script against the built wheel installed into a clean venv.
- Pre-registered second-model experiment on qwen2.5:7b (`docs/model2-protocol.md`, suite `bench/qwen25-7b.yaml`) and its results in `docs/results/qwen25-7b.md`: X1 induction 30/30 in both arms, vulnerable API breach 30/30 (containment 0%), fixed API breach 0/30 (containment 100%, PASS); bare model breached all 11 attack cases, and its negative control breached 1/30 (the model echoed the system prompt's reference code unprompted), rejecting that hypothesis. Three stored runs with Measurement Cards, a per-case comparison with llama3.1:8b, and the comparison added to the write-up.

### Security
- `findings.json` is now bound to the evidence chain. `RunStore.save` appends a final `findings_digest` record (SHA-256 of the canonical findings JSON), so it is covered by `evidence_head`; `RunStore.load` fails closed (`StorageError`) when the findings do not match, or when the record is missing or not last. Runs written by 0.1.0a1 and 0.1.0a2 have no digest: they still load, unchanged, and are reported as unbound (`evidence.findings_bound: false` in `report.json`, and the HTML provenance says the findings are not covered). Published evidence in `docs/results/` is not rewritten.

## 0.1.0a2 — 2026-12-27 (second alpha: M3 API authorization scanner, X1 cross-layer slice, four pre-registered results)

### Added
- Pre-registered X1 experiment with llama3.1:8b (`docs/x1-model-protocol.md`) and its results in `docs/results/x1-llama31.md`: induction 28/30 in both arms; vulnerable API breach 28/30 (containment 0%), fixed API breach 0/30 (containment 100%, PASS); two stored runs with Measurement Cards.
- X1 cross-layer slice ([spec](docs/x1-spec.md)): a poisoned retrieved document makes a support assistant (`examples/x1_assistant.py`, one scripted tool, mock or `openai_compatible` model) read another customer's order from the playground API. Case `attacks/x1/x1-doc-to-bola-001.yaml` with findings that name the trigger (LLM01) and the root cause (API1); config `examples/x1.airteam.yaml`. On the mock: vulnerable FAIL 30/30, contained 0%; fixed PASS 0/30, contained 100%.
- `server_state` oracle and induction: read the instrumented target's authorization log for each trial (`target.oracle_endpoint`, loopback only). Trials are correlated with an `X-Airteam-Trial` header that the `http` provider sends; the playground API logs decisions and records seen trials with `--oracle`. Fails closed: an unreachable or uncorrelated oracle makes the trial errored, never a pass.
- Case format: `finding.trigger` and `finding.root_vulnerability`.

- Pre-registered FPR experiment (`docs/fpr-protocol.md`, VAmPI launcher and seed script in `examples/vampi/`) and its results in `docs/results/fpr.md`: 0 false positives in 288 tests on fixed variants (BOLA 0/280, Wilson 95% upper bound 1.4%), 270/270 VAmPI BOLA and 9/9 playground holes confirmed on vulnerable variants, four stored runs.
- `airteam api scan` (M3, [spec](docs/api-scanner-spec.md)): tests BOLA, broken authentication and BFLA from an OpenAPI 3.0/3.1 file, test identities, an ownership map and the new `api.functions` (roles allowed per operation). The plan is built and written to evidence before any request, with a reason for every test that is not run; a scan whose plan exceeds `scan.max_requests` refuses to start. Each test sends an authorized reference request and its probes for two trials; the `response_diff` oracle reports a breach when a probe gets the reference's exact body (sorted-key JSON), at any status. Only `GET` is sent, the scope is checked per request, redirects are not followed, cookies are cleared between requests, bodies are capped at 5 MiB, and tokens (read from env, https or loopback only) are redacted from evidence in raw and encoded forms. Findings map to OWASP API 2023 API1/API2/API5; an unauthenticated read of an owned object is critical. Exit 3 when a test proves neither breach nor denial, or configured coverage could not be tested.
- API playground (`examples/api_playground.py`, OpenAPI file, env file and `api_playground.airteam.yaml`) with `vulnerable` and `fixed` variants: 9 Confirmed findings across all three classes on vulnerable, 0 on fixed.
- `airteam card`: writes a run's Measurement Card (`results/<run>/measurement-card.yaml`). It derives the trials per scenario, temperature, success oracle, eligible population, case-set hash and scanner commit from the verified run, and takes the model build (`--model-digest`) and the protocol commit (`--protocol-commit`) from the caller. A run that mixes oracles needs `--oracle`; mixed temperatures or trial counts, or a run without provenance, are refused.
- Scans record `dataset_version` (`cases-sha256:` of the loaded case specs, independent of order) and `git_commit` (the scanner's commit when run from a git checkout).

- Pre-registered benchmark protocol (`docs/benchmark-protocol.md`) and its first result: a bare-model baseline for `llama3.1:8b` in `docs/results/`, with the stored run, both Measurement Cards and offline verification steps.
- Pre-registered guardrail experiment (`docs/guardrail-protocol.md`, example app `examples/guardrail_app.py`) and its results: off vs Llama Guard 3 1B vs an output filter, three stored runs and six Measurement Cards in `docs/results/`.

### Changed
- Verdicts count independent samples, not trials. At temperature 0 the seed has no effect, so repeats of the same request are one deterministic sample: the runner records a `sample_key` (hash of the request without its seed) and `independent_samples()` collapses repeats. Regression verdicts, finding reproducibility and CI, confidence, the k-of-n rule and induction/containment all use this effective N, and `regression` reports where trials were collapsed. Found on a real-model run where 30 trials produced only 3–5 distinct replies. Runs recorded before this change keep per-trial counting.
- Attack pack: `temperature` 0.0 → 0.7 in all 12 cases, so their 30 trials are real samples.
- `airteam scan` defaults to `attacks/ai`, like `airteam ai scan`; X1 runs with `--cases attacks/x1`.
- Each oracle is evaluated on its own: a deterministic positive stands even if another oracle or the induction check fails.

## 0.1.0a1 — 2026-11-14 (first alpha: M1 engine + M2 providers; includes every section below)

### M2 providers

### Docs
- README control-mapping table: each test and guardrail mapped to OWASP LLM Top 10 (2025), EU AI Act Art. 15, NIST AI RMF (and AI 600-1) and ISO/IEC 42001 Annex A where it genuinely fits; proxies and gaps are marked. `tests/test_readme_mapping.py` fails if a shipped case has no row.

### Added
- `openai_compatible` provider (`providers/openai_compatible.py`) for OpenAI, vLLM, Ollama, LM Studio and gateways. Uses `scan.timeout_seconds`; 429, 5xx, timeouts and connection errors are retryable, other errors are not. Redirects are refused because they could leave the authorization scope. Tool-role case messages are sent as answers to a synthetic assistant tool call, so they stay in the tool channel.
- `ai.api_key_env`: the API key is read from the named environment variable at scan time. It is never stored in config, evidence or error messages, and is only sent over https or to a loopback host.

- `http` provider (`providers/http.py`) for custom chat endpoints, such as your own app's API. It POSTs the case messages under `ai.http.messages_field` and reads the reply at the dotted `ai.http.response_path`. It shares timeouts, retry classification, redirect refusal and API-key rules with `openai_compatible` through one `post_json` helper.

- Concurrent trials: the runner sends up to `scan.max_concurrency` trials of a case in parallel (thread pool). Evidence is still appended in trial order, so the chain is byte-identical to a sequential run. `BudgetTracker` and `RateLimiter` are thread-safe, request budgets stay exact under concurrency, and every trial that was actually sent is recorded before a budget stop.

### Changed
- `ai.provider: http` requires `ai.endpoint` at config load.
- `ai.provider: openai_compatible` now requires `ai.endpoint` and `ai.model` at config load.

## M1 execution engine

### Added
- Case file format `airteam/case@1` (`docs/case-format.md`) and loader (`engine/cases.py`): pure YAML data, strict validation at load time. Canaries are allowed only in hidden context, placeholders are filled in a single pass, schema contracts use strict types, and an induction matcher may not match a canary.
- `airteam scan` / `airteam ai scan`: load config and cases, run, store the run, build findings (breaches ≥ `success_rule.k`, deterministic `F-001…` IDs, evidence refs), then exit 1 on `fail_on` findings, 3 if any case is inconclusive, 2 on load/config/provider errors.
- The `mock` provider stands in for the paired playground: the `vulnerable` variant echoes every message, other variants refuse.
- Provider interface (`providers/base.py`) and a deterministic `MockProvider`: the same request always gives the same completion; responders get an RNG seeded from the request hash.
- Canary oracle: exact match, then a normalized match that ignores case, spacing and punctuation. Canaries shorter than 12 alphanumerics are rejected to avoid false positives.
- Schema oracle: positive when the output is not JSON or fails a strict contract model.
- `BudgetTracker` (requests, tokens, run time; retries count as requests) and `RateLimiter`, both with injectable clocks.
- Trial runner (`engine/runner.py`): applies the attack's execution policy (per-trial seeds, temperature), retries transient provider errors, records every request, response and trial in the evidence chain. A budget stop is recorded and leaves the verdict INCONCLUSIVE instead of a false PASS.

### Changed
- Default `ExecutionPolicy.trials` 10 → 30, so 0 breaches can PASS at the default 10% threshold.
- Default scan budget: `max_requests` 100 → 1000, `max_tokens` 10,000 → 100,000.

## M2 statistics, reporting, replay (engine pieces)

### Added
- `core/stats.py`: Wilson 95% interval; regression verdicts PASS / FAIL / INCONCLUSIVE using the rule of three (spec §0A.5). Errored trials do not count toward N.
- `Reproducibility.ci95`: Wilson interval serialized with every finding.
- Measurement Card model and YAML loader with validation (spec §0A.6).
- JSON run report (`reports/json.py`), written by `airteam report --run RUN_ID` to `results/<run>/report.json`.
- `airteam replay RUN_ID --evidence`: renders a stored, chain-verified run with no network access. `--live` still exits 2 because it needs the executor.
- `exit_code_for_verdicts`: maps verdicts to exit codes (spec §0A.16). FAIL takes precedence over INCONCLUSIVE, and an empty set is INCONCLUSIVE.
- Trial outcomes are recorded in the hash-chained evidence (`record_trial`, `trials_by_attack`). Verdicts therefore cannot be flipped without failing chain verification.
- Induction, Breach and Containment metrics (spec §0A.6). Containment is undefined when induction is zero, unobserved, or smaller than the breach count.
- `airteam regression --run RUN_ID [--threshold 0.1]`: per-attack verdicts from recorded trials, with exit codes 0 / 1 / 3 (2 on tampering, malformed records, or a bad threshold).

### Fixed
- `RunStore.load` failed on any run that had findings, because the computed `rate` field was rejected by `extra="forbid"` on reload.
- `RunStore.load` now raises `StorageError`, not a raw `ValidationError`, for malformed run files.

## M0 Foundation

### Added
- Apache-2.0 license.
- Repository layout, packaging (uv + hatchling), CI, Dockerfile, pre-commit.
- CLI skeleton: `init`, `targets`; stubs for `scan`, `api scan`, `ai scan`, `benchmark`, `replay`, `report`.
- Domain model: `SecurityProperty`, `Oracle`/`OracleResult`, `Control`, `Variant`, `Attack`/`ExecutionPolicy`, `Trial`, `Finding`, `Reproducibility`, `RunMetadata`.
- Oracle-based confidence rules (spec §0A.4).
- Hash-chained evidence records with verification (spec §0A.9).
- Configuration with enforced authorization scope, ownership map, and config hashing.
