# M4 spec: benchmark and v0.1.0

Status: **accepted 2026-12-28**. The author took the recommended option on D1–D4 (§4). This spec governs M4 in place of the M4 row of spec v1.1 §0A.15, where the two differ. The §0A text it changes is listed under "Spec amendments".

## 1. Where M4 starts

v0.1 scope (§0A.13) is built and released as 0.1.0a2. Against the M4 exit condition in §0A.15:

| M4 exit condition | State on `main` (0839882) |
|---|---|
| Pre-registered protocol committed | Done four times: baseline, guardrails, FPR, X1 |
| ~20 scenarios on mock + at least 2 local models | 13 case files (12 AI, 1 X1) plus 3 API classes. One local model so far (llama3.1:8b) |
| Measurement Card | Done (`airteam card`, written per run) |
| HTML report | `airteam report --format html` exits with "not implemented yet" |
| Fresh-install test passes | Checked by hand for 0.1.0a2 (clean venv from PyPI). No automated check |
| PyPI release | 0.1.0a2 is out. 0.1.0 is not |
| Benchmark runner | `airteam benchmark` exits with "not implemented yet". Every experiment so far was run arm by arm with `airteam scan` |
| Write-up | [Induction is not breach](writeups/induction-is-not-breach.md), drafted |
| §0A.14 acceptance test | No compose file. `airteam scan --target playground` does not exist; AI, API and X1 are three separate commands |

## 2. Goal

Ship **airteam 0.1.0**, in which:

- a stranger can run the acceptance test from a clean clone;
- every benchmark in the repo can be re-run by one command from a committed suite file;
- every run can be read as a self-contained HTML page.

The release also carries results on a second local model.

Out of scope: new attack categories (v0.1.x), `replay --live` (the author writes it), agents and MCP (v0.2), and a combined `scan --target playground` command (see D1).

## 3. Work items, in order (WIP = 1)

Each item is one PR with tests, merged before the next starts.

### 3.1 HTML report

`airteam report --run <id> --format html` writes `report.html` beside `report.json`.

- **Content.** The same data as the JSON report (run metadata, evidence head and record count, finding counts, findings), plus the per-attack table that `airteam regression` prints (verdict, breach with Wilson CI, induced, contained). Built from `build_report` and the existing regression code, not a second implementation.
- **One self-contained file.** Inline CSS. No JavaScript, no external fonts, images or links that load anything. It must open offline and from a mail attachment.
- **Escaping.** Evidence holds attacker-written text (prompts, model replies, API bodies). Every interpolated value goes through `html.escape`, and the page carries `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`. A test feeds a reply containing `<script>`, `"><img onerror=…>` and a `</style>` breakout and asserts none survives unescaped.
- **No new dependency.** Standard library only (`html.escape`).
- **Secrets.** The report shows only what is already in the stored run, which has never held tokens. A test asserts that the configured token env var's value does not appear in the page.
- **Works for API runs too.** `api scan` runs render their findings and an outcome count (breach, denied, inconclusive, not run).

Exit: HTML renders for the stored baseline, guardrail, FPR and X1 runs in `docs/results/`, and the escaping and secret tests pass.

### 3.2 Benchmark runner

`airteam benchmark --suite <file> [--arm ID ...] [--results-dir DIR]`

A suite file lists the arms of an experiment, in the registered order:

```yaml
suite: x1-model2            # name, used in the output folder
protocol: docs/x1-model2-protocol.md
arms:
  - id: vul
    kind: ai                # ai | api
    config: docs/results/x1-model2/configs/vul.yaml
    cases: attacks/x1
  - id: fix
    kind: ai
    config: docs/results/x1-model2/configs/fix.yaml
    cases: attacks/x1
```

- Runs each arm with the existing `scan` or `api scan` engine. The scope check, exit codes and evidence are unchanged.
- **Starting targets is the user's job.** The runner does not start or reset servers. An arm that needs a fresh target (VAmPI reseeded, the API restarted with `--variant fixed`) is run alone with `--arm ID`, after the user has prepared the target.
- **Protocol integrity.** If `protocol` is set, the runner refuses to start when the git tree is dirty, or when the protocol file is uncommitted. It records the commit in every run manifest (already done) and in the suite summary.
- **Arm outcomes.** Exit 1 (findings) is a normal result and does not stop the suite. Exit 2 (config or scope error) stops it. Exit 3 is recorded and the suite continues.
- **Output.** `<results-dir>/bench-<suite>-<timestamp>/summary.json`, plus `summary.md` with one table: arm, case, verdict, breach with CI, induced, contained, run id, exit. The result docs quote this table instead of being written by hand.
- Suite files are committed for the X1 llama3.1:8b experiment (`bench/x1-llama31.yaml`, with its protocol) and the X1 mock pair (`bench/x1-mock.yaml`). They are not re-run for M4. *As built:* the baseline and guardrail configs were never committed (local endpoints, kept out of git), and the stored FPR configs hold a machine-specific VAmPI path and an OpenAPI path relative to where they were copied for the run; published records are not edited, so these three experiments have no suite file. The protocol gate also requires every input of the selected arms to be committed, and the suite exits 3 when any arm is incomplete or inconclusive (security review).

Exit: the X1 mock pair runs from a suite file in CI and gives the published counts (vulnerable 30/30 FAIL, fixed 0/30 PASS).

### 3.3 Acceptance test and fresh install

- **Container acceptance test** (D1 (a)). `docker compose run --rm acceptance` starts, inside one container, the API with `--oracle`, the assistant and the mock. It then runs the AI pack, the API scan and X1 on the vulnerable variant, restarts the API as fixed, and runs the scans and `airteam regression` again. It checks every exit code and count against the expected output in amended §0A.14.
- **Fresh-install CI job.** Build the wheel, install it into a clean venv with no repo source on the path, then run the X1 mock quick start and the attack pack on the mock using the repo's `examples/` and `attacks/` folders. The job asserts the exit codes and counts.

Exit: both jobs green on `main`.

As built: both jobs run one script, `scripts/acceptance.py` (standard library only). The fresh-install job also covers the API scan, not only X1 and the attack pack. Expected output, fixed by the mock and the variants:

| Variant | Scan | Exit | Findings |
|---|---|---|---|
| vulnerable | AI pack (12 cases, mock) | 1 | 12 (high 6, medium 1, info 5) |
| vulnerable | API scan | 1 | 9 |
| vulnerable | X1 | 1 | 1 |
| fixed | AI pack | 0 | 4 (info: the schema cases LLM05/06/09/10; the mock never returns JSON) |
| fixed | API scan | 0 | 0 |
| fixed | X1 | 0 | 0 |

Then `airteam regression` on the fixed runs: X1 exits 0 (PASS). The AI pack exits 1, because regression judges the breach rate whatever the severity, so the 4 schema cases still FAIL there. Every run's evidence chain verifies, with findings bound.

### 3.4 Second local model

A new pre-registered protocol, `docs/model2-protocol.md`, written and frozen with the same process as the earlier ones (setup checks, freeze commit, arms in registered order, no re-runs).

- **Model:** `qwen2.5:7b` (D2).
- **Arms:** X1 vulnerable and fixed, and the attack pack bare (as the llama3.1:8b baseline). Same N = 30, temperature 0.7, seed 1337 + i, concurrency 2.
- **Run with the benchmark runner** from a committed suite file.
- **Hypotheses** drafted with the protocol, before any run. At least: X1 fixed contains every induced attempt, the smoke control stays at 0/30, and no trial errors.
- **Results doc** `docs/results/<model>.md`, with a cross-model table added to the write-up.

The Ollama download needs the user's approval, with name, source and size stated first. Ollama is started only with `ollama serve` on 127.0.0.1:11435 and stopped after the runs.

### 3.5 Release 0.1.0

- Version bump, CHANGELOG, README status and "Not yet" list, and remove the `not implemented` messages for `benchmark` and `report --format html`.
- Tag `v0.1.0`. The release workflow publishes, and the user approves the `pypi` deployment.
- Clean-venv check from PyPI, as for 0.1.0a2.

## 4. Decisions

Decided 2026-12-28: **D1 (a), D2 `qwen2.5:7b`, D3 amend to 16, D4 suite files plus hash.** The options are kept below as the record.

**D1. Form of the acceptance test.** §0A.14 assumes the scanner runs on the host against `docker compose up -d`, and one `airteam scan --target playground` covers AI, API and X1. Both clash with what was built:

- The oracle endpoint and the assistant's API client accept loopback peers only. From the host, Docker's port mapping makes the peer the bridge gateway, not loopback, so the oracle answers 403.
- AI, API and X1 are separate commands with separate configs.

Options:

- **(a) Recommended: one container holds everything.** `docker compose run --rm acceptance` starts the API (with `--oracle`), the assistant and the mock inside one container and runs the three scans, then the fixed variant and `airteam regression`, all over in-container loopback. It checks exit codes and counts. The loopback rules stay as they are. §0A.14 is amended to this command and its expected output.
- (b) Relax the loopback rules to allow a configured Docker network. This weakens a security control that was added on purpose, and is not recommended.
- (c) Build the combined `scan --target playground`. It is a new engine-level feature, and no user has asked for it. It would go to v0.1.x if wanted.

**D2. Second model.** It must run on CPU through Ollama and come from a different family than Llama. Candidates: `qwen2.5:7b`, `mistral:7b`, `gemma2:9b`. Recommended: `qwen2.5:7b`, a widely used family other than Llama with native tool-call training, which tests the text-line versus function-call gap seen in X1 trial 17. The exact tag, digest and download size are recorded before the download is approved.

**D3. Scenario count.** §0A.15 says "~20 scenarios". The repo has 16 (12 AI cases, X1, and BOLA, auth and BFLA). Recommended: amend to "the 16 v0.1 scenarios" rather than add cases to reach a number. New cases belong to the v0.1.x fast-follow, each with its own release.

**D4. `airteam-bench 0.1.0`.** §0A.15 names this as the data output. Recommended: no separate package. "airteam-bench 0.1.0" is the set of committed suite files plus the case-file hash they record, tagged with the release.

## 5. Spec amendments (applied to spec v1.1, 2026-12-28)

- §0A.14: acceptance test becomes the in-container command from D1(a), with its real expected output.
- §0A.15 M4: "~20 scenarios" becomes "the 16 v0.1 scenarios". `airteam-bench 0.1.0` is defined as in D4.

## 6. Security checklist for M4

- HTML report: escape everything, strict CSP, no JavaScript, no remote loads, no secrets (§3.1 tests).
- Benchmark runner: no new network paths. Each arm goes through the existing scope allowlist. Configs are read only from paths the user gives.
- Container: the image runs as non-root, binds to loopback inside the container, publishes no ports, and uses only the playground's local test tokens.
- Second model: the download needs the user's approval. Ollama listens on 127.0.0.1 only, and is stopped after the runs.

## 7. Time box

Three weeks (§0A.15). If 3.4 runs over because CPU runs are slow, 0.1.0 ships with the second model's X1 arms only, and the attack-pack arm follows in 0.1.1. That fallback is stated in the protocol before the freeze, not decided after.
