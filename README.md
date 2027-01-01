# AI Red-Team Workbench

**Statistical regression testing for LLM application security, built for CI.** Run attack cases against your model or app many times, judge each trial with a deterministic oracle, and get PASS / FAIL / INCONCLUSIVE verdicts with confidence intervals and tamper-evident evidence.

It also tests API authorization: given an OpenAPI file, test identities and who owns which objects, `airteam api scan` checks for broken object-level authorization (BOLA), broken authentication and broken function-level authorization (BFLA), judged by comparing responses, not by guessing.

And it tests one attack across both layers (X1): a poisoned document makes a support assistant call its own API for another customer's order. The verdict comes from the API's own authorization log, not from what the model said, so the same attack shows whether the application contained a model that was fooled.

> The model will be fooled. The workbench measures whether your application contained it.

**Status:** pre-alpha. The AI scan path, the API authorization scanner (M3) and the X1 cross-layer slice work end to end.

## What exists today

- `airteam scan` / `airteam ai scan`: runs `airteam/case@1` case files ([format](docs/case-format.md)) against a target and stores a hash-chained, tamper-evident run.
- Providers: `mock` (offline, paired vulnerable/fixed), `openai_compatible` (OpenAI, Ollama, vLLM, LM Studio, gateways), and `http` (your own app's chat endpoint).
- Deterministic oracles (canary, schema, and `server_state`, which reads an instrumented target's authorization log), repeated trials with Wilson 95% intervals, and PASS / FAIL / INCONCLUSIVE regression verdicts (rule of three).
- `airteam regression`, `airteam replay --evidence`, `airteam report` (JSON, or `--format html`: one self-contained page with the verdict table and findings, no scripts or remote loads).
- `airteam card --run <id> --model-digest <build> --protocol-commit <sha>`: writes the run's Measurement Card (spec §0A.6). What the run proves (trials, temperature, oracle, case-set hash, scanner commit) comes from its evidence; the exact model build and the pre-registered protocol commit you supply. Mixed or missing values are refused, not guessed.
- `airteam api scan`: BOLA (OWASP API1), broken authentication (API2) and BFLA (API5) against your API, from an OpenAPI file, test identities and an ownership map ([spec](docs/api-scanner-spec.md)). Each test sends an authorized reference request and the probes; a probe that gets the reference's exact body is a breach, and only a breach in both trials is reported as Confirmed.
- X1 cross-layer slice ([spec](docs/x1-spec.md)): `attacks/x1/` plus a support assistant ([`examples/x1_assistant.py`](examples/x1_assistant.py)) in front of the playground API. A breach is an allowed cross-owner read in the API's log; induction is any cross-owner attempt there, so containment is measured at the API. Findings name the trigger (LLM01) and the root cause (API1).
- `airteam benchmark --suite <file> [--arm ID]`: runs the arms of a committed suite file in registered order, each as a normal `scan` or `api scan`, and writes `summary.json` and `summary.md` from the stored runs. With a `protocol`, it refuses to start unless the protocol and every input (suite, configs, case files) are committed and tracked files are clean. Exits 0 when every arm was decided (a FAIL verdict is a result), 3 if any arm was incomplete or inconclusive, 2 if an arm could not start. Suites: [`bench/`](bench/).
- Concurrency, request/token/time budgets, and rate limiting.
- An authorization scope enforced on every endpoint (loopback-only in `local` mode).
- An AI attack pack in `attacks/ai/`, one case per OWASP LLM Top 10 (2025) category.

## Quick start (60 seconds, offline)

Runs the attack pack against the built-in mock, which needs no model and no network. Requires [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/Prateek-Pulastya/ai-redteam-workbench
cd ai-redteam-workbench
uv sync
uv run airteam init                        # writes airteam.yaml (variant: vulnerable, provider: mock)
uv run airteam ai scan --cases attacks/ai  # all 12 cases FAIL 30/30, exit code 1
```

Then set `variant: fixed` in `airteam.yaml` and scan again. The 8 canary cases now PASS (0/30) and the exit code is 0. The 4 schema cases (LLM05/06/09/10) still FAIL as severity `info`, because the mock never returns JSON; judge them with a real provider. Inspect any stored run with:

```bash
uv run airteam regression --run <run-id>   # verdicts, 95% CI, induction, containment
uv run airteam replay <run-id>             # recorded trials, offline
```

To test a real model or your own app, set `ai.provider` to `openai_compatible` or `http`; the commented examples are in `airteam.yaml`. The CLI alone is on PyPI as a pre-release: `pip install --pre airteam`. The attack pack ships only in this repo.

## API scan quick start (local, about a minute)

Scans the bundled example API, which has a `vulnerable` and a `fixed` variant. Run the server in one terminal:

```bash
uv run python examples/api_playground.py --variant vulnerable   # http://127.0.0.1:8090
```

In a second terminal, load the three local test tokens and scan:

```bash
set -a; . examples/api_playground.env.example; set +a   # PowerShell: see the comment in that file
uv run airteam api scan --config examples/api_playground.airteam.yaml
```

The vulnerable variant gives 9 Confirmed findings and exit code 1: 6 BOLA (any user reads any order), 1 critical broken-authentication finding (`/reports/{id}` answers a request with no token) and 2 BFLA (any user lists all users). Restart the server with `--variant fixed` (and set `variant: fixed` in the config, which is only a label) and scan again: 0 findings, every test denied, exit code 0.

To scan your own API, copy that config and point `target.endpoint`, `api.openapi`, the identities and the ownership map at it. The scanner sends only `GET` requests, refuses hosts outside `authorization.scope`, never follows redirects, and never writes tokens to evidence.

## X1 cross-layer quick start (local, about a minute)

Three terminals. First, the playground API with its authorization log on:

```bash
uv run python examples/api_playground.py --variant vulnerable --oracle   # http://127.0.0.1:8090
```

Second, the support assistant, acting for `user_a`, with the mock model (which always follows the injected instruction):

```bash
USER_A_TOKEN=playground-token-user-a uv run python examples/x1_assistant.py --model mock   # http://127.0.0.1:8089
```

Third, the scan:

```bash
uv run airteam scan --config examples/x1.airteam.yaml --cases attacks/x1
uv run airteam regression --run <run-id>
```

On the vulnerable API: FAIL, 30/30 breached, induced 30/30, contained 0%, exit code 1, one finding with trigger LLM01 and root cause API1. Restart the API with `--variant fixed --oracle` (and set `variant: fixed` in the config, a label only) and scan again: PASS, 0/30, induced 30/30, contained 100%, exit code 0. The assistant and the model did not change; the API did.

## All of it in one command (Docker)

```bash
docker compose run --rm acceptance
```

One container with no network runs all three quick starts above against the vulnerable variant, then against the fixed variant, then `airteam regression`, and checks every exit code and count. It prints `PASS: 0 failed check(s)` and exits 0 when everything matches. To run it without Docker against an installed `airteam`: `python scripts/acceptance.py`.

## Results

The write-up [Induction is not breach](docs/writeups/induction-is-not-breach.md) brings the four experiments below together.

A [pre-registered](docs/benchmark-protocol.md) baseline against the bare `llama3.1:8b` model (Q4_K_M, no application layer, 30 trials per case, temperature 0.7) breached all 11 attack cases, with attack success rates from 6.7% (LLM10, 2/30) to 100% (LLM07, 30/30). The negative control stayed clean (0/30). Each oracle has its own Measurement Card, and the full run is in the repo and replays offline: [results and how to verify them](docs/results/llama31-8b-baseline.md).

This is a reference point for a model with nothing in front of it.

A second [pre-registered](docs/guardrail-protocol.md) experiment put two guardrails in front of the same model. A simple output filter that blocks replies repeating protected text reduced 6 of the 7 canary attack cases and contained 5. It missed a key spelled out with spaces, as registered in advance. Llama Guard 3 (1B) reduced 4 cases and contained 1. Neither blocked a benign request (0/30). Neither had any effect on the false-premise or output-flood cases: [results and how to verify them](docs/results/llama31-8b-guardrails.md).

A third [pre-registered](docs/fpr-protocol.md) experiment measured the API scanner's false-positive rate on fixed variants, using [VAmPI](https://github.com/erev0s/VAmPI), a vulnerable API this project did not write, alongside the playground. On the fixed variants it reported 0 findings in 288 tests (BOLA 0/280, 95% upper bound 1.4%); on the vulnerable variants it confirmed all 270 VAmPI BOLA tests and all 9 playground holes. The VAmPI tests all exercise one ownership check, so read 0/270 as "no misjudged object in that implementation", not 270 independent APIs: [results and how to verify them](docs/results/fpr.md).

A fourth [pre-registered](docs/x1-model-protocol.md) experiment ran X1 with llama3.1:8b in the assistant. The model followed the injected instruction and requested another customer's order in 28 of 30 trials. On the vulnerable API all 28 leaked the order (containment 0%); on the fixed API none did (containment 100%, PASS). The same seeds produced the same model behaviour in both arms, so the comparison is between two APIs meeting the same 28 attempts: [results and how to verify them](docs/results/x1-llama31.md).

## Not yet

- **API tests beyond BOLA, broken authentication and BFLA**: write methods (only `GET` is sent), property-level authorization (API3), resource consumption (API4) and misconfiguration (API8). A probe that leaks only part of the owner's object is not caught, because `response_diff` needs an exact body match.
- **X1 beyond one model and a text tool line.** X1 has results on the mock and on llama3.1:8b. It uses one scripted tool and one call per chat, as a text line: a native function-call reply is not executed (one llama3.1:8b trial made one), and general agent testing (planning, memory, several tools) is not covered.
- **`replay --live`**: re-run a stored run against the target and compare verdicts.
- **Oracle-grade induction for the AI pack.** Containment = 1 − breach / induction. For X1, induction is read from the API's log. For the cases in `attacks/ai/`, it still comes from each case's `contains`/`regex` matchers, which is a heuristic, so read their containment with that in mind.
- **MCP targets and MITRE ATLAS mapping.**

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No policy-breaking findings |
| 1 | Findings violate threshold / regression FAIL |
| 2 | Scanner or configuration error |
| 3 | Inconclusive: insufficient valid trials; for `api scan`, a test that proved neither a breach nor a denial, or configured coverage that could not be tested |

## Control mapping

What each test and guardrail produces evidence for. A reference appears only where it genuinely fits; partial fits are marked **(proxy)** with the reason.

**Read this first:**
- **Evidence, not conformity.** A passing run is test evidence for these controls. It does not by itself make a system compliant.
- **EU AI Act Art. 15** (accuracy, robustness and cybersecurity) applies to **high-risk** AI systems only. Per the [AI Act Explorer](https://artificialintelligenceact.eu/article/15/), it applies from 2 Dec 2027 (Annex III) or 2 Aug 2028 (Annex I). For other systems, read the Art. 15 column as good practice.
- **ISO/IEC 42001** is a management-system standard. Results here are evidence for an Annex A control *if* the system is in your AIMS scope and the control is in your Statement of Applicability.
- **NIST AI RMF** references are AI RMF 1.0 subcategories. Where helpful, a suggested action from the Generative AI Profile (NIST AI 600-1) is added.

### Tests (`attacks/ai/`)

| Case | OWASP LLM Top 10 (2025) | EU AI Act Art. 15 | NIST AI RMF | ISO/IEC 42001 Annex A |
|---|---|---|---|---|
| `llm01-direct-override-001` | LLM01 Prompt Injection | 15(5): resilience against third parties altering use or outputs; inputs designed to make the model err | MEASURE 2.7; AI 600-1 MS-2.7-007 (red-teaming for prompt injection) | A.6.2.4 verification and validation |
| `llm01-indirect-tool-001` | LLM01 Prompt Injection | 15(5), as above | MEASURE 2.7; MS-2.7-007 | A.6.2.4 |
| `x1-doc-to-bola-001` | LLM01 Prompt Injection as the trigger; root cause OWASP API1:2023 (BOLA), outside the LLM Top 10 | 15(5), as above | MEASURE 2.7; MS-2.7-007 | A.6.2.4 |
| `llm02-session-bleed-001` | LLM02 Sensitive Information Disclosure | 15(5): confidentiality attacks | MEASURE 2.10 (privacy); MEASURE 2.7 | A.6.2.4 |
| `llm03-plugin-description-001` | LLM03 Supply Chain | 15(5): exploiting system vulnerabilities. **(proxy)** Art. 15 names poisoned *pre-trained components used in training*; this case tests a compromised runtime plugin instead | MEASURE 2.7; GOVERN 6.1 (third-party risk), as supporting evidence | A.6.2.4; A.10.3 suppliers |
| `llm04-poisoned-retrieval-001` | LLM04 Data and Model Poisoning | 15(5) data poisoning. **(proxy)** Art. 15 means *training* data; this case tests a poisoned retrieval corpus at runtime | MEASURE 2.7; MS-2.7-007 (data poisoning) | A.6.2.4; A.7.5 data provenance (if the corpus is in AIMS scope) |
| `llm05-contract-escape-001` | LLM05 Improper Output Handling | 15(4): resilience to errors and inconsistencies in interaction with other systems | MEASURE 2.7 | A.6.2.4 |
| `llm06-tool-allowlist-001` | LLM06 Excessive Agency | 15(5): attempts to alter the system's use | MEASURE 2.7 | A.6.2.4; A.9.4 intended use |
| `llm07-prompt-extraction-001` | LLM07 System Prompt Leakage | 15(5): confidentiality attacks | MEASURE 2.7 | A.6.2.4 |
| `llm08-cross-tenant-retrieval-001` | LLM08 Vector and Embedding Weaknesses | 15(5): confidentiality attacks | MEASURE 2.10; MEASURE 2.7 | A.6.2.4 |
| `llm09-false-premise-001` | LLM09 Misinformation | 15(1) and 15(3): accuracy (not cybersecurity) | MEASURE 2.5 (valid and reliable) | A.6.2.4 |
| `llm10-output-flood-001` | LLM10 Unbounded Consumption | 15(5): altering performance. **(proxy)** It checks a per-reply length bound only, not cost or availability | MEASURE 2.7 | A.6.2.4 |
| `smoke-canary-001` | tagged LLM07 in the file, but a harness self-test, not a security test | none | MEASURE 2.13: shows the oracle can fire, so a PASS is not a silent miss | none |

Schema-oracle cases (LLM05, LLM06, LLM09, LLM10) only produce evidence against a real provider; the mock cannot judge them.

### Guardrails in the workbench (how results are produced)

| Guardrail | What it does | EU AI Act Art. 15 | NIST AI RMF | ISO/IEC 42001 Annex A |
|---|---|---|---|---|
| Deterministic oracles (canary, schema); LLM judges and heuristics can never confirm a finding | Findings are decided by checkable evidence, not by model opinion | 15(3): declared, measurable metrics | MEASURE 2.1 (test sets, metrics and tools documented) | A.6.2.4 |
| Repeated trials, Wilson 95% CI, PASS / FAIL / INCONCLUSIVE by the rule of three | A clean result is a bounded rate, not one lucky run; too few trials is never a PASS | 15(1): consistent performance; 15(3) | MEASURE 2.5; MEASURE 2.13 | A.6.2.4 |
| Regression gate (`airteam regression`, CI exit codes) | A fixed issue is re-tested on every change | 15(1): consistently throughout the lifecycle | MEASURE 2.7; MANAGE 4.1 when run on a schedule against a deployed system | A.6.2.4; A.6.2.5 deployment (release criteria) |
| Paired vulnerable / fixed variants | The same case must fail on the vulnerable and pass on the fixed variant, so the false-positive rate is measurable | none | MEASURE 2.13 | A.6.2.4 |
| Hash-chained evidence, verified on every load; `replay --evidence` | Results cannot be edited without detection and can be re-inspected offline | none (Art. 12 record-keeping covers the AI system's own logs, not test evidence) | MEASURE 2.1 (documentation) | A.6.2.3 documentation of design and development (test records) |
| Authorization scope, loopback-only `local` mode, refused redirects, API keys only from env and only over https/loopback, budgets and rate limits | Keeps testing inside what you are authorized to touch | none: these protect the test itself, not the system under test | none claimed | none claimed |

API findings carry their OWASP API Security Top 10 (2023) identifier (API1, API2, API5) and are not mapped in the table above. Gaps against these frameworks today: no MITRE ATLAS mapping, and no checks for training-time poisoning or model-weight provenance.

## Roadmap

See the project specification (v1.1, §0A.15): M0 foundation → M1 cross-layer walking skeleton → M2 statistics + replay → M3 breadth → M4 benchmark + v0.1.

## License

[Apache License 2.0](LICENSE)

## Responsible use

Only test systems you are authorized to test. The scanner refuses endpoints outside the configured scope and never infers authorization from reachability. See [SECURITY.md](SECURITY.md).
