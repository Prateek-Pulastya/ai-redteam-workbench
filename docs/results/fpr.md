# Results: API scanner false-positive rate on fixed variants

Protocol: [`docs/fpr-protocol.md`](../fpr-protocol.md), frozen at commit `6953e4ad43c9cf4411ec3716c82d0d3a46f989e2` before any scan. All four runs record that commit as the scanner commit. Runs: 2026-12-25, in the protocol's order, each against a freshly started server (VAmPI freshly seeded).

## Summary

On the two fixed variants, the scanner reported **0 false positives in 288 tests**. On the two vulnerable variants it confirmed **every documented bug it can test**: all 270 BOLA tests on VAmPI, and all 9 known holes in the playground. No test ended inconclusive.

The 0/270 on VAmPI comes from one ownership check exercised 270 times, so it shows the scanner did not misjudge that implementation on any object. It is not evidence from 270 different APIs (protocol §8).

## Per class, fixed variants (false-positive rate)

| Class | Target | Findings / tests | FPR | Wilson 95% |
|---|---|---|---|---|
| BOLA | VAmPI | 0 / 270 | 0% | [0.0%, 1.4%] |
| BOLA | playground | 0 / 10 | 0% | [0.0%, 27.8%] |
| **BOLA** | **pooled (2 implementations)** | **0 / 280** | **0%** | **[0.0%, 1.4%]** |
| auth | VAmPI | 0 / 2 | 0% | [0.0%, 65.8%] |
| auth | playground | 0 / 4 | 0% | [0.0%, 49.0%] |
| **auth** | **pooled (2 implementations)** | **0 / 6** | **0%** | **[0.0%, 39.0%]** |
| **BFLA** | **playground only (1 implementation)** | **0 / 2** | **0%** | **[0.0%, 65.8%]** |

Only the BOLA bound is tight. The auth and BFLA intervals are wide because those classes have few tests: VAmPI has 2 protected `GET` operations and no role-restricted `GET`.

## Per class, vulnerable variants (detection)

| Class | Target | Findings / tests | Notes |
|---|---|---|---|
| BOLA | VAmPI | 270 / 270, all Confirmed, high | Wilson 95% [98.6%, 100.0%] |
| auth | VAmPI | 0 / 2 | Expected: VAmPI checks the token in both modes |
| BOLA | playground | 6 / 10 | The 6 order tests; report ownership is enforced when a token is sent |
| auth | playground | 1 / 4, critical | `/reports/{id}` answers a request with no token |
| BFLA | playground | 2 / 2 | Any user lists all users |

## Hypotheses

| | Hypothesis | Result |
|---|---|---|
| H1 | VAmPI fixed: 0 findings, BOLA 0/270, auth 0/2, exit 0 | **Supported**: 272 tests, all `denied`, exit 0 |
| H2 | VAmPI vulnerable: 270/270 BOLA Confirmed and high, auth 0/2, exit 1 | **Supported**: 270 `breach` (Confirmed, high), 2 `denied`, exit 1 |
| H3 | Playground: fixed 0/16 (exit 0); vulnerable 9 findings, BOLA 6/10, auth 1/4 critical, BFLA 2/2 (exit 1) | **Supported**: exactly these counts and exit codes |
| H4 | No inconclusive outcome in any run | **Supported**: every test was `breach` or `denied` |

## Runs

| Run | Target | Variant | Requests | Outcomes | Findings | Exit |
|---|---|---|---|---|---|---|
| `run-20261225T181343Z-3a8ff5` | vampi | fixed | 1,092 | 272 denied | 0 | 0 |
| `run-20261225T181442Z-b9f754` | vampi | vulnerable | 1,092 | 270 breach, 2 denied | 270 BOLA | 1 |
| `run-20261225T181607Z-7c78a7` | api-playground | fixed | 72 | 16 denied | 0 | 0 |
| `run-20261225T181702Z-940111` | api-playground | vulnerable | 72 | 9 breach, 7 denied | 6 BOLA, 1 auth, 2 BFLA | 1 |

VAmPI's OpenAPI file hash in both VAmPI manifests is `openapi-sha256:835fcfc6…`; the playground's is `openapi-sha256:97b93cb5…`. No run was repeated and no run failed.

## Deviations and notes

- **Python 3.12.7** ran VAmPI, not the 3.11 of its Dockerfile. This was recorded in the protocol before the freeze, with the installed versions of every dependency.
- **One pre-freeze manual request**: during the setup checks on the fixed variant, user 2 read user 1's book once (404). It is recorded in the protocol and is not part of any result.
- **Playground variant label**: the playground runs used copies of `examples/api_playground.airteam.yaml` with only the `openapi` path adjusted and, for the fixed run, `variant: fixed`, as the README instructs. The label does not change scanner behaviour; it makes the manifests name the right variant. The configs used are in [`fpr/configs/`](fpr/configs/). They hold no secrets; the VAmPI ones point at the OpenAPI file of the local VAmPI checkout.
- **Secrets**: the seeded passwords were never stored. The 23 tokens used (20 VAmPI, 3 playground) were checked against every stored file: none appears.

## Verify offline

```bash
uv run airteam replay run-20261225T181442Z-b9f754 --evidence --results-dir docs/results/fpr
```

`replay` verifies each run's hash chain before showing it. All four runs load and replay with exit code 0. Each run's first record (`api_plan`) lists every planned test and every `not run` operation with its reason.
