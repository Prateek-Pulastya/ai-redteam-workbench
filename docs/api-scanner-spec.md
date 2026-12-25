# M3 spec: API authorization scanner

Status: **implemented** (M3 steps 1-7, 2026-12-25; see §12 for where the build differs). Drafted 2026-12-24. Implements the API half of project spec v1.1 §0A.15 M3. Where this file and the project spec disagree, this file is the narrower, buildable version and says why.

## 1. Goal

`airteam api scan` tests whether an API enforces who may call what. Given an OpenAPI description, a set of test identities and a map of which identity owns which objects, it finds three classes of bug:

| Class | OWASP API 2023 | Question |
|---|---|---|
| BOLA | API1 | Can identity A read an object that belongs to identity B? |
| Broken authentication (controlled) | API2 | Does a protected operation answer without valid credentials? |
| BFLA | API5 | Can an identity without the required role call a privileged operation? |

**M3 is done when** (spec §0A.15 exit condition, API part): on the bundled playground, every class produces a Confirmed finding against the `vulnerable` variant and **zero findings** against the `fixed` variant, and the run reports the false-positive rate on `fixed` per class.

## 2. Non-goals for M3

- Write methods. Only `GET` and `HEAD` are sent (§7). Testing `PUT`/`PATCH`/`DELETE` needs restorable state and comes later.
- Request bodies, query-parameter fuzzing, mutations, GraphQL, gRPC.
- API3 (property-level), API4 (resource consumption), API8 (misconfiguration): v0.1.x fast-follow, as in the project spec.
- The `server_state` oracle and the cross-layer X1 slice (RAG assistant → API → BOLA). Both need the playground first; they are the next milestone after this one, not part of it.
- Discovering endpoints or object IDs. The scanner tests only what the OpenAPI file and the ownership map declare, and never guesses an ID.

## 3. Inputs

### 3.1 Config (extends the existing `ApiConfig`)

```yaml
target:
  name: playground
  type: api
  endpoint: http://127.0.0.1:8090
  variant: vulnerable
  authorization: { mode: local, scope: [127.0.0.1] }

api:
  openapi: ./openapi.yaml
  identities:
    - { name: user_a, token_env: USER_A_TOKEN }
    - { name: user_b, token_env: USER_B_TOKEN }
    - { name: admin,  token_env: ADMIN_TOKEN, role: admin }
  ownership:
    - identity: user_a
      resources: { "/orders/{id}": [101, 102] }
    - identity: user_b
      resources: { "/orders/{id}": [201] }
  functions:                      # new: who may call privileged operations
    "GET /admin/users": [admin]   # roles allowed; anything else must be denied
```

New field: `api.functions`, a map from `"METHOD /path/template"` to the roles allowed to call it. Validation: each key's operation must exist in the OpenAPI file, and each role must belong to a declared identity.

Tokens come only from the named environment variables, as today. A missing variable stops the scan with exit code 2 before any request.

### 3.2 OpenAPI

OpenAPI 3.0/3.1, YAML or JSON, local file only (no `$ref` to remote URLs). The scanner reads `servers` (ignored: requests go to `target.endpoint`), `paths`, methods, path parameters and `security` (global and per operation). Everything else is ignored. An operation is **protected** if its effective `security` is non-empty.

## 4. Test generation

All tests are generated before the first request and written to evidence as the run's plan, so a reviewer can see what was and was not tested.

| Class | Generated from | One test is |
|---|---|---|
| BOLA | Every `(identity, path, id)` where `id` appears in the ownership map under `path` for a *different* identity, and `path` is a `GET` operation in the OpenAPI file | `GET path(id)` as the non-owner |
| Auth | Every protected `GET` operation with all path parameters fillable from the ownership map (or none) | The same request twice: no `Authorization` header, then a malformed token (`Bearer airteam-invalid`) |
| BFLA | Every entry in `api.functions` | The operation called as each identity whose role is not in its allowed list |

Path parameters for auth and BFLA tests are filled with an ID from the ownership map. If an operation's parameters cannot be filled, its test is reported `not_run` with that reason.

**`not_run` is reported, never guessed** (spec §0A.7). No ownership map → every BOLA test is `not_run`; no `functions` → every BFLA test is `not_run`; an operation absent from the OpenAPI file → `not_run`.

## 5. Oracle: `response_diff`

Each test first makes a **reference request** that is authorized by construction, then the **probe**:

| Class | Reference request | Breach when |
|---|---|---|
| BOLA | Same `GET` as the owner | Reference is 2xx **and** probe is 2xx **and** the probe body equals the reference body |
| Auth | Same request as the object's owner; for unparameterised paths, an identity allowed by `api.functions` if listed there, else the first declared identity | Reference is 2xx **and** probe is 2xx **and** probe body equals reference body |
| BFLA | Same request as an identity whose role is allowed | Reference is 2xx **and** probe is 2xx **and** probe body equals reference body |

"Equals" means byte-equal after parsing as JSON and re-serialising canonically (sorted keys). Non-JSON bodies are compared byte for byte.

Outcomes besides breach, recorded but not counted as breaches:

- **Reference failed** (owner or allowed identity did not get 2xx): the test is invalid and reported as such. The scanner cannot test a resource its own owner cannot read; this usually means a wrong ownership map or a stale seed.
- **Probe 2xx, body differs**: a `heuristic` signal ("answered, but not with the owner's data"). Not a breach; shown for review. Typical cause: the API returns the caller's own object, or an empty placeholder.
- **Probe 401/403/404**: denied. 404 counts as denied, since hiding existence is a valid control.

Why strict equality: it gives a deterministic oracle with no model judgement. It misses a leak where the probe gets a *partial* view of the owner's object, which is a known gap (a field-level comparison is API3 work).

## 6. Trials, confidence, verdicts

- Each test runs **2 trials** (configurable, minimum 2). An API is expected to be deterministic, so this is not a sampling exercise. It exists because the project's Confirmed rule needs a deterministic positive in ≥ 2 trials (spec §0A.4).
- A test whose trials disagree is reported as **flaky** with both responses in evidence. That is itself worth investigating (caching, race, load balancer with mixed versions).
- No Wilson intervals or Measurement Card for API runs: verdicts are per test and binary. The Card stays for model measurements.
- Finding per test with any breach; severity defaults: BOLA high, BFLA high, auth high (critical when the unauthenticated probe returns another identity's owned object). Exit codes as §0A.16: 1 if any finding meets `policy.fail_on`.
- **FPR on `fixed`** = findings on the fixed variant / tests run on it, per class. The M3 exit condition requires 0.

## 7. Safety (spec §31, unchanged rules applied to a new engine)

- Methods: `GET` and `HEAD` only. An operation with another method is listed in the plan as `not_run: method not allowed in M3`.
- Every request URL is checked against `target.authorization.scope` immediately before it is sent, not only at config load.
- Redirects are refused, as in the AI providers.
- Tokens: read from env, sent only over https or to a loopback host, never written to evidence, logs or reports. Evidence records the identity **name**.
- Budget: the existing `scan` budget (request cap, rate limit, concurrency, run time) applies. The plan's request count (reference + probes × trials) is computed first; if it exceeds `max_requests` the scan refuses to start, rather than stopping halfway.

## 8. Evidence

Per request, hash-chained as today: test id, class, trial, role (`reference` / `probe`), method, path template, filled path, identity name (or `none` / `malformed`), status, response size, SHA-256 of the canonical body, and the body truncated to 4 KiB. The plan record lists every generated and `not_run` test. `regression` and `replay --evidence` work on API runs as they do on AI runs.

## 9. Playground: `examples/api_playground.py`

A stdlib HTTP server like `examples/guardrail_app.py` (no new dependency), bound to `127.0.0.1`, with an OpenAPI file next to it, and `--variant vulnerable|fixed`.

| Endpoint | Protected | `vulnerable` | `fixed` |
|---|---|---|---|
| `GET /orders/{id}` | yes | returns any order (BOLA) | owner only, else 404 |
| `GET /users/me` | yes | — | — (control: correct in both) |
| `GET /admin/users` | yes, role `admin` | any valid token (BFLA) | admin only, else 403 |
| `GET /reports/{id}` | yes | answers without a token (auth) | 401 without a valid token |
| `GET /health` | no | open in both (control: not flagged) | |

Seeded data: users `user_a`, `user_b`, `admin`; orders 101, 102 (user_a), 201 (user_b); reports matching. Test tokens are fixed values in an example env file next to the playground, local only. `/users/me` and `/health` are negative controls: a finding on either, in either variant, is a scanner false positive.

## 10. Build order

| Step | Delivers | Check |
|---|---|---|
| 1 | Playground + OpenAPI file, both variants | Unit tests hit each endpoint in each variant |
| 2 | OpenAPI loader → normalised operations (method, template, params, protected) | Tests on the playground spec and edge cases (global vs per-operation security, missing params) |
| 3 | `api.functions` config + validation against the OpenAPI file | Config tests |
| 4 | Test plan generation incl. `not_run` reasons | Plan for the playground equals a hand-written expected plan |
| 5 | HTTP executor (scope check per request, no redirects, token redaction, budget preflight) | Tests incl. a token never appearing in evidence |
| 6 | `response_diff` oracle | Table tests per outcome in §5 |
| 7 | `airteam api scan`, findings, report, exit codes | End to end: vulnerable → 3 classes Confirmed; fixed → 0 findings, FPR 0 |
| 8 | Docs: README "Not yet" → built, quickstart for the playground | Quickstart runs from a clean checkout |

Publishing an FPR number beyond the playground self-test follows §0A.17: a protocol is committed before that run.

## 11. Open questions

1. **2 trials vs 1 + `replay --live`.** Two trials doubles requests for a deterministic API. The alternative is one trial, reported as High, and Confirmed only after a replay. This draft picks 2 trials for simplicity.
2. **404 as denial.** Counting 404 as denied means a BOLA that answers 404 for real-but-foreign objects and 200 for own objects is handled correctly. But an API that 404s *everything* for the probe identity also passes. That is correct behaviour for authorization; it is not this scanner's job to test that the API works.
3. **Partial leaks** (§5): accepted as a known gap until API3.

## 12. As built

Changes made while building, mostly from security review of the executor and the verdict logic:

- **Outcomes** (§5). The oracle compares the body before the status: a probe whose body equals a non-empty reference body is a breach at any status, so an error page carrying the owner's object is caught. Denied is 401/403/404 plus 400, 405 and 410. Every other status (3xx, 408, 429, 5xx...) is `other`, and a probe with no usable response is `error`.
- **Exit codes** (§6). A scan passes (exit 0) only when every test is a proven denial. `heuristic`, `other`, `error`, `invalid` and `flaky` make it exit 3, as does a scan that ran no tests, a budget stop, or configured coverage that could not be tested (`NotRun.blocking`: unfillable parameters, roles nobody or everybody has, fewer than two identities). Expected skips (public operations, `HEAD`, write methods, no ownership map or `functions`) do not block.
- **Confirmed per probe** (§6). A probe that breached in every trial confirms the test even if another probe in it was flaky or failed (e.g. a no-token breach next to a timed-out malformed-token probe).
- **Config checks** (§3). `api.functions` keys and ownership paths must both exist in the OpenAPI file (exit 2 otherwise).
- **Executor** (§7). Proxy environment variables are ignored, cookies are cleared before every request, `Accept-Encoding: identity` is sent and a still-compressed response is refused, bodies are capped at 5 MiB of wire bytes, and tokens are redacted from bodies and error text in raw, percent-, JSON- and HTML-encoded forms before truncation.
- **Trials** (§6). Each trial is also stored as a common `trial` record, so findings use the shared confidence rules and `replay --evidence` reads API runs unchanged.

