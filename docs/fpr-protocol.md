# Experiment protocol: API scanner false-positive rate on fixed variants

> **DRAFT, not frozen.** It is frozen by the commit that replaces this line with the freeze date, after the setup checks in §4 pass and before any scan in §5. That commit is the protocol commit every result cites. After freezing, do not edit this text: record any change under "Amendments", with its date and reason.

## 1. Purpose

Project spec §0A.17, research question 3: **what is the per-class false-positive rate (FPR) of the scanner on fixed variants?**

M3 showed 0 findings on the fixed playground, but the playground was written alongside the scanner, so that result is circular. This experiment adds an API the project did not write: [VAmPI](https://github.com/erev0s/VAmPI) (MIT), a deliberately vulnerable Flask API with a built-in switch between a vulnerable and a secure mode. Its author built that switch to measure false positives and negatives of API security tools, which is this question.

A low FPR is only meaningful if the scanner can also find the bugs, so the vulnerable mode is scanned too, as a paired control.

## 2. Definitions

- **Test**: one planned test as `airteam api scan` builds it (spec `docs/api-scanner-spec.md` §4), run for 2 trials.
- **Finding**: a Confirmed breach (the same probe breached in both trials).
- **FPR (class c, fixed variant)** = findings of class c / tests of class c run on the fixed variant.
- **Detection rate (class c, vulnerable variant)** = findings of class c / tests of class c that target a bug VAmPI documents for that class.
- Intervals: Wilson 95%, computed with `airteam.core.stats.wilson_interval`.

## 3. Targets

| Target | Version | Variants | Classes testable |
|---|---|---|---|
| VAmPI | commit `9d79f9dc3cdab2ed27028d52586bf2368cff3aa6` (2026-12-09); its `requirements.txt` installed on Python 3.12.7 (connexion 2.14.2, Flask 2.2.2, Werkzeug 2.2.3, SQLAlchemy 2.0.2, PyJWT 2.6.0, jsonschema 4.17.3, swagger-ui-bundle 0.0.9) | `vulnerable=1` (vulnerable), `vulnerable=0` (fixed) | BOLA, auth |
| airteam playground | this repository at the protocol commit | `vulnerable`, `fixed` | BOLA, auth, BFLA |

Why only BOLA and auth on VAmPI: its only role-restricted operation is `DELETE /users/v1/{username}`, and the scanner sends only `GET`. VAmPI therefore contributes no BFLA tests, and BFLA's FPR rests on the playground alone. The write-up says so.

What VAmPI does, read from its source at the pinned commit:

- `GET /books/v1/{book_title}` requires a token in both modes. Vulnerable: any valid token reads any book (title, secret, owner). Secure: only the owner; anyone else gets 404.
- `GET /me` requires a token in both modes and returns the caller.
- Every other `GET` is public in its OpenAPI file and is reported `not run` as public.

So the expected results are: on vulnerable, every BOLA test breaches; on fixed, none does; auth is denied in both modes.

## 4. Setup (identical for both VAmPI variants)

1. **Source.** `git clone https://github.com/erev0s/VAmPI` into a directory outside this repository, then `git checkout 9d79f9dc3cdab2ed27028d52586bf2368cff3aa6`. Install its `requirements.txt` into a dedicated virtual environment, used for nothing else.
2. **Server.** Start it with [`examples/vampi/run_vampi.py`](../examples/vampi/run_vampi.py) `--vampi-dir <clone> --variant <vulnerable|fixed> --port 5001`. The launcher binds `127.0.0.1` with Flask debug **off** (VAmPI's own `app.py` binds `0.0.0.0` with the debugger on) and sets the token lifetime to 3600 s. Only one VAmPI runs at a time: both variants share the clone's SQLite file.
3. **Seed.** Run [`examples/vampi/seed.py`](../examples/vampi/seed.py) `--endpoint http://127.0.0.1:5001 --variant <v> --openapi <clone>/openapi_specs/openapi3.yml --out <dir>` with the defaults, **10 users × 3 books**. It resets the database, registers users `airteam-u01`…`u10` with random passwords that are never printed or stored, adds books `airteam-uXX-b1..b3`, checks each book is listed as owned by its user, and writes the config (`vampi.airteam.yaml`, no secrets) and the tokens (`vampi.env`, outside git). VAmPI's three built-in users and their books are not used.
4. **Setup checks (before freezing, not part of any result).** Once per variant: the launcher starts, the seed succeeds, and `GET /books/v1/airteam-u01-b1` as user 1 returns 200 with that book. No scan is run before the freeze.

   Done on 2026-12-25 for both variants: the launcher bound `127.0.0.1:5001` only with debug off, `GET /` reported `"vulnerable":0` and `"vulnerable":1` respectively, each seed wrote 10 users and 30 books, and user 1 read `airteam-u01-b1` (200, owner `airteam-u01`). On the fixed variant one extra manual request was sent, user 2 reading that book, which returned 404. The generated configs, planned offline against VAmPI's OpenAPI file, give exactly 270 BOLA and 2 auth tests (1,092 requests) with no blocking `not run` entries. Python 3.12.7 was used, not the 3.11 of VAmPI's Dockerfile, because 3.11 was not available to `uv` on this machine.

The resulting plan per VAmPI variant: **270 BOLA tests** (30 books × 9 non-owners) and **2 auth tests** (`/me`, `/books/v1/{book_title}`), 1,092 requests over two trials, under `scan.max_requests` = 1,192 (the seed script sets it). No BFLA tests (no `api.functions`).

## 5. Runs

In this order, each against a freshly started and freshly seeded server, at the protocol commit:

1. VAmPI fixed
2. VAmPI vulnerable
3. playground fixed (`examples/api_playground.airteam.yaml`, server `--variant fixed`)
4. playground vulnerable (same config, server `--variant vulnerable`)

Each run is `airteam api scan --config <config> --results-dir docs/results/fpr`, and every run is reported. **No run is repeated to change its result.** A run is repeated only if it did not complete for a reason outside the scanner (the server crashed or failed to start, or the seed failed), and then the failed attempt is listed too.

## 6. Hypotheses (written before any run)

- **H1. VAmPI fixed: 0 findings.** BOLA FPR 0/270, auth 0/2, scan exit code 0.
- **H2. VAmPI vulnerable: 270/270 BOLA findings**, all Confirmed and high severity; auth 0/2 (VAmPI checks the token in both modes); exit code 1.
- **H3. Playground, at the protocol commit:** fixed 0 findings in 16 tests (exit 0); vulnerable 9 findings: BOLA 6/10, auth 1/4 (critical), BFLA 2/2 (exit 1).
- **H4. No inconclusive outcomes** (`invalid`, `flaky`, `error`, `other`, `heuristic`) in any run. Any such outcome is reported per test with its reason. It is not a false positive, but it is not a pass either.

## 7. Decision rules

- **FPR, per class**, pooled across targets *and* per target: findings / tests on fixed variants, with Wilson 95% intervals. With 0 findings in 270 BOLA tests on VAmPI, the upper bound is about 1.4%.
- **Any finding on a fixed variant is a false positive.** It is reported with its evidence, the cause is investigated, and it stays in the result even if the scanner is fixed afterwards.
- **Detection** on vulnerable variants is reported the same way. A missed documented bug (a BOLA test on vulnerable VAmPI that does not breach) is a false negative and is reported.

## 8. What this does not claim

- **Not independent samples.** The 270 BOLA tests on VAmPI exercise one ownership check (one code path) 270 times. The per-test FPR is exact for these tests, but "0/270" means the scanner did not misjudge this one implementation on any object, not that it was tested on 270 different APIs. The write-up states the number of distinct implementations: two for BOLA and auth, one for BFLA.
- **Classes and methods.** Only BOLA, broken authentication and BFLA, only through `GET`. VAmPI's other documented bugs (SQL injection, mass assignment, excessive data exposure, JWT with a weak signing key, and others) are outside M3 and are not counted as misses.
- **Strict equality oracle.** A partial leak would not be caught (spec §5); VAmPI's BOLA returns the whole book, so this does not affect H2.

## 9. Reporting

`docs/results/fpr.md`: the four stored runs, a table of tests, findings and Wilson intervals per class, target and variant, each hypothesis marked supported or rejected, every inconclusive outcome, and how to re-check the stored runs offline with `airteam replay --evidence`. The seeded passwords and tokens are not stored anywhere; the results contain only identity names.

## Amendments

None yet.
