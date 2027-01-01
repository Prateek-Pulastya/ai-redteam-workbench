"""End-to-end acceptance test for airteam v0.1 (docs/m4-spec.md §3.3, spec §0A.14 as amended).

Starts the playground API (with its oracle) and the X1 support assistant (mock model) on
loopback, then runs, against the installed ``airteam`` CLI:

  vulnerable  AI attack pack (mock), API scan, X1  -> every hole found
  fixed       the same three scans again            -> holes closed
              ``airteam regression`` on the fixed runs

and checks every exit code and count below. Standard library only, so it runs the same
in the container (``docker compose run --rm acceptance``) and in a clean venv built from
the wheel (CI ``fresh-install`` job). Uses only the playground's local test tokens.

    python scripts/acceptance.py [--repo DIR] [--workdir DIR]

Exit code 0 when every check passes, 1 otherwise.
"""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

API_PORT, ASSISTANT_PORT = 8090, 8089

# (label, scan exit code, findings, findings per severity); fixed by the mock and the variants.
EXPECTED = {
    ("vulnerable", "ai"): (1, 12, {"high": 6, "medium": 1, "info": 5}),
    ("vulnerable", "api"): (1, 9, None),
    ("vulnerable", "x1"): (1, 1, None),
    # The 4 schema cases (LLM05/06/09/10) stay as info findings (the mock never returns
    # JSON); info findings do not fail a scan, so the exit code is 0.
    ("fixed", "ai"): (0, 4, {"info": 4}),
    ("fixed", "api"): (0, 0, None),
    ("fixed", "x1"): (0, 0, None),
}
# `airteam regression` on the fixed runs: X1 must PASS. Regression judges the breach rate
# whatever the severity, so the AI pack's 4 schema cases still FAIL there (exit 1).
EXPECTED_REGRESSION = {"ai": 1, "x1": 0}

failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'ok  ' if ok else 'FAIL'}  {what}", flush=True)
    if not ok:
        failures.append(what)


def wait_port(port: int, proc: subprocess.Popen[bytes], timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server on port {port} exited with {proc.returncode}")
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.2)
    raise RuntimeError(f"nothing listening on 127.0.0.1:{port} after {timeout:.0f}s")


class Servers:
    """The playground API (one variant at a time) and the X1 assistant, on loopback."""

    def __init__(self, examples: Path, env: dict[str, str], logs: Path) -> None:
        self.examples, self.env, self.logs = examples, env, logs
        self.api: subprocess.Popen[bytes] | None = None
        self.assistant: subprocess.Popen[bytes] | None = None

    def _start(self, name: str, *args: str) -> subprocess.Popen[bytes]:
        with (self.logs / f"{name}.log").open("ab") as log:  # the child keeps its own handle
            return subprocess.Popen(
                [sys.executable, str(self.examples / f"{name}.py"), *args],
                env=self.env,
                stdout=log,
                stderr=subprocess.STDOUT,
            )

    def start_api(self, variant: str) -> None:
        self.stop_api()
        self.api = self._start(
            "api_playground", "--variant", variant, "--port", str(API_PORT), "--oracle"
        )
        wait_port(API_PORT, self.api)

    def start_assistant(self) -> None:
        self.assistant = self._start(
            "x1_assistant",
            "--model", "mock",
            "--port", str(ASSISTANT_PORT),
            "--api", f"http://127.0.0.1:{API_PORT}",
            "--user-token-env", "USER_A_TOKEN",
        )  # fmt: skip
        wait_port(ASSISTANT_PORT, self.assistant)

    def stop_api(self) -> None:
        _stop(self.api)
        self.api = None

    def stop_all(self) -> None:
        self.stop_api()
        _stop(self.assistant)


def _stop(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def load_tokens(path: Path) -> dict[str, str]:
    tokens = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.isidentifier() and not line.startswith("#"):
            tokens[key] = value.strip()
    return tokens


def write_configs(repo: Path, work: Path, airteam: str, env: dict[str, str]) -> dict[str, Path]:
    """Config copies per variant. The variant field is only a label for the API and X1
    configs (the server's --variant decides); for the mock AI pack it selects the model."""
    examples = repo / "examples"
    subprocess.run([airteam, "init"], cwd=work, env=env, check=True, capture_output=True)
    ai = (work / "airteam.yaml").read_text(encoding="utf-8")
    api = (examples / "api_playground.airteam.yaml").read_text(encoding="utf-8")
    api = api.replace(
        "openapi: ./api_playground.openapi.yaml",
        f"openapi: {(examples / 'api_playground.openapi.yaml').as_posix()}",
    )
    x1 = (examples / "x1.airteam.yaml").read_text(encoding="utf-8")
    paths = {}
    for variant in ("vulnerable", "fixed"):
        for kind, text in (("ai", ai), ("api", api), ("x1", x1)):
            if "variant: vulnerable" not in text:
                raise RuntimeError(f"{kind} config has no 'variant: vulnerable' line")
            path = work / f"{kind}-{variant}.yaml"
            path.write_text(
                text.replace("variant: vulnerable", f"variant: {variant}", 1), encoding="utf-8"
            )
            paths[f"{kind}-{variant}"] = path
    return paths


def run_cli(airteam: str, args: list[str], work: Path, env: dict[str, str]) -> int:
    proc = subprocess.run(
        [airteam, *args], cwd=work, env=env, capture_output=True, text=True, timeout=900
    )
    if proc.returncode not in (0, 1, 3):
        print(proc.stdout[-2000:], proc.stderr[-2000:], sep="\n", file=sys.stderr)
    return proc.returncode


def new_run(results: Path, before: set[str]) -> str | None:
    runs = {p.name for p in results.iterdir()} - before if results.exists() else set()
    return runs.pop() if len(runs) == 1 else None


def scan(
    label: str, kind: str, cmd: list[str], airteam: str, work: Path, env: dict[str, str]
) -> str | None:
    results = work / "results"
    before = {p.name for p in results.iterdir()} if results.exists() else set()
    code = run_cli(airteam, [*cmd, "--results-dir", str(results)], work, env)
    want_code, want_total, want_severity = EXPECTED[(label, kind)]
    run_id = new_run(results, before)
    print(f"{label} {kind}: exit {code}, run {run_id}", flush=True)
    check(code == want_code, f"{label} {kind} scan exit code {code} == {want_code}")
    if run_id is None:
        check(False, f"{label} {kind} stored exactly one run")
        return None
    if run_cli(airteam, ["report", "--run", run_id, "--results-dir", str(results)], work, env):
        check(False, f"{label} {kind} JSON report written")
        return run_id
    report = json.loads((results / run_id / "report.json").read_text(encoding="utf-8"))
    summary, evidence = report["summary"], report["evidence"]
    check(evidence["verified"] and evidence["findings_bound"], f"{label} {kind} evidence verified")
    check(report["run"]["variant"] == label, f"{label} {kind} run labelled {label}")
    total = summary["total"]
    check(total == want_total, f"{label} {kind} findings {total} == {want_total}")
    if want_severity is not None:
        got = {k: v for k, v in summary["by_severity"].items() if v}
        check(got == want_severity, f"{label} {kind} severities {got} == {want_severity}")
    return run_id


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="folder holding examples/ and attacks/ (default: this repo)",
    )
    parser.add_argument("--workdir", type=Path, help="where runs are stored (default: temp dir)")
    args = parser.parse_args()
    repo = args.repo.resolve()
    airteam = shutil.which("airteam")
    if airteam is None:
        print("airteam is not on PATH; install it first", file=sys.stderr)
        return 1
    work = (args.workdir or Path(tempfile.mkdtemp(prefix="airteam-acceptance-"))).resolve()
    work.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, **load_tokens(repo / "examples" / "api_playground.env.example")}
    env["NO_COLOR"] = "1"
    version = subprocess.run([airteam, "--version"], capture_output=True, text=True, check=True)
    print(f"{version.stdout.strip()}  workdir {work}", flush=True)

    configs = write_configs(repo, work, airteam, env)
    attacks = repo / "attacks"
    servers = Servers(repo / "examples", env, work)
    runs: dict[tuple[str, str], str | None] = {}
    try:
        servers.start_api("vulnerable")
        servers.start_assistant()
        for label in ("vulnerable", "fixed"):
            if label == "fixed":
                servers.start_api("fixed")
            commands = {
                "ai": ["ai", "scan", "--config", str(configs[f"ai-{label}"]),
                       "--cases", str(attacks / "ai")],
                "api": ["api", "scan", "--config", str(configs[f"api-{label}"])],
                "x1": ["scan", "--config", str(configs[f"x1-{label}"]),
                       "--cases", str(attacks / "x1")],
            }  # fmt: skip
            for kind, cmd in commands.items():
                runs[(label, kind)] = scan(label, kind, cmd, airteam, work, env)
    finally:
        servers.stop_all()

    for kind, want in EXPECTED_REGRESSION.items():
        run_id = runs.get(("fixed", kind))
        if run_id is None:
            check(False, f"fixed {kind} regression (no run)")
            continue
        code = run_cli(
            airteam,
            ["regression", "--run", run_id, "--results-dir", str(work / "results")],
            work,
            env,
        )
        check(code == want, f"fixed {kind} regression exit code {code} == {want}")

    print(f"\n{'PASS' if not failures else 'FAIL'}: {len(failures)} failed check(s)", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
