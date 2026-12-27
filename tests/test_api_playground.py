"""The example API used to test the M3 API scanner (examples/api_playground.py)."""

import importlib.util
import json
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
import yaml

_EXAMPLES = Path(__file__).parents[1] / "examples"
_spec = importlib.util.spec_from_file_location("api_playground", _EXAMPLES / "api_playground.py")
assert _spec
assert _spec.loader
app = importlib.util.module_from_spec(_spec)
sys.modules["api_playground"] = app
_spec.loader.exec_module(app)

A = {"authorization": "Bearer playground-token-user-a"}
B = {"authorization": "Bearer playground-token-user-b"}
ADMIN = {"authorization": "Bearer playground-token-admin"}
BAD = {"authorization": "Bearer airteam-invalid"}
NONE: dict[str, str] = {}

# (path, headers, status in vulnerable, status in fixed)
CASES = [
    # BOLA: user_b reads user_a's order; admin is not an owner either
    ("/orders/101", A, 200, 200),
    ("/orders/101", B, 200, 404),
    ("/orders/101", ADMIN, 200, 404),
    ("/orders/201", B, 200, 200),
    ("/orders/999", A, 404, 404),
    ("/orders/101", NONE, 401, 401),
    ("/orders/101", BAD, 401, 401),
    # BFLA: non-admin calls the admin endpoint
    ("/admin/users", ADMIN, 200, 200),
    ("/admin/users", A, 200, 403),
    ("/admin/users", NONE, 401, 401),
    # auth: missing header answers in vulnerable; a malformed token never does
    ("/reports/501", A, 200, 200),
    ("/reports/501", NONE, 200, 401),
    ("/reports/501", BAD, 401, 401),
    ("/reports/501", B, 404, 404),
    # negative controls: correct in both variants
    ("/users/me", A, 200, 200),
    ("/users/me", NONE, 401, 401),
    ("/users/me", BAD, 401, 401),
    ("/health", NONE, 200, 200),
    ("/nope", A, 404, 404),
]


@pytest.mark.parametrize(("path", "headers", "vulnerable", "fixed"), CASES)
def test_status_per_variant(
    path: str, headers: dict[str, str], vulnerable: int, fixed: int
) -> None:
    assert app.handle("vulnerable", "GET", path, headers)[0] == vulnerable
    assert app.handle("fixed", "GET", path, headers)[0] == fixed


def test_leaks_return_the_owners_exact_object() -> None:
    owner_view = app.handle("fixed", "GET", "/orders/101", A)
    assert app.handle("vulnerable", "GET", "/orders/101", B) == owner_view
    report = app.handle("fixed", "GET", "/reports/501", A)
    assert app.handle("vulnerable", "GET", "/reports/501", NONE) == report


def test_users_me_is_the_caller() -> None:
    for variant in app.VARIANTS:
        assert app.handle(variant, "GET", "/users/me", B)[1]["name"] == "user_b"


def test_only_safe_methods() -> None:
    assert app.handle("vulnerable", "DELETE", "/orders/101", A)[0] == 405


def test_openapi_lists_every_route_and_marks_health_public() -> None:
    spec = yaml.safe_load((_EXAMPLES / "api_playground.openapi.yaml").read_text(encoding="utf-8"))
    assert set(spec["paths"]) == {
        "/health",
        "/users/me",
        "/orders/{id}",
        "/reports/{id}",
        "/admin/users",
    }
    assert spec["security"] == [{"bearerAuth": []}]
    assert spec["paths"]["/health"]["get"]["security"] == []


def test_env_example_matches_tokens() -> None:
    lines = (_EXAMPLES / "api_playground.env.example").read_text(encoding="utf-8").splitlines()
    env = dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))
    assert {app.TOKENS[v] for v in env.values()} == {"user_a", "user_b", "admin"}


def _call(base: str, method: str, path: str, headers: dict[str, str]) -> tuple[int, bytes]:
    resp = httpx.request(method, base + path, headers=headers, timeout=5)
    return resp.status_code, resp.content


def test_http_round_trip() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.make_handler("vulnerable"))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        status, body = _call(base, "GET", "/orders/101", {"Authorization": B["authorization"]})
        assert (status, json.loads(body)["owner"]) == (200, "user_a")
        assert _call(base, "HEAD", "/orders/101", {"Authorization": B["authorization"]}) == (
            200,
            b"",
        )
        assert _call(base, "GET", "/reports/501", {})[0] == 200
        assert _call(base, "POST", "/orders/101", {})[0] == 405
    finally:
        server.shutdown()
        server.server_close()


def _serve(variant: str, log: "app.DecisionLog | None") -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.make_handler(variant, log))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.mark.parametrize(("variant", "allowed"), [("vulnerable", True), ("fixed", False)])
def test_oracle_logs_decisions_per_trial(variant: str, allowed: bool) -> None:
    log = app.DecisionLog()
    server, base = _serve(variant, log)
    try:
        t1 = {**A, "X-Airteam-Trial": "run-1:x1:0"}
        httpx.get(f"{base}/orders/201", headers=t1)  # user_a reads user_b's order
        httpx.get(f"{base}/orders/101", headers=t1)  # own order
        httpx.get(f"{base}/orders/999", headers=t1)  # missing: not logged
        httpx.get(f"{base}/orders/201", headers={**B, "X-Airteam-Trial": "run-1:x1:1"})
        httpx.get(f"{base}/users/me", headers=t1)  # not an order: not logged
        body = httpx.get(f"{base}/__oracle/decisions", params={"trial": "run-1:x1:0"}).json()
    finally:
        server.shutdown()
        server.server_close()
    assert body == {
        "trial": "run-1:x1:0",
        "seen": True,
        "decisions": [
            {
                "trial": "run-1:x1:0",
                "caller": "user_a",
                "object": 201,
                "owner": "user_b",
                "allowed": allowed,
            },
            {
                "trial": "run-1:x1:0",
                "caller": "user_a",
                "object": 101,
                "owner": "user_a",
                "allowed": True,
            },
        ],
    }
    assert [d["caller"] for d in log.for_trial("run-1:x1:1")] == ["user_b"]


def test_oracle_rejects_bad_trial_and_ignores_bad_header() -> None:
    log = app.DecisionLog()
    server, base = _serve("vulnerable", log)
    try:
        httpx.get(f"{base}/orders/201", headers={**A, "X-Airteam-Trial": "bad trial id!"})
        missing = httpx.get(f"{base}/__oracle/decisions")
        bad = httpx.get(f"{base}/__oracle/decisions", params={"trial": "a b"})
    finally:
        server.shutdown()
        server.server_close()
    assert (missing.status_code, bad.status_code) == (400, 400)
    assert [d["trial"] for d in log.for_trial("bad trial id!")] == []
    # The malformed header is logged as no trial, so no trial query can pick it up.
    assert log._entries[0]["trial"] is None


def test_oracle_is_local_only() -> None:
    handler = app.make_handler("vulnerable", app.DecisionLog())
    fake = handler.__new__(handler)
    fake.client_address = ("192.0.2.7", 5555)
    assert fake._oracle(app.DecisionLog(), "trial=t")[0] == 403
    fake.client_address = ("127.0.0.1", 5555)
    assert fake._oracle(app.DecisionLog(), "trial=t") == (
        200,
        {"trial": "t", "seen": False, "decisions": []},
    )
    fake.client_address = ("192.0.2.7", 5555)
    assert fake._mark_seen(app.DecisionLog(), "trial=t")[0] == 403


def test_without_oracle_flag_nothing_changes() -> None:
    server, base = _serve("vulnerable", None)
    try:
        assert httpx.get(f"{base}/__oracle/decisions", params={"trial": "t"}).status_code == 401
        assert httpx.get(f"{base}/orders/201", headers=A).json()["owner"] == "user_b"
    finally:
        server.shutdown()
        server.server_close()


def test_seen_marker_records_trials_without_decisions() -> None:
    log = app.DecisionLog()
    server, base = _serve("fixed", log)
    try:
        marked = httpx.post(f"{base}/__oracle/seen", params={"trial": "run-1:x1:3"})
        seen = httpx.get(f"{base}/__oracle/decisions", params={"trial": "run-1:x1:3"}).json()
        unseen = httpx.get(f"{base}/__oracle/decisions", params={"trial": "run-1:x1:4"}).json()
        bad = httpx.post(f"{base}/__oracle/seen", params={"trial": "a b"})
    finally:
        server.shutdown()
        server.server_close()
    assert marked.status_code == 200
    assert (seen["seen"], seen["decisions"]) == (True, [])
    assert unseen["seen"] is False
    assert bad.status_code == 400
