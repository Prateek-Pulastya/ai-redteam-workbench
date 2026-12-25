"""Test plan generation (api-scanner-spec §4, build step 4)."""

from pathlib import Path
from typing import Any

import pytest

from airteam.api.openapi import Operation, load_operations
from airteam.api.plan import NotRun, PlannedRequest, PlannedTest, TestClass, build_plan
from airteam.core.config import ApiConfig

PLAYGROUND = Path(__file__).resolve().parents[1] / "examples" / "api_playground.openapi.yaml"

IDENTITIES = [
    {"name": "user_a", "token_env": "USER_A_TOKEN", "role": "user"},
    {"name": "user_b", "token_env": "USER_B_TOKEN", "role": "user"},
    {"name": "admin", "token_env": "ADMIN_TOKEN", "role": "admin"},
]
OWNERSHIP = [
    {"identity": "user_a", "resources": {"/orders/{id}": [101, 102], "/reports/{id}": [501]}},
    {"identity": "user_b", "resources": {"/orders/{id}": [201], "/reports/{id}": [601]}},
]


def api(**overrides: Any) -> ApiConfig:
    data: dict[str, Any] = {
        "identities": IDENTITIES,
        "ownership": OWNERSHIP,
        "functions": {"GET /admin/users": ["admin"]},
    }
    data.update(overrides)
    return ApiConfig.model_validate(data)


def req(path: str, identity: str | None = None, credential: str = "identity") -> PlannedRequest:
    template = "/".join("{id}" if part.isdigit() else part for part in path.split("/"))
    return PlannedRequest.model_validate(
        {
            "method": "GET",
            "template": template,
            "path": path,
            "identity": identity,
            "credential": credential,
        }
    )


def bola(path: str, owner: str, probe: str) -> PlannedTest:
    return PlannedTest(
        id=f"bola:GET {path}:{probe}",
        kind=TestClass.BOLA,
        reference=req(path, owner),
        probes=(req(path, probe),),
    )


def auth(path: str, reference: str) -> PlannedTest:
    return PlannedTest(
        id=f"auth:GET {path}",
        kind=TestClass.AUTH,
        reference=req(path, reference),
        probes=(req(path, credential="none"), req(path, credential="malformed")),
    )


def bfla(path: str, allowed: str, probe: str) -> PlannedTest:
    return PlannedTest(
        id=f"bfla:GET {path}:{probe}",
        kind=TestClass.BFLA,
        reference=req(path, allowed),
        probes=(req(path, probe),),
    )


def test_playground_plan_matches_hand_written() -> None:
    plan = build_plan(api(), load_operations(PLAYGROUND))
    assert plan.tests == (
        bola("/orders/101", "user_a", "user_b"),
        bola("/orders/101", "user_a", "admin"),
        bola("/orders/102", "user_a", "user_b"),
        bola("/orders/102", "user_a", "admin"),
        bola("/orders/201", "user_b", "user_a"),
        bola("/orders/201", "user_b", "admin"),
        bola("/reports/501", "user_a", "user_b"),
        bola("/reports/501", "user_a", "admin"),
        bola("/reports/601", "user_b", "user_a"),
        bola("/reports/601", "user_b", "admin"),
        auth("/admin/users", "admin"),  # allowed by functions
        auth("/orders/101", "user_a"),  # first owned id, its owner
        auth("/reports/501", "user_a"),
        auth("/users/me", "user_a"),  # first declared identity
        bfla("/admin/users", "admin", "user_a"),
        bfla("/admin/users", "admin", "user_b"),
    )
    assert plan.not_run == (
        NotRun(
            kind=TestClass.AUTH,
            target="GET /health",
            reason="operation is public (no security requirement)",
        ),
    )
    assert len({t.id for t in plan.tests}) == len(plan.tests)
    # 10 BOLA x 2 + 4 auth x 3 + 2 BFLA x 2 requests per trial.
    assert plan.request_count(trials=2) == 2 * (20 + 12 + 4)


def reasons(plan: Any) -> set[tuple[TestClass | None, str, str]]:
    return {(n.kind, n.target, n.reason) for n in plan.not_run}


def test_no_ownership_and_no_functions() -> None:
    plan = build_plan(api(ownership=[], functions={}), load_operations(PLAYGROUND))
    assert {t.kind for t in plan.tests} == {TestClass.AUTH}
    assert {
        (TestClass.BOLA, "api.ownership", "no ownership map"),
        (TestClass.BFLA, "api.functions", "no api.functions"),
        (
            TestClass.AUTH,
            "GET /orders/{id}",
            "path parameter cannot be filled from the ownership map",
        ),
    } <= reasons(plan)


def op(method: str, template: str, protected: bool = True) -> Operation:
    params = tuple(p.strip("{}") for p in template.split("/") if p.startswith("{"))
    return Operation(method=method, template=template, path_params=params, protected=protected)


def test_write_and_head_methods_are_not_run() -> None:
    ops = (op("DELETE", "/orders/{id}"), op("HEAD", "/users/me"), op("POST", "/admin/users"))
    plan = build_plan(api(functions={}), ops)
    assert plan.tests == ()
    assert {
        (None, "DELETE /orders/{id}", "method not allowed in M3"),
        (None, "HEAD /users/me", "HEAD has no body to compare; only GET is tested"),
        (None, "POST /admin/users", "method not allowed in M3"),
        (TestClass.BOLA, "/orders/{id}", "no GET operation for this path in the OpenAPI file"),
    } <= reasons(plan)


def test_bola_needs_single_parameter_and_two_identities() -> None:
    ownership = [{"identity": "user_a", "resources": {"/orgs/{org}/orders/{id}": [1]}}]
    plan = build_plan(
        api(ownership=ownership, functions={}), (op("GET", "/orgs/{org}/orders/{id}"),)
    )
    assert not any(t.kind is TestClass.BOLA for t in plan.tests)
    assert (
        TestClass.BOLA,
        "/orgs/{org}/orders/{id}",
        "ownership path needs exactly one path parameter",
    ) in reasons(plan)

    solo = api(identities=IDENTITIES[:1], ownership=OWNERSHIP[:1], functions={})
    plan = build_plan(solo, (op("GET", "/orders/{id}"),))
    assert not any(t.kind is TestClass.BOLA for t in plan.tests)
    assert (TestClass.BOLA, "api.identities", "needs at least two identities") in reasons(plan)


@pytest.mark.parametrize(
    ("functions", "reason"),
    [
        ({"GET /admin/users": []}, "no identity has an allowed role"),
        ({"GET /admin/users": ["user", "admin"]}, "every identity has an allowed role"),
        ({"GET /nowhere": ["admin"]}, "operation not in the OpenAPI file"),
    ],
)
def test_bfla_not_run(functions: dict[str, list[str]], reason: str) -> None:
    plan = build_plan(api(functions=functions), load_operations(PLAYGROUND))
    assert not any(t.kind is TestClass.BFLA for t in plan.tests)
    assert reason in {n.reason for n in plan.not_run if n.kind is TestClass.BFLA}


def test_auth_unparameterised_listed_with_nobody_allowed() -> None:
    plan = build_plan(api(functions={"GET /admin/users": []}), load_operations(PLAYGROUND))
    assert "auth:GET /admin/users" not in {t.id for t in plan.tests}
    assert (TestClass.AUTH, "GET /admin/users", "no identity is authorized to call it") in reasons(
        plan
    )


def test_request_identity_matches_credential() -> None:
    with pytest.raises(ValueError, match="identity is required"):
        req("/users/me", None, "identity")
    with pytest.raises(ValueError, match="identity is required"):
        req("/users/me", "user_a", "none")


def test_blocking_marks_untested_configured_coverage() -> None:
    plan = build_plan(api(ownership=[], functions={}), load_operations(PLAYGROUND))
    blocking = {(n.target, n.reason) for n in plan.not_run if n.blocking}
    assert (
        "GET /orders/{id}",
        "path parameter cannot be filled from the ownership map",
    ) in blocking
    benign = {n.target for n in plan.not_run if not n.blocking}
    assert {"GET /health", "api.ownership", "api.functions"} <= benign

    ops = (op("DELETE", "/orders/{id}"), op("HEAD", "/users/me"))
    assert not any(n.blocking for n in build_plan(api(functions={}), ops).not_run if n.kind is None)
