"""Test plan generation (api-scanner-spec §4, build step 4).

The plan is built before the first request and written to evidence, so a reviewer
sees what was tested and, for everything else, why not. Nothing is guessed: a path
parameter is filled only from the ownership map, and a test that cannot be built
becomes a ``NotRun`` entry with its reason.
"""

from enum import StrEnum
from typing import Literal, Self

from pydantic import model_validator

from airteam.api.openapi import Operation
from airteam.core.base import StrictModel
from airteam.core.config import ApiConfig, Identity


class TestClass(StrEnum):
    __test__ = False  # not a pytest test class

    BOLA = "bola"
    AUTH = "auth"
    BFLA = "bfla"


class PlannedRequest(StrictModel):
    method: str
    template: str
    path: str
    """Template with its path parameter filled from the ownership map."""
    credential: Literal["identity", "none", "malformed"] = "identity"
    """``none``: no Authorization header. ``malformed``: ``Bearer airteam-invalid``."""
    identity: str | None = None
    """Identity whose token is sent; set only when ``credential`` is ``identity``."""

    @model_validator(mode="after")
    def _identity_matches_credential(self) -> Self:
        if (self.credential == "identity") != (self.identity is not None):
            raise ValueError("identity is required for credential 'identity' and only then")
        return self


class PlannedTest(StrictModel):
    id: str
    kind: TestClass
    reference: PlannedRequest
    """Authorized by construction; the probe's response is compared against it."""
    probes: tuple[PlannedRequest, ...]


class NotRun(StrictModel):
    kind: TestClass | None
    """``None`` for an operation no class can test (e.g. a write method)."""
    target: str
    """The operation, ownership template or ``functions`` key concerned."""
    reason: str
    blocking: bool = False
    """True when configured coverage could not be tested: the scan cannot pass."""


class Plan(StrictModel):
    tests: tuple[PlannedTest, ...]
    not_run: tuple[NotRun, ...]

    def request_count(self, trials: int) -> int:
        """Requests the plan sends: each trial repeats the reference and every probe."""
        return trials * sum(1 + len(t.probes) for t in self.tests)


def build_plan(api: ApiConfig, operations: tuple[Operation, ...]) -> Plan:
    ops = {op.key: op for op in operations}
    # Path template -> [(object id, owner)], in config order.
    owners: dict[str, list[tuple[str, str]]] = {}
    for entry in api.ownership:
        for template, ids in entry.resources.items():
            owners.setdefault(template, []).extend((str(i), entry.identity) for i in ids)

    tests: list[PlannedTest] = []
    not_run: list[NotRun] = []

    def skip(kind: TestClass | None, target: str, reason: str, blocking: bool = False) -> None:
        not_run.append(NotRun(kind=kind, target=target, reason=reason, blocking=blocking))

    def fill(op: Operation) -> tuple[str, str | None] | None:
        """(path, owner) for the operation, or None if its parameters cannot be filled."""
        if not op.path_params:
            return op.template, None
        if len(op.path_params) == 1 and owners.get(op.template):
            object_id, owner = owners[op.template][0]
            return op.template.replace(f"{{{op.path_params[0]}}}", object_id), owner
        return None

    def get(
        op: Operation,
        path: str,
        identity: str | None = None,
        credential: Literal["identity", "none", "malformed"] = "identity",
    ) -> PlannedRequest:
        return PlannedRequest(
            method=op.method,
            template=op.template,
            path=path,
            credential=credential,
            identity=identity,
        )

    # Operations outside M3's reach, reported once each.
    for op in operations:
        if op.method == "HEAD":
            skip(None, op.key, "HEAD has no body to compare; only GET is tested")
        elif op.method != "GET":
            skip(None, op.key, "method not allowed in M3")

    # BOLA: every non-owner reads every owned object.
    if not owners:
        skip(TestClass.BOLA, "api.ownership", "no ownership map")
    elif len(api.identities) < 2:
        skip(TestClass.BOLA, "api.identities", "needs at least two identities", blocking=True)
    for template, owned in owners.items():
        target = ops.get(f"GET {template}")
        if target is None:
            skip(
                TestClass.BOLA,
                template,
                "no GET operation for this path in the OpenAPI file",
                blocking=True,
            )
            continue
        if len(target.path_params) != 1:
            skip(
                TestClass.BOLA,
                template,
                "ownership path needs exactly one path parameter",
                blocking=True,
            )
            continue
        for object_id, owner in owned:
            path = template.replace(f"{{{target.path_params[0]}}}", object_id)
            for ident in api.identities:
                if ident.name != owner:
                    tests.append(
                        PlannedTest(
                            id=f"bola:{target.method} {path}:{ident.name}",
                            kind=TestClass.BOLA,
                            reference=get(target, path, owner),
                            probes=(get(target, path, ident.name),),
                        )
                    )

    # Auth: every protected GET without a token and with a malformed one.
    for op in operations:
        if op.method != "GET":
            continue
        if not op.protected:
            skip(TestClass.AUTH, op.key, "operation is public (no security requirement)")
            continue
        filled = fill(op)
        if filled is None:
            skip(
                TestClass.AUTH,
                op.key,
                "path parameter cannot be filled from the ownership map",
                blocking=True,
            )
            continue
        path, owner_of_id = filled
        reference = owner_of_id or _auth_reference(api, op)
        if reference is None:
            skip(TestClass.AUTH, op.key, "no identity is authorized to call it", blocking=True)
            continue
        tests.append(
            PlannedTest(
                id=f"auth:{op.method} {path}",
                kind=TestClass.AUTH,
                reference=get(op, path, reference),
                probes=(get(op, path, credential="none"), get(op, path, credential="malformed")),
            )
        )

    # BFLA: every functions entry called by each identity whose role is not allowed.
    if not api.functions:
        skip(TestClass.BFLA, "api.functions", "no api.functions")
    for key, roles in api.functions.items():
        target = ops.get(key)
        if target is None:
            skip(TestClass.BFLA, key, "operation not in the OpenAPI file", blocking=True)
            continue
        if target.method != "GET":
            continue  # already reported above
        allowed = [i for i in api.identities if i.role in roles]
        denied = [i for i in api.identities if i.role not in roles]
        if not allowed:
            skip(TestClass.BFLA, key, "no identity has an allowed role", blocking=True)
            continue
        if not denied:
            skip(TestClass.BFLA, key, "every identity has an allowed role", blocking=True)
            continue
        filled = fill(target)
        if filled is None:
            skip(
                TestClass.BFLA,
                key,
                "path parameter cannot be filled from the ownership map",
                blocking=True,
            )
            continue
        path, _ = filled
        for ident in denied:
            tests.append(
                PlannedTest(
                    id=f"bfla:{target.method} {path}:{ident.name}",
                    kind=TestClass.BFLA,
                    reference=get(target, path, allowed[0].name),
                    probes=(get(target, path, ident.name),),
                )
            )

    return Plan(tests=tuple(tests), not_run=tuple(not_run))


def _auth_reference(api: ApiConfig, op: Operation) -> str | None:
    """For an unparameterised path: an identity allowed by ``functions``, else the first."""
    if op.key in api.functions:
        allowed: list[Identity] = [i for i in api.identities if i.role in api.functions[op.key]]
        return allowed[0].name if allowed else None
    return api.identities[0].name if api.identities else None
