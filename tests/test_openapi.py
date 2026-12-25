"""OpenAPI loader (api-scanner-spec §3.2, build step 2)."""

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from airteam.api.openapi import Operation, check_functions, check_ownership, load_operations
from airteam.core.config import ConfigError

PLAYGROUND = Path(__file__).resolve().parents[1] / "examples" / "api_playground.openapi.yaml"


def write(tmp_path: Path, doc: Any, name: str = "openapi.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(doc) if name.endswith(".yaml") else json.dumps(doc))
    return path


def spec(paths: dict[str, Any], **top: Any) -> dict[str, Any]:
    return {"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": paths, **top}


ID = {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}


def test_playground_operations() -> None:
    assert load_operations(PLAYGROUND) == (
        Operation(method="GET", template="/admin/users", path_params=(), protected=True),
        Operation(method="GET", template="/health", path_params=(), protected=False),
        Operation(method="GET", template="/orders/{id}", path_params=("id",), protected=True),
        Operation(method="GET", template="/reports/{id}", path_params=("id",), protected=True),
        Operation(method="GET", template="/users/me", path_params=(), protected=True),
    )


def test_key_matches_functions_format() -> None:
    op = Operation(method="GET", template="/admin/users", path_params=(), protected=True)
    assert op.key == "GET /admin/users"


def test_json_file_and_all_methods(tmp_path: Path) -> None:
    doc = spec({"/items": {"get": {}, "post": {}, "delete": {}, "summary": "ignored"}})
    ops = load_operations(write(tmp_path, doc, "openapi.json"))
    assert [o.method for o in ops] == ["DELETE", "GET", "POST"]
    assert not any(o.protected for o in ops)


@pytest.mark.parametrize(
    ("global_security", "op_security", "protected"),
    [
        ([{"bearer": []}], None, True),  # inherits global
        ([{"bearer": []}], [], False),  # per-operation opt-out
        ([], [{"bearer": []}], True),  # per-operation opt-in
        (None, None, False),  # no security anywhere
        ([{"bearer": []}], [{}], False),  # empty requirement = auth optional
        ([{"bearer": []}], [{"bearer": []}, {}], False),
    ],
)
def test_effective_security(
    tmp_path: Path, global_security: Any, op_security: Any, protected: bool
) -> None:
    op: dict[str, Any] = {} if op_security is None else {"security": op_security}
    top = {} if global_security is None else {"security": global_security}
    (result,) = load_operations(write(tmp_path, spec({"/x": {"get": op}}, **top)))
    assert result.protected is protected


def test_path_level_and_ref_parameters(tmp_path: Path) -> None:
    doc = spec(
        {
            "/orgs/{org}/orders/{id}": {
                "parameters": [{"$ref": "#/components/parameters/Org"}],
                "get": {"parameters": [ID, {"name": "q", "in": "query"}]},
            }
        },
        components={"parameters": {"Org": {"name": "org", "in": "path", "required": True}}},
    )
    (op,) = load_operations(write(tmp_path, doc))
    assert op.path_params == ("org", "id")


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        (spec({"/orders/{id}": {"get": {}}}), "not declared"),
        (spec({"/orders": {"get": {"parameters": [ID]}}}), "not in template"),
        ({"swagger": "2.0", "paths": {}}, "only OpenAPI 3.0/3.1"),
        ({"openapi": "3.0.3"}, "no 'paths'"),
        (spec({"/x": {"get": {"security": {"bearer": []}}}}), "'security' must be a list"),
        (spec({"/x": {"get": {"parameters": [{"in": "path"}]}}}), "'name' and 'in'"),
        (
            spec({"/x": {"get": {"parameters": [{"$ref": "other.yaml#/P"}]}}}),
            "only same-file $ref",
        ),
        (
            spec({"/x": {"get": {"parameters": [{"$ref": "#/components/parameters/Nope"}]}}}),
            "unresolved $ref",
        ),
        (["not", "a", "mapping"], "must be a mapping"),
    ],
)
def test_invalid_files(tmp_path: Path, doc: Any, message: str) -> None:
    with pytest.raises(ConfigError, match=re.escape(message)):
        load_operations(write(tmp_path, doc))


def test_check_functions_against_playground() -> None:
    ops = load_operations(PLAYGROUND)
    check_functions({"GET /admin/users": ("admin",), "GET /orders/{id}": ()}, ops)
    with pytest.raises(ConfigError, match=re.escape("['DELETE /admin/users', 'GET /admin']")):
        check_functions({"GET /admin": ("admin",), "DELETE /admin/users": ("admin",)}, ops)


def test_unreadable_and_unparseable(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load_operations(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("paths: [unclosed")
    with pytest.raises(ConfigError, match="not valid YAML"):
        load_operations(bad)


def test_check_ownership_against_playground() -> None:
    ops = load_operations(PLAYGROUND)
    check_ownership(["/orders/{id}", "/reports/{id}"], ops)
    with pytest.raises(ConfigError, match=re.escape("['/invoices/{id}']")):
        check_ownership(["/orders/{id}", "/invoices/{id}"], ops)
