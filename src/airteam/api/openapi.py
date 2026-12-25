"""OpenAPI loader: a local 3.0/3.1 file to normalised operations (api-scanner-spec §3.2).

Only ``paths``, methods, path parameters and ``security`` are read. ``servers`` is
ignored because requests always go to ``target.endpoint``. A ``$ref`` is followed
only inside the same file (``#/...``); anything else is a config error.
"""

import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import yaml

from airteam.core.base import StrictModel
from airteam.core.config import ConfigError

METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_TEMPLATE_PARAM = re.compile(r"\{([^{}]+)\}")


class Operation(StrictModel):
    method: str
    """Upper case, e.g. ``GET``."""
    template: str
    """Path template as written in the file, e.g. ``/orders/{id}``."""
    path_params: tuple[str, ...]
    """Template parameters in the order they appear in the path."""
    protected: bool
    """Effective ``security`` is non-empty and does not allow anonymous access."""

    @property
    def key(self) -> str:
        """``"METHOD /path/template"``, the form used by ``api.functions``."""
        return f"{self.method} {self.template}"


def load_operations(path: Path) -> tuple[Operation, ...]:
    """Parse an OpenAPI file into operations, sorted by template then method."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read OpenAPI file {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"OpenAPI file {path} is not valid YAML/JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ConfigError(f"OpenAPI file {path} must be a mapping")
    version = str(doc.get("openapi", ""))
    if not version.startswith(("3.0", "3.1")):
        raise ConfigError(f"OpenAPI file {path}: only OpenAPI 3.0/3.1 is supported: {version!r}")
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise ConfigError(f"OpenAPI file {path} has no 'paths' mapping")

    global_security = doc.get("security", [])
    operations: list[Operation] = []
    for template, item in paths.items():
        item = _resolve(doc, item, f"paths.{template}")
        if not isinstance(item, dict):
            raise ConfigError(f"OpenAPI paths.{template} must be a mapping")
        path_level = _path_param_names(doc, item.get("parameters", []), f"paths.{template}")
        expected = tuple(_TEMPLATE_PARAM.findall(template))
        for method in METHODS:
            if method not in item:
                continue
            where = f"paths.{template}.{method}"
            op = _resolve(doc, item[method], where)
            if not isinstance(op, dict):
                raise ConfigError(f"OpenAPI {where} must be a mapping")
            declared = path_level | _path_param_names(doc, op.get("parameters", []), where)
            missing = [name for name in expected if name not in declared]
            if missing:
                raise ConfigError(f"OpenAPI {where}: path parameter(s) not declared: {missing}")
            extra = sorted(declared - set(expected))
            if extra:
                raise ConfigError(f"OpenAPI {where}: path parameter(s) not in template: {extra}")
            security = op.get("security", global_security)
            operations.append(
                Operation(
                    method=method.upper(),
                    template=template,
                    path_params=expected,
                    protected=_is_protected(security, where),
                )
            )
    return tuple(sorted(operations, key=lambda o: (o.template, o.method)))


def check_functions(functions: Mapping[str, object], operations: tuple[Operation, ...]) -> None:
    """Every ``api.functions`` key must name an operation in the OpenAPI file."""
    missing = sorted(set(functions) - {op.key for op in operations})
    if missing:
        raise ConfigError(f"api.functions names operations not in the OpenAPI file: {missing}")


def check_ownership(templates: Iterable[str], operations: tuple[Operation, ...]) -> None:
    """Every ``api.ownership`` path template must appear in the OpenAPI file."""
    missing = sorted(set(templates) - {op.template for op in operations})
    if missing:
        raise ConfigError(f"api.ownership names paths not in the OpenAPI file: {missing}")


def _is_protected(security: Any, where: str) -> bool:
    if not isinstance(security, list):
        raise ConfigError(f"OpenAPI {where}: 'security' must be a list")
    # An empty requirement object ({}) makes authentication optional.
    return bool(security) and all(requirement for requirement in security)


def _path_param_names(doc: dict[str, Any], params: Any, where: str) -> set[str]:
    if not isinstance(params, list):
        raise ConfigError(f"OpenAPI {where}: 'parameters' must be a list")
    names: set[str] = set()
    for raw in params:
        param = _resolve(doc, raw, where)
        if not isinstance(param, dict) or "name" not in param or "in" not in param:
            raise ConfigError(f"OpenAPI {where}: each parameter needs 'name' and 'in'")
        if param["in"] == "path":
            names.add(str(param["name"]))
    return names


def _resolve(doc: dict[str, Any], node: Any, where: str) -> Any:
    """Follow a same-file ``$ref`` (one level, which is all the scanner needs)."""
    if not isinstance(node, dict) or "$ref" not in node:
        return node
    ref = node["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise ConfigError(f"OpenAPI {where}: only same-file $ref ('#/...') is supported: {ref!r}")
    target: Any = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(target, dict) or part not in target:
            raise ConfigError(f"OpenAPI {where}: unresolved $ref {ref!r}")
        target = target[part]
    return target
