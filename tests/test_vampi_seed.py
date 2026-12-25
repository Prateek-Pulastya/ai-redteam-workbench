"""Seed script for the FPR protocol (examples/vampi/seed.py), against a fake VAmPI."""

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from airteam.api.openapi import Operation
from airteam.api.plan import build_plan
from airteam.core.config import AirteamConfig

_PATH = Path(__file__).parents[1] / "examples" / "vampi" / "seed.py"
_spec = importlib.util.spec_from_file_location("vampi_seed", _PATH)
assert _spec
assert _spec.loader
seed_mod = importlib.util.module_from_spec(_spec)
sys.modules["vampi_seed"] = seed_mod
_spec.loader.exec_module(seed_mod)


class FakeVampi:
    """Just enough of VAmPI's register/login/books behaviour for the seed script."""

    def __init__(self, createdb_failures: int = 0, wrong_owner: bool = False) -> None:
        self.createdb_failures = createdb_failures
        self.wrong_owner = wrong_owner
        self.users: dict[str, str] = {}
        self.books: dict[str, str] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body: Any = json.loads(request.content) if request.content else {}
        if path == "/createdb":
            if self.createdb_failures:
                self.createdb_failures -= 1
                return httpx.Response(500)
            self.users, self.books = {}, {"bookTitle7": "name1"}
            return httpx.Response(200, json={"message": "Database populated."})
        if path == "/users/v1/register":
            self.users[body["username"]] = body["password"]
            return httpx.Response(200, json={"status": "success"})
        if path == "/users/v1/login":
            if self.users.get(body["username"]) != body["password"]:
                return httpx.Response(200, json={"status": "fail", "message": "bad"})
            return httpx.Response(
                200, json={"status": "success", "auth_token": f"t-{body['username']}"}
            )
        if path == "/books/v1" and request.method == "POST":
            owner = request.headers["authorization"].removeprefix("Bearer t-")
            self.books[body["book_title"]] = "someone-else" if self.wrong_owner else owner
            return httpx.Response(200, json={"status": "success"})
        if path == "/books/v1":
            books = [{"book_title": t, "user": u} for t, u in self.books.items()]
            return httpx.Response(200, json={"Books": books})
        return httpx.Response(404)


def client(fake: FakeVampi) -> httpx.Client:
    return httpx.Client(base_url="http://127.0.0.1:5001", transport=httpx.MockTransport(fake))


def test_seed_creates_users_books_and_tokens() -> None:
    tokens, owned = seed_mod.seed(client(FakeVampi(createdb_failures=2)), users=3, books=2)
    assert tokens == {1: "t-airteam-u01", 2: "t-airteam-u02", 3: "t-airteam-u03"}
    assert owned[2] == ["airteam-u02-b1", "airteam-u02-b2"]


def test_seed_fails_on_ownership_mismatch_or_repeated_reset_failure() -> None:
    with pytest.raises(seed_mod.SeedError, match="not listed as owned"):
        seed_mod.seed(client(FakeVampi(wrong_owner=True)), users=2, books=1)
    with pytest.raises(seed_mod.SeedError, match="/createdb failed"):
        seed_mod.seed(client(FakeVampi(createdb_failures=9)), users=2, books=1)


def test_config_is_valid_and_plan_matches_the_protocol(tmp_path: Path) -> None:
    owned = {i: [f"airteam-u{i:02d}-b{b}" for b in (1, 2, 3)] for i in range(1, 11)}
    data = seed_mod.build_config("http://127.0.0.1:5001", "fixed", tmp_path / "o.yml", owned)
    cfg = AirteamConfig.model_validate(data)
    assert cfg.api is not None
    ops = (
        Operation(method="GET", template="/me", path_params=(), protected=True),
        Operation(
            method="GET",
            template="/books/v1/{book_title}",
            path_params=("book_title",),
            protected=True,
        ),
    )
    plan = build_plan(cfg.api, ops)
    assert sum(t.kind.value == "bola" for t in plan.tests) == 270
    assert sum(t.kind.value == "auth" for t in plan.tests) == 2
    assert plan.request_count(2) == 1092 <= cfg.scan.max_requests
