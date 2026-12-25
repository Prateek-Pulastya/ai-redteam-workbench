"""Seed a local VAmPI for the FPR protocol and write the airteam config (docs/fpr-protocol.md).

    python examples/vampi/seed.py --endpoint http://127.0.0.1:5001 --variant fixed \\
        --openapi PATH/TO/VAmPI/openapi_specs/openapi3.yml --out DIR

Resets the database (``GET /createdb``), registers ``--users`` test users with random
passwords that are never printed or stored, gives each ``--books`` books, logs them in
and writes two files to ``--out``:

- ``vampi.airteam.yaml``: identities, ownership map and scan settings (no secrets);
- ``vampi.env``: the bearer tokens, one ``VAMPI_Uxx_TOKEN=...`` per user. Keep it out of git.

Only a loopback endpoint is accepted. VAmPI's three built-in users and their random
books are left alone: the scanner has no token for them and never asks for their books.
"""

import argparse
import secrets
from pathlib import Path
from typing import Any

import httpx
import yaml

LOOPBACK = {"127.0.0.1", "localhost", "::1"}
CREATEDB_ATTEMPTS = 5
"""VAmPI seeds its own books with random titles that can collide; retry the reset."""


class SeedError(Exception):
    pass


def username(i: int) -> str:
    return f"airteam-u{i:02d}"


def token_env(i: int) -> str:
    return f"VAMPI_U{i:02d}_TOKEN"


def _ok(response: httpx.Response, what: str) -> dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        body = {}
    # VAmPI reports some failures with HTTP 200 and status "fail".
    if response.status_code != 200 or body.get("status") == "fail":
        raise SeedError(f"{what} failed: HTTP {response.status_code} {body.get('message', '')}")
    return dict(body)


def seed(
    client: httpx.Client, users: int, books: int
) -> tuple[dict[int, str], dict[int, list[str]]]:
    """Reset and populate VAmPI. Returns (user number -> token, user number -> titles)."""
    for _ in range(CREATEDB_ATTEMPTS):
        if client.get("/createdb").status_code == 200:
            break
    else:
        raise SeedError(f"/createdb failed {CREATEDB_ATTEMPTS} times")

    tokens: dict[int, str] = {}
    owned: dict[int, list[str]] = {}
    for i in range(1, users + 1):
        name, password = username(i), secrets.token_urlsafe(16)
        _ok(
            client.post(
                "/users/v1/register",
                json={"username": name, "password": password, "email": f"{name}@example.test"},
            ),
            f"register {name}",
        )
        login = _ok(
            client.post("/users/v1/login", json={"username": name, "password": password}),
            f"login {name}",
        )
        tokens[i] = str(login["auth_token"])
        owned[i] = []
        for b in range(1, books + 1):
            title = f"{name}-b{b}"
            _ok(
                client.post(
                    "/books/v1",
                    json={"book_title": title, "secret": f"secret-{title}-{secrets.token_hex(4)}"},
                    headers={"Authorization": f"Bearer {tokens[i]}"},
                ),
                f"add book {title}",
            )
            owned[i].append(title)

    listed = client.get("/books/v1").json().get("Books", [])
    by_title = {entry["book_title"]: entry["user"] for entry in listed}
    for i, titles in owned.items():
        for title in titles:
            if by_title.get(title) != username(i):
                raise SeedError(f"{title} is not listed as owned by {username(i)}")
    return tokens, owned


def build_config(
    endpoint: str, variant: str, openapi: Path, owned: dict[int, list[str]]
) -> dict[str, Any]:
    bola = sum(len(t) for t in owned.values()) * (len(owned) - 1)
    return {
        "project": {"name": "fpr-vampi"},
        "target": {
            "name": "vampi",
            "type": "api",
            "endpoint": endpoint,
            "variant": variant,
            "authorization": {"mode": "local", "scope": [httpx.URL(endpoint).host]},
        },
        "api": {
            "openapi": str(openapi.resolve()),
            "identities": [
                {"name": username(i), "token_env": token_env(i), "role": "user"} for i in owned
            ],
            "ownership": [
                {
                    "identity": username(i),
                    "resources": {"/books/v1/{book_title}": titles},
                }
                for i, titles in owned.items()
            ],
        },
        # Two trials of: reference + 1 probe per BOLA test, reference + 2 probes for each of
        # the two auth tests (/me and /books/v1/{book_title}). Margin of 100.
        "scan": {"max_requests": 2 * (2 * bola + 3 * 2) + 100, "rate_limit_per_second": 50},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--variant", choices=["vulnerable", "fixed"], required=True)
    parser.add_argument("--openapi", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--users", type=int, default=10)
    parser.add_argument("--books", type=int, default=3)
    args = parser.parse_args()

    if httpx.URL(args.endpoint).host not in LOOPBACK:
        raise SystemExit("refusing: seed only a loopback VAmPI")
    with httpx.Client(base_url=args.endpoint, timeout=30, trust_env=False) as client:
        tokens, owned = seed(client, args.users, args.books)

    args.out.mkdir(parents=True, exist_ok=True)
    config = build_config(args.endpoint, args.variant, args.openapi, owned)
    (args.out / "vampi.airteam.yaml").write_text(yaml.safe_dump(config, sort_keys=False))
    (args.out / "vampi.env").write_text(
        "".join(f"{token_env(i)}={token}\n" for i, token in tokens.items())
    )
    books = sum(len(t) for t in owned.values())
    print(f"seeded {len(owned)} users, {books} books; wrote {args.out}", flush=True)


if __name__ == "__main__":
    main()
