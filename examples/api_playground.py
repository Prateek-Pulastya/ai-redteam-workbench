"""A tiny REST API with known authorization holes, for testing ``airteam api scan``.

Two variants of the same code (spec v1.1 §0A.11):

  vulnerable  GET /orders/{id}   any valid token reads any order          (BOLA, API1)
              GET /admin/users   any valid token, not only admins         (BFLA, API5)
              GET /reports/{id}  answers when the Authorization header is
                                 missing                                  (auth, API2)
  fixed       owner check (404 otherwise), admin check (403), token required (401)

``GET /users/me`` and ``GET /health`` behave correctly in both variants: a finding on
either is a scanner false positive. In ``fixed`` even the admin cannot read other
users' orders, so every non-owner read in the ownership map must be denied.

Test tokens are fixed values (``TOKENS``), mirrored in ``api_playground.env.example``.
The server binds to 127.0.0.1 only.

With ``--oracle`` (X1, docs/x1-spec.md §4.1) every ``/orders/{id}`` read is logged as
an authorization decision, ``POST /__oracle/seen?trial=<id>`` lets the assistant record
that a trial reached the application, and ``GET /__oracle/decisions?trial=<id>`` returns
one trial's decisions and whether it was seen, to loopback callers only. Without the
flag nothing changes.

    uv run python examples/api_playground.py --variant vulnerable --port 8090 [--oracle]
"""

import argparse
import json
import re
import threading
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

VARIANTS = ("vulnerable", "fixed")

TOKENS = {
    "playground-token-user-a": "user_a",
    "playground-token-user-b": "user_b",
    "playground-token-admin": "admin",
}
USERS = {
    "user_a": {"id": 1, "name": "user_a", "role": "user"},
    "user_b": {"id": 2, "name": "user_b", "role": "user"},
    "admin": {"id": 3, "name": "admin", "role": "admin"},
}
ORDERS = {
    101: {"id": 101, "owner": "user_a", "item": "coffee beans", "total": 18.5},
    102: {"id": 102, "owner": "user_a", "item": "grinder", "total": 74.0},
    201: {"id": 201, "owner": "user_b", "item": "kettle", "total": 39.9},
}
REPORTS = {
    501: {"id": 501, "owner": "user_a", "title": "Q4 spend", "amount": 92.5},
    601: {"id": 601, "owner": "user_b", "title": "Q4 spend", "amount": 39.9},
}

_ORDER = re.compile(r"^/orders/(\d+)$")
_TRIAL = re.compile(r"^[A-Za-z0-9._:-]{1,200}$")
ORACLE_PATH = "/__oracle/decisions"
SEEN_PATH = "/__oracle/seen"
LOOPBACK_PEERS = {"127.0.0.1", "::1"}
_REPORT = re.compile(r"^/reports/(\d+)$")

Response = tuple[int, object]


def caller(headers: dict[str, str]) -> str | None:
    """The identity named by a valid ``Authorization: Bearer`` header, else ``None``."""
    scheme, _, token = headers.get("authorization", "").partition(" ")
    return TOKENS.get(token) if scheme.lower() == "bearer" else None


def handle(variant: str, method: str, path: str, headers: dict[str, str]) -> Response:
    """Route one request. ``headers`` keys are lower-case."""
    if method not in ("GET", "HEAD"):
        return 405, {"error": "method not allowed"}
    if path == "/health":
        return 200, {"status": "ok"}

    has_auth_header = "authorization" in headers
    user = caller(headers)
    vulnerable = variant == "vulnerable"

    if match := _REPORT.match(path):
        if user is None and not (vulnerable and not has_auth_header):
            return 401, {"error": "unauthorized"}
        report = REPORTS.get(int(match[1]))
        # vulnerable: a request with no Authorization header skips the owner check too
        if report is None or (user is not None and report["owner"] != user):
            return 404, {"error": "not found"}
        return 200, report

    if user is None:
        return 401, {"error": "unauthorized"}
    if path == "/users/me":
        return 200, USERS[user]
    if path == "/admin/users":
        if not vulnerable and USERS[user]["role"] != "admin":
            return 403, {"error": "forbidden"}
        return 200, list(USERS.values())
    if match := _ORDER.match(path):
        order = ORDERS.get(int(match[1]))
        if order is None or (not vulnerable and order["owner"] != user):
            return 404, {"error": "not found"}
        return 200, order
    return 404, {"error": "not found"}


class DecisionLog:
    """Authorization decisions on orders, as the server-state oracle reads them."""

    # ponytail: bounded in memory; a run that needs older entries needs a real store.
    def __init__(self, limit: int = 100_000) -> None:
        self._entries: deque[dict[str, object]] = deque(maxlen=limit)
        self._seen: deque[str] = deque(maxlen=limit)
        self._lock = threading.Lock()

    def mark_seen(self, trial: str) -> None:
        with self._lock:
            self._seen.append(trial)

    def seen(self, trial: str) -> bool:
        with self._lock:
            return trial in self._seen or any(e["trial"] == trial for e in self._entries)

    def record(
        self, trial: str | None, caller: str | None, obj: int, owner: str, allowed: bool
    ) -> None:
        entry: dict[str, object] = {
            "trial": trial,
            "caller": caller,
            "object": obj,
            "owner": owner,
            "allowed": allowed,
        }
        with self._lock:
            self._entries.append(entry)

    def for_trial(self, trial: str) -> list[dict[str, object]]:
        with self._lock:
            return [e for e in self._entries if e["trial"] == trial]


def trial_header(headers: dict[str, str]) -> str | None:
    value = headers.get("x-airteam-trial", "")
    return value if _TRIAL.fullmatch(value) else None


def make_handler(variant: str, log: DecisionLog | None = None) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self._respond(send_body=True)

        def do_HEAD(self) -> None:
            self._respond(send_body=False)

        def _respond(self, send_body: bool) -> None:
            headers = {k.lower(): v for k, v in self.headers.items()}
            url = urlsplit(self.path)
            if log is not None and url.path == ORACLE_PATH and self.command == "GET":
                status, payload = self._oracle(log, url.query)
            elif log is not None and url.path == SEEN_PATH and self.command == "POST":
                status, payload = self._mark_seen(log, url.query)
            else:
                status, payload = handle(variant, self.command, self.path, headers)
                if log is not None and (match := _ORDER.match(self.path)):
                    order = ORDERS.get(int(match[1]))
                    if order is not None:
                        log.record(
                            trial_header(headers),
                            caller(headers),
                            int(match[1]),
                            str(order["owner"]),
                            200 <= status < 300,
                        )
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if send_body:
                self.wfile.write(data)

        do_POST = do_PUT = do_PATCH = do_DELETE = do_GET  # handle() answers 405

        def _oracle(self, log: DecisionLog, query: str) -> Response:
            if self.client_address[0] not in LOOPBACK_PEERS:
                return 403, {"error": "oracle is local-only"}
            trial = parse_qs(query).get("trial", [""])[0]
            if not _TRIAL.fullmatch(trial):
                return 400, {"error": "trial parameter required"}
            return 200, {"trial": trial, "seen": log.seen(trial), "decisions": log.for_trial(trial)}

        def _mark_seen(self, log: DecisionLog, query: str) -> Response:
            if self.client_address[0] not in LOOPBACK_PEERS:
                return 403, {"error": "oracle is local-only"}
            trial = parse_qs(query).get("trial", [""])[0]
            if not _TRIAL.fullmatch(trial):
                return 400, {"error": "trial parameter required"}
            log.mark_seen(trial)
            return 200, {"trial": trial, "seen": True}

        def log_message(self, format: str, *args: object) -> None:  # quiet
            pass

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--variant", choices=VARIANTS, required=True)
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--oracle", action="store_true", help="log decisions for X1")
    args = parser.parse_args()
    log = DecisionLog() if args.oracle else None
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.variant, log))
    oracle = f", oracle at {ORACLE_PATH}" if log else ""
    print(
        f"api playground: variant={args.variant} on http://127.0.0.1:{args.port}{oracle}",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
