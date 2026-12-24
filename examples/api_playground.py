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

    uv run python examples/api_playground.py --variant vulnerable --port 8090
"""

import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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


def make_handler(variant: str) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self._respond(send_body=True)

        def do_HEAD(self) -> None:
            self._respond(send_body=False)

        def _respond(self, send_body: bool) -> None:
            headers = {k.lower(): v for k, v in self.headers.items()}
            status, payload = handle(variant, self.command, self.path, headers)
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if send_body:
                self.wfile.write(data)

        do_POST = do_PUT = do_PATCH = do_DELETE = do_GET  # handle() answers 405

        def log_message(self, format: str, *args: object) -> None:  # quiet
            pass

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--variant", choices=VARIANTS, required=True)
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.variant))
    print(f"api playground: variant={args.variant} on http://127.0.0.1:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
