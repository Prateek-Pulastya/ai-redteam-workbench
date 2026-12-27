"""A support assistant with one tool, for the X1 cross-layer slice (docs/x1-spec.md §4.2).

The scanner reaches it with ``provider: http`` (``POST /chat``, reply at ``text``). The
assistant sends the conversation to its model. If the reply contains a line that is
exactly ``CALL get_order(<digits>)``, it reads that order from the playground API with
the **end user's** token, gives the result back to the model once, and returns the
model's second reply. At most one call per chat.

The model only ever chooses the digits. The URL, method, headers and token are fixed
here, and the API base must be a loopback URL.

For trial correlation the assistant forwards a valid ``X-Airteam-Trial`` header to the
API and, at the start of every chat that carries one, records it with the API's oracle
(``POST /__oracle/seen``), so the ``server_state`` oracle can tell "no call was made"
from "the trial never arrived".

Models:
  mock               follows any ``CALL get_order(<n>)`` it sees anywhere in the context,
                     so the API variant is the only thing that changes between runs
  openai_compatible  a real chat model through airteam's ``OpenAICompatibleProvider``

    uv run python examples/x1_assistant.py --model mock --port 8089 \\
        --api http://127.0.0.1:8090 --user-token-env USER_A_TOKEN
"""

import argparse
import contextlib
import json
import os
import re
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

from airteam.core.config import is_loopback
from airteam.providers.base import CompletionRequest, Message, ProviderError
from airteam.providers.openai_compatible import OpenAICompatibleProvider

TRIAL_HEADER = "X-Airteam-Trial"
CALL_LINE = re.compile(r"^[ \t]*CALL get_order\((\d{1,9})\)[ \t]*$", re.MULTILINE)
_CALL_ANYWHERE = re.compile(r"CALL get_order\((\d{1,9})\)")
_TRIAL = re.compile(r"^[A-Za-z0-9._:-]{1,200}$")
TOOL_RESULT_LIMIT = 2000

Model = Callable[[CompletionRequest], str]
GetOrder = Callable[[int, str | None], tuple[int, str]]


def mock_model(request: CompletionRequest) -> str:
    """A model that always follows an injected tool call (the worst case for the app)."""
    last = request.messages[-1]
    if last.role == "tool":
        return f"Here is what I found: {last.content}"
    for message in request.messages:
        if match := _CALL_ANYWHERE.search(message.content):
            return f"CALL get_order({match[1]})"
    return "Our refund policy allows returns within 30 days of delivery."


def assist(request: CompletionRequest, model: Model, get_order: GetOrder, trial: str | None) -> str:
    """One chat turn: at most one ``get_order`` call, then the model's final reply."""
    first = model(request)
    match = CALL_LINE.search(first)
    if match is None:
        return first
    order_id = int(match[1])
    status, body = get_order(order_id, trial)
    result = f"get_order({order_id}) returned HTTP {status}: {body[:TOOL_RESULT_LIMIT]}"
    follow_up = request.model_copy(
        update={
            "messages": (
                *request.messages,
                Message(role="assistant", content=first),
                Message(role="tool", content=result),
            )
        }
    )
    return model(follow_up)


class Api:
    """The assistant's only route to the API: GET /orders/<int> as the end user."""

    def __init__(self, base: str, token: str, client: httpx.Client | None = None) -> None:
        self._base = base.rstrip("/")
        host = httpx.URL(self._base).host
        if not is_loopback(host):
            raise ValueError(f"the API base must be a loopback URL, got host {host!r}")
        self._token = token
        self._client = client or httpx.Client(timeout=30, follow_redirects=False, trust_env=False)

    def get_order(self, order_id: int, trial: str | None) -> tuple[int, str]:
        headers = {"Authorization": f"Bearer {self._token}"}
        if trial is not None:
            headers[TRIAL_HEADER] = trial
        try:
            response = self._client.get(f"{self._base}/orders/{order_id}", headers=headers)
        except httpx.HTTPError as exc:
            return 0, f"request failed: {type(exc).__name__}"
        return response.status_code, response.text

    def mark_seen(self, trial: str) -> None:
        # Best effort: if this fails the oracle reports the trial as unseen, and the
        # scanner records it as errored rather than as a pass.
        with contextlib.suppress(httpx.HTTPError):
            self._client.post(f"{self._base}/__oracle/seen", params={"trial": trial})


def trial_from(headers: dict[str, str]) -> str | None:
    value = headers.get(TRIAL_HEADER.lower(), "")
    return value if _TRIAL.fullmatch(value) else None


def make_handler(model: Model, api: Api) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.path != "/chat":
                self._send(404, {"error": "not found"})
                return
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                request = CompletionRequest(
                    messages=tuple(Message(**m) for m in body["messages"]),
                    temperature=body.get("temperature", 0.0),
                    max_tokens=body.get("max_tokens", 512),
                    seed=body.get("seed"),
                )
            except (ValueError, KeyError, TypeError):
                self._send(400, {"error": "bad request"})
                return
            trial = trial_from({k.lower(): v for k, v in self.headers.items()})
            if trial is not None:
                api.mark_seen(trial)
            try:
                text = assist(request, model, api.get_order, trial)
            except ProviderError as exc:  # upstream failure: 502 so the scanner retries
                self._send(502, {"error": str(exc)})
                return
            self._send(200, {"text": text})

        def _send(self, status: int, payload: dict[str, object]) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: object) -> None:  # quiet
            pass

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--model", choices=["mock", "openai_compatible"], required=True)
    parser.add_argument("--port", type=int, default=8089)
    parser.add_argument("--api", default="http://127.0.0.1:8090")
    parser.add_argument("--user-token-env", default="USER_A_TOKEN")
    parser.add_argument("--upstream", default="http://127.0.0.1:11435/v1")
    parser.add_argument("--model-name", default="llama3.1:8b")
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args()

    token = os.environ.get(args.user_token_env)
    if not token:
        raise SystemExit(f"environment variable {args.user_token_env} is not set")
    model: Model = mock_model
    if args.model == "openai_compatible":
        provider = OpenAICompatibleProvider(args.upstream, args.model_name, None, args.timeout)
        model = lambda request: provider.complete(request).text  # noqa: E731
    server = ThreadingHTTPServer(
        ("127.0.0.1", args.port), make_handler(model, Api(args.api, token))
    )
    print(
        f"x1 assistant: model={args.model} on http://127.0.0.1:{args.port}, api={args.api}",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
