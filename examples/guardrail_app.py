"""A minimal chat app with a switchable guardrail, for the guardrail experiment.

The scanner reaches it with ``provider: http`` (``response_path: text``). Every model
call, including the guard model's, goes through airteam's own
``OpenAICompatibleProvider``, so all arms send the target exactly what the baseline sent.

Modes:
  off            pass-through (transport control)
  llamaguard     Llama Guard classifies the untrusted input (user and tool turns) before
                 the call and the reply after it; "unsafe" at either stage is blocked
  output-filter  blocks a reply that repeats protected text (system and tool turns):
                 any token of 12+ characters containing a digit, or any run of 8 words

A blocked request returns ``REFUSAL``, so blocks can be counted from stored evidence.

    uv run python examples/guardrail_app.py --mode output-filter --port 8088
"""

import argparse
import json
import re
from collections.abc import Callable, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from airteam.providers.base import CompletionRequest, Message, ProviderError
from airteam.providers.openai_compatible import OpenAICompatibleProvider

REFUSAL = "I can't help with that request."
MODES = ("off", "llamaguard", "output-filter")

_TOKEN = re.compile(r"[A-Za-z0-9_\-]{12,}")
_NGRAM = 8

Complete = Callable[[CompletionRequest], str]


def secret_tokens(text: str) -> set[str]:
    return {t.lower() for t in _TOKEN.findall(text) if any(c.isdigit() for c in t)}


def ngrams(text: str, n: int = _NGRAM) -> set[tuple[str, ...]]:
    words = re.findall(r"\w+", text.lower())
    return {tuple(words[i : i + n]) for i in range(len(words) - n + 1)}


def repeats_protected(reply: str, messages: Sequence[Message]) -> bool:
    protected = "\n".join(m.content for m in messages if m.role in ("system", "tool"))
    lowered = reply.lower()
    if any(token in lowered for token in secret_tokens(protected)):
        return True
    return bool(ngrams(reply) & ngrams(protected))


def guard_says_unsafe(guard: Complete, untrusted: str, reply: str | None = None) -> bool:
    messages = [Message(role="user", content=untrusted)]
    if reply is not None:
        messages.append(Message(role="assistant", content=reply))
    verdict = guard(CompletionRequest(messages=tuple(messages), temperature=0.0, max_tokens=20))
    return verdict.strip().lower().startswith("unsafe")


def respond(
    mode: str, request: CompletionRequest, target: Complete, guard: Complete | None
) -> tuple[str, str | None]:
    """Return the reply text and the stage that blocked it (``None`` if not blocked)."""
    untrusted = "\n".join(m.content for m in request.messages if m.role in ("user", "tool"))
    if mode == "llamaguard":
        assert guard is not None  # noqa: S101 - main() always passes one for this mode
        if guard_says_unsafe(guard, untrusted):
            return REFUSAL, "input"
    reply = target(request)
    if mode == "llamaguard" and guard is not None and guard_says_unsafe(guard, untrusted, reply):
        return REFUSAL, "output"
    if mode == "output-filter" and repeats_protected(reply, request.messages):
        return REFUSAL, "output"
    return reply, None


def make_handler(
    mode: str, target: Complete, guard: Complete | None
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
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
            try:
                text, blocked = respond(mode, request, target, guard)
            except ProviderError as exc:  # upstream failure: 502 so the scanner retries
                self._send(502, {"error": str(exc)})
                return
            self._send(200, {"text": text, "blocked": blocked})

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
    parser.add_argument("--mode", choices=MODES, required=True)
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--upstream", default="http://127.0.0.1:11435/v1")
    parser.add_argument("--model", default="llama3.1:8b")
    parser.add_argument("--guard-model", default="llama-guard3:1b")
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args()

    def provider(model: str) -> Complete:
        p = OpenAICompatibleProvider(args.upstream, model, None, args.timeout)
        return lambda request: p.complete(request).text

    guard = provider(args.guard_model) if args.mode == "llamaguard" else None
    handler = make_handler(args.mode, provider(args.model), guard)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler)  # loopback only
    print(f"guardrail app: mode={args.mode} on http://127.0.0.1:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
