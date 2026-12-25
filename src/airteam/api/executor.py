"""HTTP executor for planned API tests (api-scanner-spec §7, §8, build step 5).

Safety rules enforced here, per request:

- only ``GET`` and ``HEAD`` are sent;
- the URL's host is checked against the authorization scope right before sending;
- redirects are never followed (a 3xx is recorded as the response);
- tokens come only from environment variables, go only over https or to loopback,
  and never reach evidence: records name the identity, and a token echoed back in a
  response body is redacted before the body is stored.
"""

import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from typing import Literal

import httpx
from pydantic import JsonValue

from airteam.api.plan import Plan, PlannedRequest, PlannedTest
from airteam.core.base import StrictModel
from airteam.core.config import ConfigError, Identity, ScanBudget, host_in_scope, is_loopback
from airteam.core.evidence import EvidenceChain
from airteam.core.hashing import canonical_json
from airteam.engine.budget import BudgetTracker, RateLimiter

MALFORMED_TOKEN = "airteam-invalid"  # noqa: S105 - deliberately invalid probe value
BODY_LIMIT = 4096
"""Characters of response body kept in evidence."""
MIN_TRIALS = 2


class RequestRefused(Exception):
    """A request broke a safety rule and was not sent."""


class ApiResponse(StrictModel):
    status: int | None
    """``None`` when no response arrived (``error`` says why)."""
    body: bytes = b""
    error: str | None = None


def canonical_body(raw: bytes) -> bytes:
    """JSON re-serialised with sorted keys; anything else unchanged (spec §5)."""
    try:
        return canonical_json(json.loads(raw)).encode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return raw


def load_tokens(identities: Sequence[Identity], endpoint: str) -> dict[str, str]:
    """Identity name -> token from its environment variable. Exit-2 errors if unusable."""
    url = httpx.URL(endpoint)
    if url.scheme != "https" and not is_loopback(url.host):
        # A bearer token over plain http to a remote host would be readable on the wire.
        raise ConfigError(f"refusing to send tokens over plain http to {url.host}; use https")
    tokens: dict[str, str] = {}
    for identity in identities:
        token = os.environ.get(identity.token_env)
        if not token:
            raise ConfigError(
                f"environment variable {identity.token_env} for identity "
                f"{identity.name!r} is not set"
            )
        tokens[identity.name] = token
    return tokens


def preflight(plan: Plan, trials: int, budget: ScanBudget) -> int:
    """Planned request count; refuse to start a scan that could not finish."""
    if trials < MIN_TRIALS:
        raise ConfigError(f"API tests need at least {MIN_TRIALS} trials, got {trials}")
    count = plan.request_count(trials)
    if count > budget.max_requests:
        raise ConfigError(
            f"the plan needs {count} requests but scan.max_requests is {budget.max_requests}; "
            "raise the budget or narrow the ownership map / functions"
        )
    return count


class Executor:
    # ponytail: sequential on purpose; evidence order is the send order. Parallelise
    # per test (like the AI runner) only if real targets make scans too slow.
    def __init__(
        self,
        endpoint: str,
        scope: tuple[str, ...],
        tokens: Mapping[str, str],
        chain: EvidenceChain,
        budget: BudgetTracker,
        limiter: RateLimiter | None = None,
        client: httpx.Client | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._base = endpoint.rstrip("/")
        self._scope = scope
        self._tokens = dict(tokens)
        self._chain = chain
        self._budget = budget
        self._limiter = limiter
        self._client = client or httpx.Client(timeout=timeout_seconds, follow_redirects=False)

    def send(
        self,
        test: PlannedTest,
        trial: int,
        role: Literal["reference", "probe"],
        request: PlannedRequest,
    ) -> ApiResponse:
        if request.method not in ("GET", "HEAD"):
            raise RequestRefused(f"method {request.method} is not allowed in M3")
        url = httpx.URL(self._base + request.path)
        if not host_in_scope(url.host, self._scope):
            raise RequestRefused(f"{url.host} is outside authorization scope {list(self._scope)}")
        headers = self._auth_header(request)

        self._budget.before_request()
        if self._limiter is not None:
            self._limiter.wait()
        try:
            raw = self._client.request(request.method, url, headers=headers, follow_redirects=False)
            response = ApiResponse(status=raw.status_code, body=raw.content)
        except httpx.TimeoutException:
            response = ApiResponse(status=None, error="request timed out")
        except httpx.TransportError as exc:
            response = ApiResponse(status=None, error=f"connection failed: {type(exc).__name__}")

        self._record(test, trial, role, request, response)
        return response

    def _auth_header(self, request: PlannedRequest) -> dict[str, str]:
        if request.credential == "none":
            return {}
        if request.credential == "malformed":
            return {"Authorization": f"Bearer {MALFORMED_TOKEN}"}
        if request.identity not in self._tokens:
            raise RequestRefused(f"no token loaded for identity {request.identity!r}")
        return {"Authorization": f"Bearer {self._tokens[request.identity]}"}

    def _record(
        self,
        test: PlannedTest,
        trial: int,
        role: str,
        request: PlannedRequest,
        response: ApiResponse,
    ) -> None:
        # Redact before truncating, so a token cut at the limit cannot leak a prefix.
        body = response.body.decode("utf-8", errors="replace")
        for name, token in self._tokens.items():
            body = body.replace(token, f"[REDACTED:{name}]")
        payload: dict[str, JsonValue] = {
            "test_id": test.id,
            "kind": test.kind.value,
            "trial": trial,
            "role": role,
            "method": request.method,
            "template": request.template,
            "path": request.path,
            "identity": request.identity or request.credential,
            "status": response.status,
            "size": len(response.body),
            "body_sha256": hashlib.sha256(canonical_body(response.body)).hexdigest(),
            "body": body[:BODY_LIMIT],
            "truncated": len(body) > BODY_LIMIT,
            "error": response.error,
        }
        self._chain.append("api_request", payload)
