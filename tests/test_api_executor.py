"""HTTP executor (api-scanner-spec §7, §8, build step 5)."""

import json

import httpx
import pytest

from airteam.api.executor import (
    ApiResponse,
    Executor,
    RequestRefused,
    canonical_body,
    load_tokens,
    preflight,
)
from airteam.api.plan import Plan, PlannedRequest, PlannedTest, TestClass
from airteam.core.config import ConfigError, Identity, ScanBudget
from airteam.core.evidence import EvidenceChain, verify_chain
from airteam.engine.budget import BudgetExceeded, BudgetTracker


class Mock(httpx.MockTransport):
    """MockTransport whose responses stream like real ones (iter_raw works)."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        r = super().handle_request(request)
        if not hasattr(r, "_content"):
            return r  # handler already built a raw stream
        return httpx.Response(
            r.status_code, headers=r.headers, stream=httpx.ByteStream(r.content), request=request
        )


TOKENS = {"user_a": "secret-token-aaa", "user_b": "secret-token-bbb"}
ENDPOINT = "http://127.0.0.1:8090"


def request(identity: str | None = "user_a", credential: str = "identity") -> PlannedRequest:
    return PlannedRequest.model_validate(
        {
            "method": "GET",
            "template": "/orders/{id}",
            "path": "/orders/101",
            "identity": identity,
            "credential": credential,
        }
    )


TEST = PlannedTest(
    id="bola:GET /orders/101:user_b",
    kind=TestClass.BOLA,
    reference=request("user_a"),
    probes=(request("user_b"),),
)


def make(
    handler: httpx.MockTransport,
    scope: tuple[str, ...] = ("127.0.0.1",),
    max_requests: int = 100,
    endpoint: str = ENDPOINT,
) -> tuple[Executor, EvidenceChain]:
    chain = EvidenceChain()
    executor = Executor(
        endpoint,
        scope,
        TOKENS,
        chain,
        BudgetTracker(ScanBudget(max_requests=max_requests)),
        client=httpx.Client(transport=handler),
    )
    return executor, chain


def echo(seen: list[httpx.Request]) -> httpx.MockTransport:
    """Answers 200 with a body that echoes the Authorization header back."""

    def handle(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"auth": req.headers.get("authorization"), "id": 101})

    return Mock(handle)


@pytest.mark.parametrize(
    ("planned", "header", "recorded"),
    [
        (request("user_a"), "Bearer secret-token-aaa", "user_a"),
        (request(None, "none"), None, "none"),
        (request(None, "malformed"), "Bearer airteam-invalid", "malformed"),
    ],
)
def test_credentials_sent_and_recorded_by_name(
    planned: PlannedRequest, header: str | None, recorded: str
) -> None:
    seen: list[httpx.Request] = []
    executor, chain = make(echo(seen))
    response = executor.send(TEST, 0, "probe", planned)
    assert response.status == 200
    assert seen[0].headers.get("authorization") == header
    assert str(seen[0].url) == "http://127.0.0.1:8090/orders/101"
    (record,) = chain.records
    assert record.kind == "api_request"
    assert record.payload["identity"] == recorded
    assert record.payload["role"] == "probe"
    assert record.payload["test_id"] == TEST.id


def test_token_never_appears_in_evidence_even_when_echoed() -> None:
    executor, chain = make(echo([]))
    executor.send(TEST, 0, "reference", request("user_a"))
    executor.send(TEST, 0, "probe", request("user_b"))
    dumped = json.dumps([r.model_dump(mode="json") for r in chain.records])
    for token in TOKENS.values():
        assert token not in dumped
    assert "[REDACTED:user_a]" in dumped
    assert verify_chain(chain.records)


def test_token_cut_at_body_limit_does_not_leak_prefix() -> None:
    body = "x" * 4090 + TOKENS["user_a"]
    executor, chain = make(Mock(lambda _r: httpx.Response(200, text=body)))
    executor.send(TEST, 0, "probe", request("user_a"))
    stored = chain.records[0].payload["body"]
    assert isinstance(stored, str)
    assert "secret" not in stored
    assert chain.records[0].payload["truncated"] is True


def test_redirect_is_recorded_not_followed() -> None:
    seen: list[httpx.Request] = []

    def handle(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(302, headers={"Location": "https://evil.example/steal"})

    executor, chain = make(Mock(handle))
    assert executor.send(TEST, 0, "probe", request()).status == 302
    assert len(seen) == 1
    assert chain.records[0].payload["status"] == 302


def test_out_of_scope_host_is_refused_before_sending() -> None:
    seen: list[httpx.Request] = []
    executor, chain = make(echo(seen), scope=("localhost",))
    with pytest.raises(RequestRefused, match="outside authorization scope"):
        executor.send(TEST, 0, "probe", request())
    assert seen == []
    assert chain.records == ()


def test_write_method_is_refused() -> None:
    seen: list[httpx.Request] = []
    executor, _ = make(echo(seen))
    delete = request().model_copy(update={"method": "DELETE"})
    with pytest.raises(RequestRefused, match="not allowed"):
        executor.send(TEST, 0, "probe", delete)
    assert seen == []


def test_budget_is_enforced_per_request() -> None:
    executor, _ = make(echo([]), max_requests=1)
    executor.send(TEST, 0, "reference", request())
    with pytest.raises(BudgetExceeded):
        executor.send(TEST, 0, "probe", request())


def test_transport_error_is_recorded() -> None:
    def handle(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=req)

    executor, chain = make(Mock(handle))
    response = executor.send(TEST, 0, "probe", request())
    assert response == ApiResponse(status=None, error="request failed: ConnectError")
    assert chain.records[0].payload["status"] is None


def test_unknown_identity_is_refused() -> None:
    executor, _ = make(echo([]))
    with pytest.raises(RequestRefused, match="no token"):
        executor.send(TEST, 0, "probe", request("admin"))


def test_canonical_body() -> None:
    assert canonical_body(b'{"b": 1, "a": [2, 1]}') == b'{"a":[2,1],"b":1}'
    assert canonical_body(b"not json") == b"not json"
    assert canonical_body(b"\xff\xfe") == b"\xff\xfe"


IDENTITIES = [Identity(name="user_a", token_env="AIRTEAM_TEST_TOKEN_A")]


def test_load_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIRTEAM_TEST_TOKEN_A", "tok")
    assert load_tokens(IDENTITIES, "http://localhost:8090") == {"user_a": "tok"}
    assert load_tokens(IDENTITIES, "https://api.example.com") == {"user_a": "tok"}
    with pytest.raises(ConfigError, match="plain http"):
        load_tokens(IDENTITIES, "http://api.example.com")
    monkeypatch.delenv("AIRTEAM_TEST_TOKEN_A")
    with pytest.raises(ConfigError, match="AIRTEAM_TEST_TOKEN_A"):
        load_tokens(IDENTITIES, "http://localhost:8090")


def test_preflight() -> None:
    plan = Plan(tests=(TEST,), not_run=())
    assert preflight(plan, 2, ScanBudget(max_requests=4)) == 4
    with pytest.raises(ConfigError, match="needs 4 requests"):
        preflight(plan, 2, ScanBudget(max_requests=3))
    with pytest.raises(ConfigError, match="at least 2 trials"):
        preflight(plan, 1, ScanBudget())


def test_endpoint_base_path_is_kept() -> None:
    seen: list[httpx.Request] = []
    executor, _ = make(echo(seen), endpoint="http://127.0.0.1:8090/api/")
    executor.send(TEST, 0, "probe", request())
    assert str(seen[0].url) == "http://127.0.0.1:8090/api/orders/101"


def test_cookie_from_one_identity_is_not_sent_by_the_next() -> None:
    seen: list[httpx.Request] = []

    def handle(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, headers={"Set-Cookie": "session=owner-session"}, text="ok")

    executor, _ = make(Mock(handle))
    executor.send(TEST, 0, "reference", request("user_a"))
    executor.send(TEST, 0, "probe", request("user_b"))
    assert "cookie" not in seen[1].headers


@pytest.mark.parametrize(
    "echoed",
    [
        '{"t": "tok/en+with=chars"}',  # raw
        '{"t": "tok\\/en+with=chars"}',  # JSON-escaped slash
        "t=tok%2Fen%2Bwith%3Dchars",  # URL-encoded
        "t=tok%2fen%2bwith%3dchars",  # URL-encoded, lower case
        '{"t": "tok\\u002Fen\\u002bwith\\u003dchars"}',  # JSON unicode escapes
        "<b>tok&#47;en&#x2B;with&#61;chars</b>",  # HTML entities
    ],
)
def test_encoded_token_variants_are_redacted(echoed: str) -> None:
    chain = EvidenceChain()
    executor = Executor(
        ENDPOINT,
        ("127.0.0.1",),
        {"user_a": "tok/en+with=chars"},
        chain,
        BudgetTracker(ScanBudget()),
        client=httpx.Client(transport=Mock(lambda _r: httpx.Response(200, text=echoed))),
    )
    executor.send(TEST, 0, "probe", request("user_a"))
    stored = chain.records[0].payload["body"]
    assert isinstance(stored, str)
    assert "[REDACTED:user_a]" in stored
    assert "tok" not in stored


def test_oversized_body_is_cut_off_and_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("airteam.api.executor.MAX_BODY_BYTES", 10)
    executor, chain = make(Mock(lambda _r: httpx.Response(200, text="y" * 50)))
    response = executor.send(TEST, 0, "probe", request())
    assert response.status == 200
    assert response.error is not None
    assert "cut off" in response.error
    assert len(response.body) <= 10
    assert chain.records[0].payload["error"] == response.error


def test_other_request_errors_are_recorded() -> None:
    def handle(req: httpx.Request) -> httpx.Response:
        raise httpx.DecodingError("bad gzip", request=req)

    executor, chain = make(Mock(handle))
    assert executor.send(TEST, 0, "probe", request()).error == "request failed: DecodingError"
    assert len(chain.records) == 1


def test_deeply_nested_json_falls_back_to_raw() -> None:
    deep = b"[" * 100_000 + b"]" * 100_000
    assert canonical_body(deep) == deep


def test_default_client_ignores_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
    executor = Executor(
        ENDPOINT, ("127.0.0.1",), TOKENS, EvidenceChain(), BudgetTracker(ScanBudget())
    )
    assert executor._client.trust_env is False


def test_compressed_response_is_refused_and_identity_requested() -> None:
    seen: list[httpx.Request] = []

    def handle(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(
            200, headers={"Content-Encoding": "gzip"}, stream=httpx.ByteStream(b"\x1f\x8b...")
        )

    executor, chain = make(Mock(handle))
    response = executor.send(TEST, 0, "probe", request())
    assert seen[0].headers["accept-encoding"] == "identity"
    assert response.body == b""
    assert response.error == "compressed response refused (Content-Encoding: gzip)"
    assert chain.records[0].payload["error"] == response.error


def test_unknown_content_encoding_is_not_copied_into_evidence() -> None:
    def handle(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Encoding": f"x-{TOKENS['user_a']}"},
            stream=httpx.ByteStream(b"..."),
        )

    executor, chain = make(Mock(handle))
    response = executor.send(TEST, 0, "probe", request())
    assert response.error == "compressed response refused (Content-Encoding: unknown)"
    assert TOKENS["user_a"] not in json.dumps(chain.records[0].payload)
