# SPDX-License-Identifier: Apache-2.0
"""ai-gateway conformance and the data-sovereignty invariants.

The handbook's fixtures are written for two drivers: matrix-runtime as the
server and matrix-sdk as the client. SurfaceMatrix is the consumer behind
both, so this replays the cases through the seam it actually owns — the real
SDK client and this layer's adapter — against a stub gateway built from the
fixture's own test_config.

What that catches: an adapter that maps an error code wrongly, loses a
replay_id, or quietly turns a refusal into something else.

The sovereignty tests are separate and stricter. They assert not only that a
refusal is reported, but that nothing was sent in the first place — for data
leaving an operator's network, "refused" and "never attempted" are different
guarantees, and this layer promises the second.
"""

from __future__ import annotations

import ast
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any, ClassVar

import pytest
from stub_gateway import StubGateway

from surfacematrix_triage.client import SDKGateway
from surfacematrix_triage.config import GatewayConfig
from surfacematrix_triage.gateway import (
    CODE_INVALID_REQUEST,
    CODE_PUBLIC_EGRESS_DISABLED,
    CODE_UNKNOWN_PROVIDER,
    ChatRequest,
    GatewayError,
    Message,
)
from surfacematrix_triage.triage import Finding, SkipReason, build_triage

VECTORS = Path(__file__).parent / "testdata" / "ai-gateway-conformance.json"

# The contract these vectors belong to. A re-vendor that moves the contract
# forward without anyone noticing fails here rather than passing quietly.
CONTRACT = "ai-gateway"
VERSION = "0.1.0"

# code to HTTP, from the contract's error table.
CONTRACT_STATUS = {
    CODE_INVALID_REQUEST: 400,
    CODE_PUBLIC_EGRESS_DISABLED: 403,
    CODE_UNKNOWN_PROVIDER: 404,
}


def load_vectors() -> dict[str, Any]:
    document: dict[str, Any] = json.loads(VECTORS.read_text(encoding="utf-8"))

    return document


@pytest.fixture
def vectors() -> dict[str, Any]:
    return load_vectors()


@pytest.fixture
def stub(vectors: dict[str, Any]) -> Iterator[StubGateway]:
    gateway = StubGateway(vectors["test_config"])
    yield gateway
    gateway.close()


def case(vectors: dict[str, Any], name: str) -> dict[str, Any]:
    for entry in vectors["cases"]:
        if entry["name"] == name:
            found: dict[str, Any] = entry

            return found

    message = f"the vendored vectors have no case named {name!r}"
    raise AssertionError(message)


def matches(expected: Any, actual: Any, wildcard: str = "<any>") -> bool:
    """The fixture's partial deep match."""
    if isinstance(expected, str) and expected == wildcard:
        return actual is not None
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            key in actual and matches(value, actual[key], wildcard)
            for key, value in expected.items()
        )
    if isinstance(expected, list):
        return (
            isinstance(actual, list)
            and len(expected) == len(actual)
            and all(
                matches(a, b, wildcard) for a, b in zip(expected, actual, strict=True)
            )
        )

    return bool(expected == actual)


class TestVendoredVectors:
    def test_are_pinned_to_the_contract_this_build_implements(
        self, vectors: dict[str, Any]
    ) -> None:
        assert vectors["contract"] == CONTRACT
        assert vectors["version"] == VERSION
        # Five ordered cases; a vendored file with fewer would pass every
        # assertion while checking almost nothing.
        assert len(vectors["cases"]) == 5


class TestConformance:
    def test_providers_are_listed_as_the_contract_says(
        self, vectors: dict[str, Any], stub: StubGateway
    ) -> None:
        expected = case(vectors, "providers_ok")["expect"]
        gateway = SDKGateway(GatewayConfig(url=stub.url))

        providers = gateway.providers()

        actual = {
            "providers": [
                {"name": provider.name, "public": provider.public}
                for provider in providers
            ]
        }
        assert matches(expected["body"], actual)

    def test_a_private_chat_round_trips(
        self, vectors: dict[str, Any], stub: StubGateway
    ) -> None:
        entry = case(vectors, "chat_local_ok")
        gateway = SDKGateway(GatewayConfig(url=stub.url))

        response = gateway.chat(_request(entry["request"]["body"]))

        actual = {
            "provider": response.provider,
            "model": response.model,
            "content": response.content,
            "replay_id": response.replay_id,
        }
        assert matches(entry["expect"]["body"], actual)
        # The audit handle has to survive the adapter, or a verdict derived
        # from this reply cannot be reviewed later.
        assert response.replay_id

    @pytest.mark.parametrize(
        ("case_name", "expected_code"),
        [
            ("chat_public_blocked", CODE_PUBLIC_EGRESS_DISABLED),
            ("chat_unknown_provider", CODE_UNKNOWN_PROVIDER),
            ("chat_missing_messages", CODE_INVALID_REQUEST),
        ],
    )
    def test_error_envelopes_reach_the_caller_with_their_code(
        self,
        vectors: dict[str, Any],
        stub: StubGateway,
        case_name: str,
        expected_code: str,
    ) -> None:
        entry = case(vectors, case_name)
        gateway = SDKGateway(GatewayConfig(url=stub.url))

        with pytest.raises(GatewayError) as raised:
            gateway.chat(_request(entry["request"]["body"]))

        assert raised.value.code == expected_code
        # The fixture's status and the code must agree with the contract's
        # table: a code mapped to the wrong status would still pass a body
        # check and still be wrong.
        assert entry["expect"]["status"] == CONTRACT_STATUS[expected_code]
        assert raised.value.message

    def test_the_bearer_token_is_sent_when_configured(self, stub: StubGateway) -> None:
        gateway = SDKGateway(GatewayConfig(url=stub.url, token="secret-token"))

        gateway.providers()

        assert stub.requests[-1].authorization == "Bearer secret-token"


class TestSovereigntyInvariants:
    def test_a_public_provider_is_never_contacted_without_the_opt_in(
        self, stub: StubGateway
    ) -> None:
        config = GatewayConfig(
            url=stub.url, provider="openai", model="gpt", allow_public=False
        )

        outcome = build_triage(
            config, client_factory=lambda cfg: SDKGateway(cfg)
        ).judge([Finding(dedup_key="a", asset_value="api.example.com")])

        assert outcome.skipped
        assert outcome.skip_reason is SkipReason.PUBLIC_EGRESS_DISABLED
        # Refused is not enough: nothing may be sent at all.
        assert stub.chat_requests == []

    def test_a_refusal_is_passed_through_and_not_retried(
        self, stub: StubGateway
    ) -> None:
        # allow_public is set locally, so the layer sends and the *gateway*
        # refuses. The refusal must surface unchanged.
        config = GatewayConfig(
            url=stub.url, provider="openai", model="gpt", allow_public=True
        )

        outcome = build_triage(
            config, client_factory=lambda cfg: SDKGateway(cfg)
        ).judge([Finding(dedup_key="a", asset_value="api.example.com")])

        assert outcome.skipped
        assert outcome.skip_reason is SkipReason.PUBLIC_EGRESS_DISABLED
        # Exactly one attempt: no retry, and no falling back to the private
        # provider the gateway would have accepted.
        assert len(stub.chat_requests) == 1
        assert {request.body.get("provider") for request in stub.chat_requests} == {
            "openai"
        }

    def test_the_private_provider_is_used_when_configured(
        self, stub: StubGateway
    ) -> None:
        config = GatewayConfig(url=stub.url, provider="local", model="stub")

        outcome = build_triage(
            config, client_factory=lambda cfg: SDKGateway(cfg)
        ).judge([Finding(dedup_key="a", asset_value="api.example.com")])

        # The stub replies with fixed text rather than JSON verdicts, so no
        # verdict is parsed — the point here is that the call was made and
        # went to the configured private provider.
        assert not outcome.skipped
        assert stub.chat_requests
        assert {request.body.get("provider") for request in stub.chat_requests} == {
            "local"
        }

    def test_every_request_goes_to_the_configured_gateway(
        self, stub: StubGateway
    ) -> None:
        config = GatewayConfig(url=stub.url, provider="local", model="stub")

        build_triage(config, client_factory=lambda cfg: SDKGateway(cfg)).judge(
            [Finding(dedup_key="a", asset_value="api.example.com")]
        )

        # Everything the layer sent arrived here, at the gateway the operator
        # configured. Nothing went anywhere else.
        assert stub.requests
        assert all(request.path.startswith("/v1/ai/") for request in stub.requests)


class TestNoVendorReachesTheLayer:
    """The rule that a model call only ever leaves through the gateway."""

    FORBIDDEN: ClassVar[frozenset[str]] = frozenset(
        {
            "openai",
            "anthropic",
            "google",
            "cohere",
            "mistralai",
            "litellm",
            "langchain",
            "transformers",
            "requests",
            "urllib",
            "urllib3",
            "http",
            "socket",
            "httpx",
        }
    )

    def _imports(self, path: Path) -> set[str]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules.add(node.module.split(".")[0])

        return modules

    def test_no_module_imports_a_model_vendor_or_its_own_transport(self) -> None:
        # The layer must not be able to reach a model except through the
        # gateway, and must not grow its own HTTP client on the side. Both
        # would be easy to add by accident and hard to notice in review.
        source = Path(__file__).parent.parent / "src" / "surfacematrix_triage"

        offenders = {}
        for module in sorted(source.glob("*.py")):
            forbidden = self._imports(module) & self.FORBIDDEN
            if forbidden:
                offenders[module.name] = sorted(forbidden)

        assert offenders == {}, f"forbidden imports: {offenders}"

    def test_only_the_adapter_imports_the_sdk(self) -> None:
        # One reviewable seam: if the SDK is imported anywhere else, a model
        # call can be made from somewhere that was never reviewed for it.
        source = Path(__file__).parent.parent / "src" / "surfacematrix_triage"

        importers = [
            module.name
            for module in sorted(source.glob("*.py"))
            if "matrix_sdk" in self._imports(module)
        ]

        assert importers == ["client.py"]


def _request(body: dict[str, Any]) -> ChatRequest:
    """Build a chat request from a fixture case body."""
    return ChatRequest(
        provider=str(body.get("provider", "")),
        model=str(body.get("model", "")),
        messages=[
            Message(role=str(message["role"]), content=str(message["content"]))
            for message in body.get("messages", [])
        ],
    )
