# SPDX-License-Identifier: Apache-2.0
"""Adapter from the Matrix SDK's AI Gateway client to this layer's protocol.

This is the only module that imports the SDK. Everything else works against
the protocol in `gateway`, so the seam where a model call leaves the process
stays one reviewable file.

The import is verified rather than trusted: PyPI carries an unrelated package
also called `matrix-sdk`, so an environment that installed by name rather than
from the pinned reference would import a stranger's code. Failing loudly there
is better than sending findings to whatever that turns out to be.
"""

from __future__ import annotations

from typing import Any

from surfacematrix_triage.config import GatewayConfig
from surfacematrix_triage.gateway import (
    CODE_INVALID_REQUEST,
    ChatRequest,
    ChatResponse,
    GatewayClient,
    GatewayError,
    Provider,
    Usage,
)


class SDKUnavailableError(RuntimeError):
    """The Matrix SDK is missing, or the installed `matrix_sdk` is not it."""


def _load_sdk() -> tuple[Any, Any]:
    """Import the SDK and check it is the one this layer means."""
    try:
        from matrix_sdk import aigw, apierr
    except ImportError as error:  # pragma: no cover - environment dependent
        message = (
            "the Matrix SDK is not installed; install this package from its "
            "pinned reference (pip install -e ai) rather than installing "
            "'matrix-sdk' by name, which is a different package on PyPI"
        )
        raise SDKUnavailableError(message) from error

    expected = ("Client", "ChatRequest", "Message")
    missing = [name for name in expected if not hasattr(aigw, name)]
    if missing or not hasattr(apierr, "APIError"):
        message = (
            "the installed 'matrix_sdk' does not expose the Matrix AI Gateway "
            f"client (missing {', '.join(missing) or 'apierr.APIError'}); PyPI "
            "carries an unrelated package of the same name — install from the "
            "pinned MatrixSec-Labs reference"
        )
        raise SDKUnavailableError(message)

    return aigw, apierr


class SDKGateway:
    """The SDK client, wearing this layer's protocol."""

    def __init__(self, config: GatewayConfig) -> None:
        """Build a client for the configured gateway."""
        self._aigw, self._apierr = _load_sdk()
        self._client = self._aigw.Client(config.url, token=config.token or None)

    def providers(self) -> list[Provider]:
        """List the gateway's configured providers."""
        try:
            return [
                Provider(name=provider.name, public=provider.public)
                for provider in self._client.providers()
            ]
        except Exception as error:
            raise self._as_gateway_error(error) from error

    def chat(self, request: ChatRequest) -> ChatResponse:
        """Run one chat completion through the gateway."""
        # Validated here so a malformed request reports the contract's code
        # rather than whatever the SDK's own client-side check raises, which
        # carries no code and would surface as an internal failure.
        _validate(request)

        payload = self._aigw.ChatRequest(
            provider=request.provider,
            model=request.model,
            messages=[
                self._aigw.Message(role=message.role, content=message.content)
                for message in request.messages
            ],
            temperature=request.temperature,
            max_tokens=request.max_tokens,
        )

        try:
            response = self._client.chat(payload)
        except Exception as error:
            raise self._as_gateway_error(error) from error

        usage = getattr(response, "usage", None)

        return ChatResponse(
            provider=response.provider,
            model=response.model,
            content=response.content,
            replay_id=response.replay_id,
            usage=Usage(
                prompt_tokens=getattr(usage, "prompt_tokens", 0) or 0,
                completion_tokens=getattr(usage, "completion_tokens", 0) or 0,
            ),
        )

    def _as_gateway_error(self, error: Exception) -> GatewayError:
        """Translate an SDK failure into this layer's error.

        A gateway refusal keeps its contract code — in particular
        `public_egress_disabled`, which is the operator's data-sovereignty
        decision and must reach the caller unchanged rather than being
        flattened into a generic failure.
        """
        if isinstance(error, self._apierr.APIError):
            return GatewayError(error.code or "internal", error.message or str(error))

        return GatewayError("internal", str(error))


def _validate(request: ChatRequest) -> None:
    """Check what the contract requires of a chat request."""
    if not request.provider:
        raise GatewayError(CODE_INVALID_REQUEST, "provider is required")
    if not request.model:
        raise GatewayError(CODE_INVALID_REQUEST, "model is required")
    if not request.messages:
        raise GatewayError(CODE_INVALID_REQUEST, "messages must not be empty")

    allowed = {"system", "user", "assistant"}
    for message in request.messages:
        if message.role not in allowed:
            raise GatewayError(
                CODE_INVALID_REQUEST,
                f"message role {message.role!r} is not one of {sorted(allowed)}",
            )


def build_client(config: GatewayConfig) -> GatewayClient:
    """Build the gateway client for a configuration."""
    return SDKGateway(config)
