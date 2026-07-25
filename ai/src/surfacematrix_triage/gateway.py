# SPDX-License-Identifier: Apache-2.0
"""The Matrix AI Gateway surface this layer is allowed to use.

These types mirror ai-gateway v0.1.0 (`/v1/ai`). They are declared as a
protocol rather than imported from a client so the triage layer is complete
and testable before the client is wired in, and so the seam where a model call
happens stays a single, reviewable interface.

The one rule that matters here is data sovereignty: the gateway refuses a
public provider unless the operator enabled it, and a client must not attempt
to work around that. This package therefore has no code path that retries,
rewrites or downgrades such a refusal — it reports it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

# Stable error codes from the contract's error envelope.
CODE_INVALID_REQUEST = "invalid_request"
CODE_UNKNOWN_PROVIDER = "unknown_provider"
CODE_PUBLIC_EGRESS_DISABLED = "public_egress_disabled"


@dataclass(frozen=True)
class Provider:
    """A configured BYO-model provider."""

    name: str
    public: bool


@dataclass(frozen=True)
class Message:
    """One chat message. Role is one of system, user or assistant."""

    role: str
    content: str


@dataclass(frozen=True)
class Usage:
    """Best-effort token accounting; the contract allows zeros."""

    prompt_tokens: int = 0
    completion_tokens: int = 0


@dataclass(frozen=True)
class ChatRequest:
    """A non-streaming chat completion request."""

    provider: str
    model: str
    messages: list[Message]
    temperature: float | None = None
    max_tokens: int | None = None


@dataclass(frozen=True)
class ChatResponse:
    """A chat completion.

    `replay_id` is the audit handle: it is what makes a model-derived verdict
    reviewable afterwards, so it is carried into every triage result rather
    than logged and forgotten.
    """

    provider: str
    model: str
    content: str
    replay_id: str
    usage: Usage = field(default_factory=Usage)


class GatewayError(Exception):
    """A gateway failure, carrying the contract's error code.

    A `public_egress_disabled` refusal is reported through this type
    unchanged. It is a decision the operator made, not a fault to route
    around.
    """

    def __init__(self, code: str, message: str) -> None:
        """Build an error from the contract's envelope fields."""
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message

    @property
    def is_public_egress_disabled(self) -> bool:
        """Report whether the gateway refused public egress."""
        return self.code == CODE_PUBLIC_EGRESS_DISABLED


@runtime_checkable
class GatewayClient(Protocol):
    """The subset of ai-gateway v0.1.0 the triage layer uses."""

    def providers(self) -> list[Provider]:
        """List the configured providers."""
        ...

    def chat(self, request: ChatRequest) -> ChatResponse:
        """Run one non-streaming chat completion."""
        ...
