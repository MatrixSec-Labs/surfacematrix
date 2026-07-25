# SPDX-License-Identifier: Apache-2.0
"""Shared test doubles.

The gateway is a protocol, so a test that needs one implements it. Keeping the
double here means every suite exercises the same seam the real client plugs
into.
"""

from __future__ import annotations

import json
from pathlib import Path

from surfacematrix_triage.config import GatewayConfig
from surfacematrix_triage.gateway import (
    ChatRequest,
    ChatResponse,
    GatewayError,
    Provider,
    Usage,
)
from surfacematrix_triage.triage import Finding

LABELLED_FIXTURE = Path(__file__).parent / "testdata" / "labelled_findings.json"

LOCAL = GatewayConfig(url="http://matrixd:8080", provider="local", model="llama3.1")
PUBLIC = GatewayConfig(
    url="http://matrixd:8080", provider="openai", model="gpt-4o-mini"
)


class ScriptedGateway:
    """A gateway that answers with whatever a test scripted."""

    def __init__(
        self,
        replies: list[str] | None = None,
        providers: list[Provider] | None = None,
        chat_error: GatewayError | None = None,
        providers_error: GatewayError | None = None,
    ) -> None:
        self.requests: list[ChatRequest] = []
        self._replies = list(replies or [])
        self._providers = providers or [
            Provider(name="local", public=False),
            Provider(name="openai", public=True),
        ]
        self._chat_error = chat_error
        self._providers_error = providers_error

    def providers(self) -> list[Provider]:
        if self._providers_error is not None:
            raise self._providers_error

        return self._providers

    def chat(self, request: ChatRequest) -> ChatResponse:
        self.requests.append(request)
        if self._chat_error is not None:
            raise self._chat_error

        content = self._replies.pop(0) if self._replies else "[]"

        return ChatResponse(
            provider=request.provider,
            model=request.model,
            content=content,
            replay_id=f"rpl_{len(self.requests)}",
            usage=Usage(prompt_tokens=10, completion_tokens=5),
        )


def findings(*keys: str) -> list[Finding]:
    return [
        Finding(dedup_key=key, title=f"finding {key}", asset_value="api.example.com")
        for key in keys
    ]


def verdicts(*entries: tuple[str, float]) -> str:
    return json.dumps(
        [
            {
                "dedup_key": key,
                "false_positive_confidence": confidence,
                "is_duplicate": False,
                "rationale": "because",
            }
            for key, confidence in entries
        ]
    )
