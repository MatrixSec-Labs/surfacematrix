# SPDX-License-Identifier: Apache-2.0
"""A stand-in Matrix AI Gateway, built from the conformance fixture's config.

It exists so the real SDK client and this layer's adapter can be driven over
real HTTP without a matrixd. It implements the contract's behaviour — provider
listing, the public-egress refusal, the error envelope — from
`test_config` in the vectors, so the fixture stays the source of truth rather
than this file.

It records every request, which is what lets a test assert that nothing was
sent at all: for data sovereignty, "the call was refused" and "the call was
never made" are different guarantees, and this layer promises the second one.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass
class RecordedRequest:
    """One request the stub served."""

    method: str
    path: str
    body: dict[str, Any] = field(default_factory=dict)
    authorization: str = ""


class StubGateway:
    """A gateway serving `/v1/ai` per the conformance fixture's test_config."""

    def __init__(self, config: dict[str, Any]) -> None:
        """Build a stub from the fixture's test_config block."""
        self.providers: list[dict[str, Any]] = list(config.get("providers", []))
        self.allow_public: bool = bool(config.get("allow_public", False))
        self.stub_reply: str = str(
            config.get("stub_chat", {}).get("content", "stub-reply")
        )
        self.requests: list[RecordedRequest] = []

        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                stub._record(self, {})
                if self.path == "/v1/ai/providers":
                    stub._send(self, 200, {"providers": stub.providers})

                    return

                stub._send(self, 404, _error("not_found", "no such endpoint"))

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    body = json.loads(raw or b"{}")
                except json.JSONDecodeError:
                    body = {}
                stub._record(self, body)

                if self.path != "/v1/ai/chat":
                    stub._send(self, 404, _error("not_found", "no such endpoint"))

                    return

                stub._chat(self, body)

            def log_message(self, *args: object) -> None:
                """Stay quiet: test output is for tests."""

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        """The base URL to point a client at."""
        host, port = self._server.server_address[:2]
        if isinstance(host, bytes):  # pragma: no cover - platform dependent
            host = host.decode()

        return f"http://{host}:{port}"

    def close(self) -> None:
        """Stop serving."""
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    @property
    def chat_requests(self) -> list[RecordedRequest]:
        """Every chat request served, in order."""
        return [request for request in self.requests if request.path == "/v1/ai/chat"]

    def _record(self, handler: BaseHTTPRequestHandler, body: dict[str, Any]) -> None:
        self.requests.append(
            RecordedRequest(
                method=handler.command,
                path=handler.path,
                body=body,
                authorization=handler.headers.get("Authorization", ""),
            )
        )

    def _chat(self, handler: BaseHTTPRequestHandler, body: dict[str, Any]) -> None:
        """Answer a chat request the way the contract says to."""
        provider_name = body.get("provider")
        messages = body.get("messages")

        known = {provider["name"]: provider for provider in self.providers}
        provider = known.get(str(provider_name))
        if provider is None:
            self._send(
                handler,
                404,
                _error("unknown_provider", f"no provider named {provider_name!r}"),
            )

            return

        # The sovereignty gate is the server's job, and it is checked before
        # the request is otherwise validated.
        if provider["public"] and not self.allow_public:
            self._send(
                handler,
                403,
                _error("public_egress_disabled", "public providers are disabled"),
            )

            return

        if not isinstance(messages, list) or not messages:
            self._send(
                handler, 400, _error("invalid_request", "messages must not be empty")
            )

            return

        self._send(
            handler,
            200,
            {
                "provider": provider["name"],
                "model": body.get("model", ""),
                "content": self.stub_reply,
                "usage": {"prompt_tokens": 0, "completion_tokens": 0},
                "replay_id": f"rpl_{len(self.chat_requests)}",
            },
        )

    def _send(
        self, handler: BaseHTTPRequestHandler, status: int, body: dict[str, Any]
    ) -> None:
        payload = json.dumps(body).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)


def _error(code: str, message: str) -> dict[str, Any]:
    """The contract's error envelope."""
    return {"error": {"code": code, "message": message}}
