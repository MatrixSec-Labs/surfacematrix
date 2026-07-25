# SPDX-License-Identifier: Apache-2.0
"""Tests for gateway-backed denoising and its measurement.

No test reaches a gateway. Verdicts come from a fake that returns exactly what
a test wants, which is the only way to assert on parsing, refusals and the
metric arithmetic without a model in the loop.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from surfacematrix_triage.config import PROMPT_VERSION, GatewayConfig
from surfacematrix_triage.denoise import DenoiseTriage
from surfacematrix_triage.document import suppress
from surfacematrix_triage.gateway import (
    ChatRequest,
    ChatResponse,
    GatewayError,
    Provider,
    Usage,
)
from surfacematrix_triage.metrics import (
    DEFAULT_THRESHOLD,
    LabelledFinding,
    measure,
)
from surfacematrix_triage.triage import (
    Finding,
    SkipReason,
    TriageOutcome,
    TriageResult,
    build_triage,
)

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


class TestDenoise:
    def test_verdicts_carry_the_replay_id_and_prompt_version(self) -> None:
        gateway = ScriptedGateway(replies=[verdicts(("a", 0.9), ("b", 0.1))])

        outcome = DenoiseTriage(client=gateway, config=LOCAL).judge(findings("a", "b"))

        assert not outcome.skipped
        assert [result.dedup_key for result in outcome.results] == ["a", "b"]
        # Without these a verdict cannot be audited or reproduced later.
        assert all(result.replay_id.startswith("rpl_") for result in outcome.results)
        assert all(
            result.prompt_version == PROMPT_VERSION for result in outcome.results
        )
        assert all(result.model == "llama3.1" for result in outcome.results)

    def test_findings_are_batched(self) -> None:
        gateway = ScriptedGateway(
            replies=[verdicts(("a", 0.1), ("b", 0.1)), verdicts(("c", 0.1))]
        )

        outcome = DenoiseTriage(client=gateway, config=LOCAL, batch_size=2).judge(
            findings("a", "b", "c")
        )

        assert len(gateway.requests) == 2
        assert len(outcome.results) == 3

    def test_only_the_declared_fields_leave_the_process(self) -> None:
        gateway = ScriptedGateway(replies=[verdicts(("a", 0.5))])

        DenoiseTriage(client=gateway, config=LOCAL).judge(findings("a"))

        sent = json.loads(gateway.requests[0].messages[1].content)
        assert set(sent[0]) == {
            "dedup_key",
            "title",
            "kind",
            "severity_raw",
            "template_id",
            "cve",
            "asset_value",
            "matched_at",
            "tier",
            "score",
        }

    def test_a_verdict_for_an_unasked_finding_is_dropped(self) -> None:
        # The model must not be able to introduce judgements about findings it
        # was never shown.
        gateway = ScriptedGateway(replies=[verdicts(("a", 0.9), ("smuggled", 0.99))])

        outcome = DenoiseTriage(client=gateway, config=LOCAL).judge(findings("a"))

        assert [result.dedup_key for result in outcome.results] == ["a"]

    @pytest.mark.parametrize(
        "reply",
        [
            "not json at all",
            '{"dedup_key": "a"}',
            "[",
            "",
        ],
    )
    def test_a_malformed_reply_yields_no_verdicts_rather_than_invented_ones(
        self, reply: str
    ) -> None:
        gateway = ScriptedGateway(replies=[reply])

        outcome = DenoiseTriage(client=gateway, config=LOCAL).judge(findings("a"))

        assert outcome.results == []
        assert not outcome.skipped

    def test_a_fenced_reply_is_still_read(self) -> None:
        gateway = ScriptedGateway(
            replies=["Here you go:\n```json\n" + verdicts(("a", 0.7)) + "\n```"]
        )

        outcome = DenoiseTriage(client=gateway, config=LOCAL).judge(findings("a"))

        assert outcome.results[0].false_positive_confidence == 0.7

    @pytest.mark.parametrize("confidence", [-0.1, 1.2, "high", None, True])
    def test_an_unusable_confidence_is_dropped(self, confidence: Any) -> None:
        gateway = ScriptedGateway(
            replies=[
                json.dumps(
                    [{"dedup_key": "a", "false_positive_confidence": confidence}]
                )
            ]
        )

        outcome = DenoiseTriage(client=gateway, config=LOCAL).judge(findings("a"))

        assert outcome.results == []

    def test_no_findings_means_no_call(self) -> None:
        gateway = ScriptedGateway()

        outcome = DenoiseTriage(client=gateway, config=LOCAL).judge([])

        assert gateway.requests == []
        assert outcome.results == []


class TestDataSovereignty:
    def test_a_public_provider_is_refused_before_anything_is_sent(self) -> None:
        gateway = ScriptedGateway(replies=[verdicts(("a", 0.9))])

        outcome = DenoiseTriage(client=gateway, config=PUBLIC).judge(findings("a"))

        assert outcome.skipped
        assert outcome.skip_reason is SkipReason.PUBLIC_EGRESS_DISABLED
        # The point of checking locally: nothing was put on the wire.
        assert gateway.requests == []
        assert "MATRIX_AI_ALLOW_PUBLIC" in outcome.detail

    def test_an_enabled_public_provider_is_allowed(self) -> None:
        gateway = ScriptedGateway(replies=[verdicts(("a", 0.9))])
        config = GatewayConfig(
            url="http://matrixd:8080",
            provider="openai",
            model="gpt-4o-mini",
            allow_public=True,
        )

        outcome = DenoiseTriage(client=gateway, config=config).judge(findings("a"))

        assert not outcome.skipped
        assert len(gateway.requests) == 1

    def test_a_gateway_refusal_is_passed_through_not_retried(self) -> None:
        gateway = ScriptedGateway(
            chat_error=GatewayError("public_egress_disabled", "public egress is off")
        )
        config = GatewayConfig(
            url="http://matrixd:8080",
            provider="openai",
            model="gpt-4o-mini",
            allow_public=True,
        )

        outcome = DenoiseTriage(client=gateway, config=config).judge(findings("a"))

        assert outcome.skipped
        assert outcome.skip_reason is SkipReason.PUBLIC_EGRESS_DISABLED
        # One attempt, no retry, no downgrade to another provider.
        assert len(gateway.requests) == 1

    def test_an_unknown_provider_is_named(self) -> None:
        gateway = ScriptedGateway(providers=[Provider(name="other", public=False)])

        outcome = DenoiseTriage(client=gateway, config=LOCAL).judge(findings("a"))

        assert outcome.skip_reason is SkipReason.UNKNOWN_PROVIDER
        assert "local" in outcome.detail

    def test_an_unreachable_gateway_degrades_instead_of_raising(self) -> None:
        gateway = ScriptedGateway(
            providers_error=GatewayError("internal", "connection refused")
        )

        outcome = DenoiseTriage(client=gateway, config=LOCAL).judge(findings("a"))

        assert outcome.skipped
        assert outcome.skip_reason is SkipReason.GATEWAY_UNAVAILABLE
        assert "connection refused" in outcome.detail


class TestBuildTriage:
    def test_a_configured_gateway_gets_the_denoiser(self) -> None:
        triage = build_triage(LOCAL, client_factory=lambda _: ScriptedGateway())

        assert isinstance(triage, DenoiseTriage)

    def test_a_client_that_cannot_be_built_degrades(self) -> None:
        def explode(_: GatewayConfig) -> object:
            raise GatewayError("internal", "no sdk here")

        outcome = build_triage(LOCAL, client_factory=explode).judge(findings("a"))

        assert outcome.skipped
        assert outcome.skip_reason is SkipReason.GATEWAY_UNAVAILABLE

    def test_a_client_that_is_not_a_gateway_is_refused(self) -> None:
        outcome = build_triage(LOCAL, client_factory=lambda _: object()).judge(
            findings("a")
        )

        assert outcome.skipped
        assert outcome.skip_reason is SkipReason.GATEWAY_UNAVAILABLE


class TestMetrics:
    def _labelled(self) -> list[LabelledFinding]:
        document = json.loads(LABELLED_FIXTURE.read_text(encoding="utf-8"))

        return [
            LabelledFinding(dedup_key=entry["dedup_key"], label=entry["label"])
            for entry in document["findings"]
        ]

    def test_a_perfect_denoiser_scores_perfectly(self) -> None:
        labelled = self._labelled()
        results = [
            TriageResult(
                dedup_key=finding.dedup_key,
                false_positive_confidence=0.95 if finding.is_false_positive else 0.05,
            )
            for finding in labelled
        ]

        metrics = measure(labelled, results)

        assert metrics.precision == 1.0
        assert metrics.recall == 1.0
        assert metrics.missed_exposure_rate == 0.0
        assert metrics.coverage == 1.0

    def test_suppressing_everything_does_not_look_good(self) -> None:
        # The rate on its own is gameable: this is why the measurement always
        # reports what it would have hidden.
        labelled = self._labelled()
        results = [
            TriageResult(dedup_key=finding.dedup_key, false_positive_confidence=1.0)
            for finding in labelled
        ]

        metrics = measure(labelled, results)

        assert metrics.suppressed_ratio == 1.0
        assert metrics.recall == 1.0
        # ...and the number that matters is loudly non-zero.
        assert metrics.missed_exposure_rate > 0
        assert metrics.wrongly_suppressed == 5
        assert metrics.precision < 1.0

    def test_a_silent_model_suppresses_nothing(self) -> None:
        labelled = self._labelled()

        metrics = measure(labelled, [])

        # Silence is not a judgement; counting it as one would flatter the
        # rate.
        assert metrics.judged == 0
        assert metrics.suppressed == 0
        assert metrics.coverage == 0.0

    def test_verdicts_below_the_threshold_are_not_suppressed(self) -> None:
        labelled = self._labelled()
        results = [
            TriageResult(
                dedup_key=finding.dedup_key,
                false_positive_confidence=DEFAULT_THRESHOLD - 0.01,
            )
            for finding in labelled
        ]

        metrics = measure(labelled, results)

        assert metrics.judged == len(labelled)
        assert metrics.suppressed == 0

    def test_summary_reports_the_dangerous_number(self) -> None:
        labelled = self._labelled()
        results = [
            TriageResult(dedup_key=labelled[0].dedup_key, false_positive_confidence=1.0)
        ]

        summary = measure(labelled, results).summary()

        assert "missed_exposure_rate" in summary
        assert "suppressed_ratio" in summary
        assert summary["judged"] == 1


class TestSuppression:
    def _document(self) -> dict[str, Any]:
        return {
            "schema_version": "0.2",
            "findings": [
                {"dedup_key": "a", "title": "real"},
                {"dedup_key": "b", "title": "noise"},
            ],
            "summary": {"notes": []},
        }

    def test_suppression_moves_findings_rather_than_deleting_them(self) -> None:
        outcome = TriageOutcome(
            results=[
                TriageResult(dedup_key="a", false_positive_confidence=0.1),
                TriageResult(dedup_key="b", false_positive_confidence=0.95),
            ]
        )

        filtered = suppress(self._document(), outcome, 0.8)

        assert [finding["dedup_key"] for finding in filtered["findings"]] == ["a"]
        # The evidence is still in the document: a wrong verdict costs a
        # second look, not an exposure nobody saw.
        assert [finding["dedup_key"] for finding in filtered["suppressed"]] == ["b"]
        assert filtered["triage"]["suppressed"] == 1
        assert filtered["triage"]["suppression_threshold"] == 0.8

    def test_an_unjudged_finding_is_never_suppressed(self) -> None:
        outcome = TriageOutcome(
            results=[TriageResult(dedup_key="a", false_positive_confidence=0.99)]
        )

        filtered = suppress(self._document(), outcome, 0.8)

        assert [finding["dedup_key"] for finding in filtered["findings"]] == ["b"]
        assert len(filtered["suppressed"]) == 1
