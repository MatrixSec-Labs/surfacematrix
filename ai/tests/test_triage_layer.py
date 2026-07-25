# SPDX-License-Identifier: Apache-2.0
"""Tests for the triage layer.

Nothing here reaches a network. The gateway is a protocol, so the tests that
need one implement it; the rest exercise the degraded path, which is the one
that runs in production until #20 and #21 land.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from surfacematrix_triage import (
    ChatRequest,
    ChatResponse,
    DisabledTriage,
    GatewayClient,
    GatewayConfig,
    GatewayError,
    Message,
    Provider,
    SkipReason,
    TriageResult,
    load_config,
)
from surfacematrix_triage.cli import main
from surfacematrix_triage.config import (
    ENV_ALLOW_PUBLIC,
    ENV_MODEL,
    ENV_PROVIDER,
    ENV_URL,
)
from surfacematrix_triage.document import DocumentError, annotate, load_findings
from surfacematrix_triage.triage import Finding, TriageOutcome, build_triage

# A real scan document, produced by the Go pipeline rather than written by
# hand, so the two sides cannot drift apart unnoticed.
SCAN_FIXTURE = Path(__file__).parent / "testdata" / "scan.json"


@pytest.fixture
def scan_document() -> dict[str, Any]:
    document: dict[str, Any] = json.loads(SCAN_FIXTURE.read_text(encoding="utf-8"))

    return document


class FakeGateway:
    """A gateway that records what it was asked, and answers."""

    def __init__(
        self,
        response: ChatResponse | None = None,
        error: GatewayError | None = None,
    ) -> None:
        self.requests: list[ChatRequest] = []
        self._response = response
        self._error = error

    def providers(self) -> list[Provider]:
        return [
            Provider(name="local", public=False),
            Provider(name="openai", public=True),
        ]

    def chat(self, request: ChatRequest) -> ChatResponse:
        self.requests.append(request)
        if self._error is not None:
            raise self._error
        assert self._response is not None
        return self._response


def test_fake_gateway_satisfies_the_protocol() -> None:
    # The protocol is the seam #20 plugs into; if a conforming double cannot
    # be written, the seam is wrong.
    assert isinstance(FakeGateway(), GatewayClient)


class TestConfig:
    def test_absent_configuration_is_not_an_error(self) -> None:
        config = load_config({})

        assert not config.is_configured
        assert config.missing() == [ENV_URL, ENV_PROVIDER, ENV_MODEL]

    def test_configured_when_url_provider_and_model_are_set(self) -> None:
        config = load_config(
            {
                ENV_URL: "http://matrixd:8080",
                ENV_PROVIDER: "local",
                ENV_MODEL: "llama3.1",
            }
        )

        assert config.is_configured
        assert config.missing() == []

    @pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on"])
    def test_public_egress_opt_in_is_explicit(self, value: str) -> None:
        assert load_config({ENV_ALLOW_PUBLIC: value}).allow_public

    @pytest.mark.parametrize("value", ["", "0", "false", "no", "maybe", "sure", "tru"])
    def test_anything_else_leaves_the_sovereign_default(self, value: str) -> None:
        # Guessing wrong here means data leaving the operator's network, so
        # only an explicit affirmative counts.
        assert not load_config({ENV_ALLOW_PUBLIC: value}).allow_public


class TestTriageResult:
    def test_a_model_derived_verdict_must_be_auditable(self) -> None:
        # Without a replay_id nobody can review why the model said this.
        with pytest.raises(ValueError, match="replay_id"):
            TriageResult(
                dedup_key="abc", model="llama3.1", remediation_draft="patch it"
            )

    def test_confidence_stays_within_range(self) -> None:
        with pytest.raises(ValueError, match=r"0\.\.1"):
            TriageResult(dedup_key="abc", false_positive_confidence=1.5)

    def test_a_verdict_with_a_replay_id_is_accepted(self) -> None:
        result = TriageResult(
            dedup_key="abc",
            model="llama3.1",
            false_positive_confidence=0.2,
            remediation_draft="rotate the credential",
            replay_id="rpl_1",
        )

        assert result.replay_id == "rpl_1"

    def test_a_plain_skip_needs_no_replay_id(self) -> None:
        assert TriageResult(dedup_key="abc").replay_id == ""


class TestDegradation:
    def test_unconfigured_gateway_skips_and_says_which_settings_are_missing(
        self,
    ) -> None:
        outcome = build_triage(GatewayConfig()).judge([Finding(dedup_key="abc")])

        assert outcome.skipped
        assert outcome.skip_reason is SkipReason.NOT_CONFIGURED
        assert ENV_URL in outcome.detail
        assert outcome.results == []

    def test_a_configured_gateway_judges_rather_than_skipping(self) -> None:
        # The client is injected: no test may depend on a gateway existing,
        # and none may reach the network to find out that one does not.
        gateway = FakeGateway(
            response=ChatResponse(
                provider="local",
                model="llama3.1",
                content='[{"dedup_key": "abc", "false_positive_confidence": 0.2}]',
                replay_id="rpl_1",
            )
        )
        outcome = build_triage(
            GatewayConfig(
                url="http://matrixd:8080", provider="local", model="llama3.1"
            ),
            client_factory=lambda _: gateway,
        ).judge([Finding(dedup_key="abc")])

        assert not outcome.skipped
        assert outcome.results[0].replay_id == "rpl_1"

    def test_a_skip_is_stated_not_implied(self) -> None:
        outcome = DisabledTriage(
            reason=SkipReason.GATEWAY_UNAVAILABLE, detail="connection refused"
        ).judge([])
        note = outcome.note

        assert "skipped" in note
        assert "gateway-unavailable" in note
        assert "connection refused" in note

    def test_no_finding_leaves_the_process_when_disabled(self) -> None:
        gateway = FakeGateway()
        outcome = DisabledTriage().judge([Finding(dedup_key="abc", title="secret")])

        assert gateway.requests == []
        assert outcome.results == []


class TestGatewayErrors:
    def test_public_egress_refusal_is_recognisable(self) -> None:
        error = GatewayError("public_egress_disabled", "public providers are disabled")

        assert error.is_public_egress_disabled
        assert "public_egress_disabled" in str(error)

    def test_other_errors_are_not_mistaken_for_it(self) -> None:
        assert not GatewayError(
            "unknown_provider", "no such provider"
        ).is_public_egress_disabled


class TestDocument:
    def test_reads_the_findings_the_go_pipeline_emits(
        self, scan_document: dict[str, Any]
    ) -> None:
        findings = load_findings(scan_document)

        assert len(findings) == 2
        assert {finding.title for finding in findings} == {
            "Exposed admin panel",
            "Apache Log4j2 RCE",
        }
        first = findings[0]
        assert first.dedup_key
        assert first.asset_value == "api.example.com"
        assert first.tier.startswith("P")
        assert first.score > 0

    def test_rejects_something_that_is_not_a_scan_document(self) -> None:
        with pytest.raises(DocumentError, match="schema_version"):
            load_findings({"findings": []})

    def test_rejects_a_schema_version_it_cannot_read(self) -> None:
        with pytest.raises(DocumentError, match="not readable"):
            load_findings({"schema_version": "9.9"})

    def test_reads_the_older_document_version(self) -> None:
        assert load_findings({"schema_version": "0.1", "findings": []}) == []

    def test_annotation_is_additive_and_does_not_mutate(
        self, scan_document: dict[str, Any]
    ) -> None:
        before = json.dumps(scan_document, sort_keys=True)
        outcome = TriageOutcome(
            results=[
                TriageResult(
                    dedup_key=scan_document["findings"][0]["dedup_key"],
                    false_positive_confidence=0.1,
                    remediation_draft="restrict the panel to the VPN",
                    model="llama3.1",
                    prompt_version="triage/v0.1",
                    replay_id="rpl_1",
                )
            ]
        )

        annotated = annotate(scan_document, outcome)

        # The scan the caller handed in is untouched.
        assert json.dumps(scan_document, sort_keys=True) == before
        # Findings are annotated, never removed or reordered: denoising says
        # what it believes, it does not hide exposures from the operator.
        assert len(annotated["findings"]) == len(scan_document["findings"])
        assert [f["dedup_key"] for f in annotated["findings"]] == [
            f["dedup_key"] for f in scan_document["findings"]
        ]
        assert annotated["findings"][0]["triage"]["replay_id"] == "rpl_1"
        assert annotated["findings"][1]["triage"] is None
        assert annotated["triage"]["ran"] is True
        assert annotated["triage"]["judged"] == 1

    def test_a_skip_reaches_the_summary_notes(
        self, scan_document: dict[str, Any]
    ) -> None:
        annotated = annotate(scan_document, DisabledTriage().judge([]))

        assert annotated["triage"]["skipped"] is True
        assert annotated["triage"]["skip_reason"] == "not-configured"
        # An operator reads summary.notes for what a scan could not do.
        assert any("triage skipped" in note for note in annotated["summary"]["notes"])


class TestCLI:
    def _run(
        self,
        tmp_path: Path,
        document: dict[str, Any],
        *args: str,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        path = tmp_path / "scan.json"
        path.write_text(json.dumps(document), encoding="utf-8")

        return subprocess.run(
            [sys.executable, "-m", "surfacematrix_triage.cli", str(path), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_passes_the_document_through_when_triage_is_unconfigured(
        self, tmp_path: Path, scan_document: dict[str, Any]
    ) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("MATRIX_AI_")}
        env["PYTHONPATH"] = str(Path(__file__).parent.parent / "src")

        completed = self._run(tmp_path, scan_document, env=env)

        # Degrading must not break a pipeline: the document still comes out
        # and the exit code stays 0.
        assert completed.returncode == 0, completed.stderr
        annotated = json.loads(completed.stdout)
        assert len(annotated["findings"]) == len(scan_document["findings"])
        assert annotated["triage"]["skipped"] is True
        assert "skipped" in completed.stderr

    def test_require_model_turns_a_skip_into_a_failure(
        self, tmp_path: Path, scan_document: dict[str, Any]
    ) -> None:
        import os

        env = {k: v for k, v in os.environ.items() if not k.startswith("MATRIX_AI_")}
        env["PYTHONPATH"] = str(Path(__file__).parent.parent / "src")

        completed = self._run(tmp_path, scan_document, "--require-model", env=env)

        assert completed.returncode == 2
        # The document is still emitted: a pipeline that wants to fail hard
        # should still be able to keep the scan.
        assert json.loads(completed.stdout)["findings"]

    def test_rejects_input_that_is_not_a_scan_document(self, tmp_path: Path) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).parent.parent / "src")
        path = tmp_path / "not-a-scan.json"
        path.write_text('{"hello": "world"}', encoding="utf-8")

        completed = subprocess.run(
            [sys.executable, "-m", "surfacematrix_triage.cli", str(path)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        assert completed.returncode == 1
        assert "schema_version" in completed.stderr

    def test_main_returns_usage_for_a_missing_file(self) -> None:
        assert main(["/nonexistent/scan.json"]) == 1


def test_message_and_chat_types_match_the_contract_shape() -> None:
    # v0.1.0: provider, model, messages[{role,content}]; response carries a
    # replay_id. If these drift the client wiring in #20 breaks silently.
    request = ChatRequest(
        provider="local",
        model="llama3.1",
        messages=[Message(role="system", content="you triage findings")],
        temperature=0.2,
    )
    response = ChatResponse(
        provider="local", model="llama3.1", content="ok", replay_id="rpl_1"
    )

    assert request.messages[0].role == "system"
    assert response.replay_id == "rpl_1"
    assert response.usage.prompt_tokens == 0
