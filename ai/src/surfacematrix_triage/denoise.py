# SPDX-License-Identifier: Apache-2.0
"""Semantic denoising and false-positive confidence, through the gateway.

What this does: ask the model, for each finding, how confident it is that the
finding is a false positive, and whether it restates another finding.

What it does not do: act on that answer. The verdict is annotation. Whether a
low-confidence finding is hidden stays the operator's call (`--min-confidence`
at the CLI), because a model that is wrong about a real exposure would
otherwise remove it from the report — the one failure this tool must not have.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from surfacematrix_triage.config import PROMPT_VERSION, GatewayConfig
from surfacematrix_triage.gateway import (
    ChatRequest,
    ChatResponse,
    GatewayClient,
    GatewayError,
    Message,
)
from surfacematrix_triage.triage import (
    Finding,
    SkipReason,
    TriageOutcome,
    TriageResult,
)

# Findings are judged in batches: one call per finding would be slow and
# expensive, one call for everything would lose every verdict to a single
# malformed reply.
DEFAULT_BATCH_SIZE = 10

# A low temperature because this is a judgement over evidence, not a
# generation task; the same findings should get the same verdicts.
DEFAULT_TEMPERATURE = 0.1

SYSTEM_PROMPT = """\
You are triaging output from security scanners for a defensive security team.

For each finding you are given, decide:
- false_positive_confidence: 0.0 to 1.0, how confident you are that this
  finding is NOT a real exposure (1.0 = certainly a false positive).
- is_duplicate: true if this finding restates another finding in the same
  batch, false otherwise.
- rationale: one short sentence of evidence-based reasoning.

Rules:
- Judge only the findings given. Never invent a finding or a dedup_key.
- If the evidence does not support a judgement, use a confidence near 0.5 and
  say so in the rationale. Do not guess.
- Reply with a JSON array and nothing else, one object per finding, each with
  keys: dedup_key, false_positive_confidence, is_duplicate, rationale.\
"""


@dataclass(frozen=True)
class DenoiseTriage:
    """Gateway-backed denoising.

    Any gateway failure degrades to a reported skip rather than an exception:
    the scan's findings are the product, and losing them because an optional
    judgement was unavailable would be the wrong trade.
    """

    client: GatewayClient
    config: GatewayConfig
    batch_size: int = DEFAULT_BATCH_SIZE
    temperature: float = DEFAULT_TEMPERATURE
    _diagnostics: list[str] = field(default_factory=list)

    def judge(self, findings: list[Finding]) -> TriageOutcome:
        """Judge findings, or explain why none were judged."""
        if not findings:
            return TriageOutcome(results=[])

        refusal = check_provider(self.client, self.config)
        if refusal is not None:
            return refusal

        results: list[TriageResult] = []
        for batch in _batched(findings, max(1, self.batch_size)):
            try:
                response = self.client.chat(self._request(batch))
            except GatewayError as error:
                return _skip_for(error)

            results.extend(self._parse(batch, response))

        return TriageOutcome(results=results)

    def _request(self, findings: list[Finding]) -> ChatRequest:
        """Build the chat request for one batch."""
        return ChatRequest(
            provider=self.config.provider,
            model=self.config.model,
            messages=[
                Message(role="system", content=SYSTEM_PROMPT),
                Message(role="user", content=_render(findings)),
            ],
            temperature=self.temperature,
        )

    def _parse(
        self, batch: list[Finding], response: ChatResponse
    ) -> list[TriageResult]:
        """Read verdicts out of a reply, keeping only what was asked about.

        A verdict for a dedup_key that was not in the batch is dropped: the
        model must not be able to introduce judgements about findings it was
        never shown. A malformed reply yields no verdicts for that batch
        rather than invented ones.
        """
        entries = _extract_entries(response.content)
        if entries is None:
            return []

        asked = {finding.dedup_key for finding in batch}
        results = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue

            dedup_key = str(entry.get("dedup_key", ""))
            if dedup_key not in asked:
                continue

            confidence = _confidence(entry.get("false_positive_confidence"))
            if confidence is None:
                continue

            results.append(
                TriageResult(
                    dedup_key=dedup_key,
                    is_duplicate=bool(entry.get("is_duplicate", False)),
                    false_positive_confidence=confidence,
                    model=response.model,
                    prompt_version=PROMPT_VERSION,
                    replay_id=response.replay_id,
                )
            )

        return results


def check_provider(
    client: GatewayClient, config: GatewayConfig
) -> TriageOutcome | None:
    """Decline to send anything to a public provider unless enabled.

    The gateway enforces this too. Checking here means findings are never put
    on the wire to be refused, and the reason the operator sees names their own
    setting rather than an HTTP status.

    Every stage that can send goes through this. It lives here, shared, rather
    than in one stage: a stage that forgot to call it would send findings the
    operator's configuration says must not leave — which is exactly what the
    conformance suite caught when only denoising was guarded.
    """
    if config.allow_public:
        return None

    try:
        providers = {provider.name: provider for provider in client.providers()}
    except GatewayError as error:
        return _skip_for(error)

    provider = providers.get(config.provider)
    if provider is None:
        return TriageOutcome(
            skipped=True,
            skip_reason=SkipReason.UNKNOWN_PROVIDER,
            detail=f"the gateway has no provider named {config.provider!r}",
        )

    if provider.public:
        return TriageOutcome(
            skipped=True,
            skip_reason=SkipReason.PUBLIC_EGRESS_DISABLED,
            detail=(
                f"provider {provider.name!r} is public and MATRIX_AI_ALLOW_PUBLIC "
                "is not set, so no finding was sent"
            ),
        )

    return None


def _skip_for(error: GatewayError) -> TriageOutcome:
    """Map a gateway failure onto a reported skip."""
    if error.is_public_egress_disabled:
        reason = SkipReason.PUBLIC_EGRESS_DISABLED
    elif error.code == "unknown_provider":
        reason = SkipReason.UNKNOWN_PROVIDER
    else:
        reason = SkipReason.GATEWAY_UNAVAILABLE

    return TriageOutcome(skipped=True, skip_reason=reason, detail=error.message)


def _render(findings: list[Finding]) -> str:
    """Render the batch as the JSON the prompt asks the model to judge.

    Only the fields declared on Finding leave the process. Widening that view
    is a visible change to one dataclass rather than an accident here.
    """
    payload = [
        {
            "dedup_key": finding.dedup_key,
            "title": finding.title,
            "kind": finding.kind,
            "severity_raw": finding.severity_raw,
            "template_id": finding.template_id,
            "cve": finding.cve,
            "asset_value": finding.asset_value,
            "matched_at": finding.matched_at,
            "tier": finding.tier,
            "score": finding.score,
        }
        for finding in findings
    ]

    return json.dumps(payload, ensure_ascii=False, indent=2)


def _extract_entries(content: str) -> list[object] | None:
    """Find the JSON array in a reply, tolerating a fenced code block."""
    text = content.strip()
    fenced = re.search(r"```(?:json)?\s*(.+?)```", text, re.DOTALL)
    if fenced:
        text = fenced.group(1).strip()

    start = text.find("[")
    end = text.rfind("]")
    if start == -1 or end == -1 or end < start:
        return None

    try:
        parsed = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return None

    if not isinstance(parsed, list):
        return None

    return parsed


def _confidence(value: object) -> float | None:
    """Read a confidence, rejecting anything outside 0..1."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None

    number = float(value)
    if not (0.0 <= number <= 1.0):
        return None

    return number


def _batched(findings: list[Finding], size: int) -> list[list[Finding]]:
    """Split findings into batches."""
    return [findings[index : index + size] for index in range(0, len(findings), size)]
