# SPDX-License-Identifier: Apache-2.0
"""Ownership guessing and remediation drafting, through the gateway.

This is the half of triage that produces text a human will act on: who
probably owns an asset, and what to do about the exposures that rank highest.

Two limits are deliberate. Drafts are written only for the top exposures,
because a draft for every finding costs tokens nobody reads. And the output is
remediation only: the prompt says so, and a draft that reads like exploitation
instructions is dropped rather than shown. That guard is shallow by nature —
the model and the gateway are where content policy belongs — but a defensive
tool should not be the thing that hands someone an exploit.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from surfacematrix_triage.config import PROMPT_VERSION, GatewayConfig
from surfacematrix_triage.denoise import (
    DEFAULT_TEMPERATURE,
    _extract_entries,
    _skip_for,
    check_provider,
)
from surfacematrix_triage.gateway import (
    ChatRequest,
    GatewayClient,
    GatewayError,
    Message,
)
from surfacematrix_triage.triage import (
    Finding,
    SkipReason,
    Triage,
    TriageOutcome,
    TriageResult,
)

# How many of the ranked exposures get a remediation draft. The scan hands
# findings over in ranked order, so this is "the ones worth fixing first".
DEFAULT_DRAFT_COUNT = 10

OWNERSHIP_PROMPT = """\
You are helping a defensive security team attribute assets to their likely
owners inside an organisation.

For each asset you are given, guess the team or function that most likely owns
it, from naming conventions and the services observed on it.

Rules:
- Guess a team or function, never a named person: this is inventory
  attribution, not identification of individuals.
- confidence is 0.0 to 1.0. If the name gives you nothing, say so with a low
  confidence rather than inventing a plausible team.
- Judge only the assets given. Never invent an asset.
- Reply with a JSON array and nothing else, one object per asset, each with
  keys: asset_value, owner_guess, confidence, rationale.\
"""

REMEDIATION_PROMPT = """\
You are drafting remediation guidance for a defensive security team.

For each exposure you are given, write what the owning team should do to fix
it.

Rules:
- Remediation only. Never include exploitation steps, payloads, proof of
  concept code, or instructions for reaching the exposure.
- Be concrete and short: the configuration, patch or control to change, in a
  few sentences. If the finding is too vague to act on, say what evidence
  would be needed instead.
- Judge only the exposures given. Never invent a dedup_key.
- Reply with a JSON array and nothing else, one object per exposure, each with
  keys: dedup_key, remediation.\
"""

# Markers of exploitation instructions rather than remediation. Deliberately
# few and unambiguous: a broad filter would strip legitimate advice ("disable
# the /admin endpoint"), and a security tool that quietly mangles its own
# remediation text would be worse than one that occasionally drops a draft.
_EXPLOIT_MARKERS = (
    re.compile(r"\bproof[- ]of[- ]concept\b", re.IGNORECASE),
    re.compile(r"\bexploit (?:this|it|the)\b", re.IGNORECASE),
    re.compile(r"\bto exploit\b", re.IGNORECASE),
    re.compile(r"\breverse shell\b", re.IGNORECASE),
    re.compile(r"\bnc\s+-e\b", re.IGNORECASE),
    re.compile(r"\bunion\s+select\b", re.IGNORECASE),
)


def reads_like_exploitation(text: str) -> bool:
    """Report whether a draft reads as exploitation rather than remediation."""
    return any(marker.search(text) for marker in _EXPLOIT_MARKERS)


@dataclass(frozen=True)
class AdviceTriage:
    """Gateway-backed ownership guessing and remediation drafting."""

    client: GatewayClient
    config: GatewayConfig
    draft_count: int = DEFAULT_DRAFT_COUNT
    temperature: float = DEFAULT_TEMPERATURE

    def judge(self, findings: list[Finding]) -> TriageOutcome:
        """Guess ownership and draft remediation, or explain the skip."""
        if not findings:
            return TriageOutcome(results=[])

        refusal = check_provider(self.client, self.config)
        if refusal is not None:
            return refusal

        try:
            ownership = self._guess_ownership(findings)
            drafts = self._draft_remediation(findings[: max(0, self.draft_count)])
        except GatewayError as error:
            return _skip_for(error)

        results = []
        for finding in findings:
            owner, confidence, replay_id = ownership.get(
                finding.asset_value, ("", None, "")
            )
            draft, draft_replay = drafts.get(finding.dedup_key, ("", ""))
            if not owner and not draft:
                continue

            results.append(
                TriageResult(
                    dedup_key=finding.dedup_key,
                    ownership_guess=owner,
                    ownership_confidence=confidence,
                    remediation_draft=draft,
                    model=self.config.model,
                    prompt_version=PROMPT_VERSION,
                    # Either call can be the one that produced this text; the
                    # draft's handle is the more useful of the two to keep.
                    replay_id=draft_replay or replay_id,
                )
            )

        return TriageOutcome(results=results)

    def _guess_ownership(
        self, findings: list[Finding]
    ) -> dict[str, tuple[str, float | None, str]]:
        """Ask for one ownership guess per distinct asset."""
        assets = _distinct_assets(findings)
        if not assets:
            return {}

        response = self.client.chat(
            self._request(
                OWNERSHIP_PROMPT,
                json.dumps(
                    [{"asset_value": asset} for asset in assets], ensure_ascii=False
                ),
            )
        )

        entries = _extract_entries(response.content) or []
        guesses: dict[str, tuple[str, float | None, str]] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue

            asset = str(entry.get("asset_value", ""))
            if asset not in assets:
                # The model must not attribute assets it was never shown.
                continue

            owner = str(entry.get("owner_guess", "")).strip()
            if not owner:
                continue

            guesses[asset] = (
                owner,
                _confidence(entry.get("confidence")),
                response.replay_id,
            )

        return guesses

    def _draft_remediation(self, findings: list[Finding]) -> dict[str, tuple[str, str]]:
        """Ask for a remediation draft per top exposure."""
        if not findings:
            return {}

        response = self.client.chat(
            self._request(REMEDIATION_PROMPT, _render_exposures(findings))
        )

        asked = {finding.dedup_key for finding in findings}
        entries = _extract_entries(response.content) or []
        drafts: dict[str, tuple[str, str]] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue

            dedup_key = str(entry.get("dedup_key", ""))
            if dedup_key not in asked:
                continue

            draft = str(entry.get("remediation", "")).strip()
            if not draft or reads_like_exploitation(draft):
                # Dropped rather than shown: a defensive tool should not be
                # the thing that hands someone exploitation steps.
                continue

            drafts[dedup_key] = (draft, response.replay_id)

        return drafts

    def _request(self, system: str, user: str) -> ChatRequest:
        """Build one chat request."""
        return ChatRequest(
            provider=self.config.provider,
            model=self.config.model,
            messages=[
                Message(role="system", content=system),
                Message(role="user", content=user),
            ],
            temperature=self.temperature,
        )


def _distinct_assets(findings: list[Finding]) -> list[str]:
    """List the assets to attribute, in first-seen order."""
    seen: dict[str, None] = {}
    for finding in findings:
        if finding.asset_value:
            seen.setdefault(finding.asset_value, None)

    return list(seen)


def _render_exposures(findings: list[Finding]) -> str:
    """Render the exposures a draft is wanted for."""
    return json.dumps(
        [
            {
                "dedup_key": finding.dedup_key,
                "title": finding.title,
                "kind": finding.kind,
                "severity_raw": finding.severity_raw,
                "template_id": finding.template_id,
                "cve": finding.cve,
                "asset_value": finding.asset_value,
                "tier": finding.tier,
                "score": finding.score,
            }
            for finding in findings
        ],
        ensure_ascii=False,
        indent=2,
    )


def _confidence(value: object) -> float | None:
    """Read a confidence, rejecting anything outside 0..1."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None

    number = float(value)
    if not (0.0 <= number <= 1.0):
        return None

    return number


# Skips that end the chain rather than letting the next stage try. These are
# decisions, not outages: retrying them sends requests that were already
# refused.
_REFUSALS = frozenset({SkipReason.PUBLIC_EGRESS_DISABLED, SkipReason.UNKNOWN_PROVIDER})


@dataclass(frozen=True)
class ChainedTriage:
    """Run several triage stages and merge their verdicts per finding.

    Merging rather than replacing means a stage that skips does not erase what
    another produced: denoising can be unavailable while drafting works, and
    the operator still gets what could be obtained.
    """

    stages: tuple[Triage, ...]

    def judge(self, findings: list[Finding]) -> TriageOutcome:
        """Run every stage, merging results and carrying forward any skip."""
        merged: dict[str, TriageResult] = {}
        skips: list[TriageOutcome] = []

        for stage in self.stages:
            outcome = stage.judge(findings)
            if outcome.skipped:
                skips.append(outcome)
                if outcome.skip_reason in _REFUSALS:
                    # A refusal stops the chain. A later stage re-attempting
                    # what was just refused would turn one refusal into
                    # several requests, which is the opposite of passing it
                    # through — and for a public-egress refusal it would mean
                    # more attempts to send data the operator forbade.
                    break

                # A transient failure does not: the gateway may answer the
                # next stage, and the operator gets what could be obtained.
                continue

            for result in outcome.results:
                existing = merged.get(result.dedup_key)
                merged[result.dedup_key] = (
                    _merge(existing, result) if existing else result
                )

        if not merged and skips:
            # Nothing was produced at all, so report the first reason.
            return skips[0]

        results = [merged[key] for key in merged]
        if skips:
            first = skips[0]

            return TriageOutcome(
                results=results,
                skipped=False,
                detail=f"partial: {first.note}",
            )

        return TriageOutcome(results=results)


def _merge(existing: TriageResult, incoming: TriageResult) -> TriageResult:
    """Combine two verdicts for the same finding, keeping what each supplied."""
    return TriageResult(
        dedup_key=existing.dedup_key,
        is_duplicate=existing.is_duplicate or incoming.is_duplicate,
        false_positive_confidence=(
            existing.false_positive_confidence
            if existing.false_positive_confidence is not None
            else incoming.false_positive_confidence
        ),
        ownership_guess=existing.ownership_guess or incoming.ownership_guess,
        ownership_confidence=(
            existing.ownership_confidence
            if existing.ownership_confidence is not None
            else incoming.ownership_confidence
        ),
        remediation_draft=existing.remediation_draft or incoming.remediation_draft,
        model=existing.model or incoming.model,
        prompt_version=existing.prompt_version or incoming.prompt_version,
        replay_id=existing.replay_id or incoming.replay_id,
    )
