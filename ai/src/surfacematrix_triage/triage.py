# SPDX-License-Identifier: Apache-2.0
"""The triage contract and its degraded implementation.

`TriageResult` mirrors the data-model's TriageResult entity so a verdict can
be persisted unchanged once M3's store grows a surface for it.

This module deliberately contains no model call. The gateway-backed
implementation arrives with #20 (denoising, false-positive confidence) and
#21 (ownership guess, remediation draft); what lives here is the seam they
plug into and the behaviour when they are absent.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

from surfacematrix_triage.config import GatewayConfig


class SkipReason(StrEnum):
    """Why triage did not run.

    A skip is reported, never silent: an operator reading a scan has to be
    able to tell "the AI found nothing to flag" from "the AI never ran".
    """

    NOT_CONFIGURED = "not-configured"
    PUBLIC_EGRESS_DISABLED = "public-egress-disabled"
    UNKNOWN_PROVIDER = "unknown-provider"
    GATEWAY_UNAVAILABLE = "gateway-unavailable"


@dataclass(frozen=True)
class TriageResult:
    """One finding's AI verdict.

    Fields mirror the data-model TriageResult entity. `replay_id` is the
    gateway's audit handle; without it a verdict cannot be reviewed later, so
    a result that claims to come from a model must carry one.
    """

    dedup_key: str
    is_duplicate: bool = False
    false_positive_confidence: float | None = None
    ownership_guess: str = ""
    # The data-model TriageResult has no field for this (v0.1.0 and v0.2.0
    # alike), so it is reported but not persistable yet. Raised with Root
    # alongside the other contract gaps rather than smuggled into another
    # field.
    ownership_confidence: float | None = None
    remediation_draft: str = ""
    model: str = ""
    prompt_version: str = ""
    replay_id: str = ""

    def __post_init__(self) -> None:
        """Reject a result that cannot be audited or scored."""
        if self.false_positive_confidence is not None and not (
            0.0 <= self.false_positive_confidence <= 1.0
        ):
            message = (
                "false_positive_confidence must be within 0..1, "
                f"got {self.false_positive_confidence}"
            )
            raise ValueError(message)

        if self.ownership_confidence is not None and not (
            0.0 <= self.ownership_confidence <= 1.0
        ):
            message = (
                "ownership_confidence must be within 0..1, "
                f"got {self.ownership_confidence}"
            )
            raise ValueError(message)

        derived_from_model = bool(
            self.model or self.ownership_guess or self.remediation_draft
        )
        if derived_from_model and not self.replay_id:
            message = (
                f"triage result for {self.dedup_key} has no replay_id to audit it by"
            )
            raise ValueError(message)


@dataclass(frozen=True)
class TriageOutcome:
    """What a triage run produced, including the case where it produced nothing."""

    results: list[TriageResult] = field(default_factory=list)
    skipped: bool = False
    skip_reason: SkipReason | None = None
    detail: str = ""

    @property
    def note(self) -> str:
        """A one-line explanation for the scan's summary."""
        if not self.skipped:
            return f"AI triage judged {len(self.results)} findings"

        reason = self.skip_reason.value if self.skip_reason else "unknown"
        if self.detail:
            return f"AI triage skipped ({reason}): {self.detail}"

        return f"AI triage skipped ({reason})"


@dataclass(frozen=True)
class Finding:
    """The finding fields triage reads.

    A narrow view on purpose: it is the whole set of scan data that can reach
    a model, so widening it is a visible change rather than an accident.
    """

    dedup_key: str
    title: str = ""
    kind: str = ""
    severity_raw: str = ""
    template_id: str = ""
    cve: str = ""
    asset_value: str = ""
    matched_at: str = ""
    tier: str = ""
    score: float = 0.0


class Triage(Protocol):
    """Judge a batch of findings."""

    def judge(self, findings: list[Finding]) -> TriageOutcome:
        """Return a verdict per finding, or an outcome explaining the skip."""
        ...


@dataclass(frozen=True)
class DisabledTriage:
    """Triage that never calls a model.

    This is the default. It is also the failure mode: when the gateway is not
    configured, refuses public egress, or is unreachable, the layer degrades
    to this and the scan keeps its findings exactly as they were.
    """

    reason: SkipReason = SkipReason.NOT_CONFIGURED
    detail: str = ""

    def judge(self, findings: list[Finding]) -> TriageOutcome:
        """Skip every finding, saying why."""
        del findings  # No finding leaves the process on this path.

        return TriageOutcome(skipped=True, skip_reason=self.reason, detail=self.detail)


def build_triage(
    config: GatewayConfig,
    client_factory: Callable[[GatewayConfig], object] | None = None,
    draft_count: int = 10,
) -> Triage:
    """Choose an implementation for the given configuration.

    Selecting here rather than at every call site keeps one answer to "is
    triage on", and keeps the degraded path on the same code the configured
    path falls back to. `client_factory` is injected by tests so no test
    needs a gateway.
    """
    if not config.is_configured:
        return DisabledTriage(
            reason=SkipReason.NOT_CONFIGURED,
            detail="set " + ", ".join(config.missing()),
        )

    # Imported here: the SDK is only needed once a gateway is configured, so
    # an unconfigured install neither imports it nor fails without it.
    from surfacematrix_triage.advise import AdviceTriage, ChainedTriage
    from surfacematrix_triage.client import SDKUnavailableError, build_client
    from surfacematrix_triage.denoise import DenoiseTriage
    from surfacematrix_triage.gateway import GatewayClient, GatewayError

    factory = client_factory or build_client
    try:
        client = factory(config)
    except (SDKUnavailableError, GatewayError) as error:
        return DisabledTriage(
            reason=SkipReason.GATEWAY_UNAVAILABLE,
            detail=str(error),
        )

    if not isinstance(client, GatewayClient):
        return DisabledTriage(
            reason=SkipReason.GATEWAY_UNAVAILABLE,
            detail="the configured client does not implement the gateway protocol",
        )

    return ChainedTriage(
        stages=(
            DenoiseTriage(client=client, config=config),
            AdviceTriage(client=client, config=config, draft_count=draft_count),
        )
    )
