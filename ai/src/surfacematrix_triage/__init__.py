# SPDX-License-Identifier: Apache-2.0
"""AI triage for SurfaceMatrix.

The layer sits after discovery and ranking: it denoises engine output, judges
false-positive confidence, guesses ownership and drafts remediation. Every
model call goes through the Matrix AI Gateway — this package never talks to a
model vendor, and has no dependency that could.

Triage is optional by construction. With no gateway configured the scan's
findings pass through untouched and say so, because a scan that reports fewer
exposures when the AI is down would be worse than one that reports none.
"""

from surfacematrix_triage.config import GatewayConfig, load_config
from surfacematrix_triage.gateway import (
    ChatRequest,
    ChatResponse,
    GatewayClient,
    GatewayError,
    Message,
    Provider,
)
from surfacematrix_triage.triage import (
    DisabledTriage,
    SkipReason,
    Triage,
    TriageOutcome,
    TriageResult,
)

__all__ = [
    "ChatRequest",
    "ChatResponse",
    "DisabledTriage",
    "GatewayClient",
    "GatewayConfig",
    "GatewayError",
    "Message",
    "Provider",
    "SkipReason",
    "Triage",
    "TriageOutcome",
    "TriageResult",
    "load_config",
]
