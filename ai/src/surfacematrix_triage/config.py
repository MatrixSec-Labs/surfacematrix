# SPDX-License-Identifier: Apache-2.0
"""Configuration for the triage layer.

Everything is read from the environment, and the absence of configuration is
a supported state rather than an error: no gateway configured means triage
skips and the scan is unaffected. That is the safe default — a security tool
that reports less when its optional AI is unreachable would be worse than one
that never had it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

# Environment variables. The URL points at a self-hosted matrixd; the token is
# read from the environment only, never a flag, because a bearer token in argv
# is visible in the process list.
ENV_URL = "MATRIX_AI_URL"
ENV_TOKEN = "MATRIX_AI_TOKEN"
ENV_PROVIDER = "MATRIX_AI_PROVIDER"
ENV_MODEL = "MATRIX_AI_MODEL"
ENV_ALLOW_PUBLIC = "MATRIX_AI_ALLOW_PUBLIC"

# Prompt version travels with every result so a verdict can be traced back to
# the wording that produced it.
PROMPT_VERSION = "triage/v0.1"


@dataclass(frozen=True)
class GatewayConfig:
    """Where the gateway is and which model to ask.

    `allow_public` mirrors the operator's intent only. The gateway itself
    enforces the boundary; this flag exists so the layer can decline to send
    anything to a public provider in the first place, and can explain why it
    declined.
    """

    url: str = ""
    token: str = ""
    provider: str = ""
    model: str = ""
    allow_public: bool = False

    @property
    def is_configured(self) -> bool:
        """Report whether enough is set to attempt triage."""
        return bool(self.url and self.provider and self.model)

    def missing(self) -> list[str]:
        """List the settings that are absent, for an actionable message."""
        absent = []
        if not self.url:
            absent.append(ENV_URL)
        if not self.provider:
            absent.append(ENV_PROVIDER)
        if not self.model:
            absent.append(ENV_MODEL)

        return absent


def load_config(environ: dict[str, str] | None = None) -> GatewayConfig:
    """Read the configuration from the environment."""
    source = os.environ if environ is None else environ

    return GatewayConfig(
        url=source.get(ENV_URL, "").strip(),
        token=source.get(ENV_TOKEN, "").strip(),
        provider=source.get(ENV_PROVIDER, "").strip(),
        model=source.get(ENV_MODEL, "").strip(),
        allow_public=_is_truthy(source.get(ENV_ALLOW_PUBLIC, "")),
    )


def _is_truthy(value: str) -> bool:
    """Interpret an opt-in flag strictly.

    Only an explicit affirmative opts in. Anything else — empty, "no",
    "maybe", a typo — leaves the data-sovereignty default in place, because
    the failure mode of guessing wrong is data leaving the operator's network.
    """
    return value.strip().lower() in {"1", "true", "yes", "on"}
