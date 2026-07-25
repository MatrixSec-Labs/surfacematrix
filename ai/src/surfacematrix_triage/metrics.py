# SPDX-License-Identifier: Apache-2.0
"""Measuring denoising, against findings whose truth is known.

The PRD asks for a measurable denoise rate. A rate on its own is easy to game
— suppress everything and "noise" drops to zero — so the measurement here
always reports the number that makes the rate meaningful: how many *real*
exposures the threshold would have hidden.

`missed_exposure_rate` is the one to watch. Denoising that hides a real
exposure is worse than no denoising at all, so it belongs next to any claim
about how much noise was removed.
"""

from __future__ import annotations

from dataclasses import dataclass

from surfacematrix_triage.triage import TriageResult

# Labels a fixture carries.
LABEL_TRUE_POSITIVE = "true_positive"
LABEL_FALSE_POSITIVE = "false_positive"

# The confidence at or above which a finding would be hidden, if the operator
# asked for that. It is a reporting threshold here, not an action.
DEFAULT_THRESHOLD = 0.8


@dataclass(frozen=True)
class LabelledFinding:
    """A finding whose real status is known, for measurement."""

    dedup_key: str
    label: str

    @property
    def is_false_positive(self) -> bool:
        """Report whether this finding is known noise."""
        return self.label == LABEL_FALSE_POSITIVE


@dataclass(frozen=True)
class DenoiseMetrics:
    """How well a set of verdicts separates noise from exposures."""

    total: int
    judged: int
    threshold: float
    suppressed: int
    correctly_suppressed: int
    wrongly_suppressed: int
    false_positives: int

    @property
    def coverage(self) -> float:
        """Share of findings the model actually judged."""
        return _ratio(self.judged, self.total)

    @property
    def suppressed_ratio(self) -> float:
        """Share of findings that would be hidden at this threshold."""
        return _ratio(self.suppressed, self.total)

    @property
    def precision(self) -> float:
        """Share of hidden findings that really were noise."""
        return _ratio(self.correctly_suppressed, self.suppressed)

    @property
    def recall(self) -> float:
        """Share of the known noise that would be hidden."""
        return _ratio(self.correctly_suppressed, self.false_positives)

    @property
    def missed_exposure_rate(self) -> float:
        """Share of all findings that are real exposures this would hide.

        The number that decides whether denoising is safe to act on.
        """
        return _ratio(self.wrongly_suppressed, self.total)

    def summary(self) -> dict[str, float | int]:
        """Render the measurement for a report."""
        return {
            "total": self.total,
            "judged": self.judged,
            "coverage": round(self.coverage, 4),
            "threshold": self.threshold,
            "suppressed": self.suppressed,
            "suppressed_ratio": round(self.suppressed_ratio, 4),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "wrongly_suppressed": self.wrongly_suppressed,
            "missed_exposure_rate": round(self.missed_exposure_rate, 4),
        }


def measure(
    labelled: list[LabelledFinding],
    results: list[TriageResult],
    threshold: float = DEFAULT_THRESHOLD,
) -> DenoiseMetrics:
    """Measure verdicts against known labels.

    A finding with no verdict is never counted as suppressed: silence from the
    model is not a judgement, and treating it as one would flatter the rate.
    """
    by_key = {result.dedup_key: result for result in results if result.dedup_key}

    judged = 0
    suppressed = 0
    correctly_suppressed = 0
    wrongly_suppressed = 0
    false_positives = 0

    for finding in labelled:
        if finding.is_false_positive:
            false_positives += 1

        result = by_key.get(finding.dedup_key)
        if result is None or result.false_positive_confidence is None:
            continue

        judged += 1
        if result.false_positive_confidence < threshold:
            continue

        suppressed += 1
        if finding.is_false_positive:
            correctly_suppressed += 1
        else:
            wrongly_suppressed += 1

    return DenoiseMetrics(
        total=len(labelled),
        judged=judged,
        threshold=threshold,
        suppressed=suppressed,
        correctly_suppressed=correctly_suppressed,
        wrongly_suppressed=wrongly_suppressed,
        false_positives=false_positives,
    )


def _ratio(part: int, whole: int) -> float:
    """Divide, treating an empty denominator as zero rather than an error."""
    if whole <= 0:
        return 0.0

    return part / whole
