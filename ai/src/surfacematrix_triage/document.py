# SPDX-License-Identifier: Apache-2.0
"""Reading and annotating a SurfaceMatrix scan document.

The Go scan and this layer meet at one place: the JSON document `scan --json`
emits. Keeping the seam at a document rather than a live call is what lets
triage be optional, run later, run elsewhere, or not run at all, without the
scan knowing.

Annotation is additive. Findings are never removed, reordered or re-scored
here: denoising says what it believes about a finding, it does not decide on
the operator's behalf that they should not see it.
"""

from __future__ import annotations

from typing import Any

from surfacematrix_triage.triage import Finding, TriageOutcome

# The scan document versions this layer understands.
SUPPORTED_SCHEMA_VERSIONS = frozenset({"0.1", "0.2"})


class DocumentError(ValueError):
    """The input is not a scan document this layer can read."""


def load_findings(document: dict[str, Any]) -> list[Finding]:
    """Extract the finding view triage is allowed to see."""
    _check_schema(document)

    raw_findings = document.get("findings", [])
    if not isinstance(raw_findings, list):
        message = "scan document field 'findings' is not a list"
        raise DocumentError(message)

    findings = []
    for entry in raw_findings:
        if not isinstance(entry, dict):
            message = "scan document contains a finding that is not an object"
            raise DocumentError(message)

        risk = entry.get("risk") or {}
        findings.append(
            Finding(
                dedup_key=str(entry.get("dedup_key", "")),
                title=str(entry.get("title", "")),
                kind=str(entry.get("kind", "")),
                severity_raw=str(entry.get("severity_raw", "")),
                template_id=str(entry.get("template", "")),
                cve=str(entry.get("cve", "")),
                asset_value=str(entry.get("asset_value", "")),
                matched_at=str(entry.get("matched_at", "")),
                tier=str(risk.get("tier", "")) if isinstance(risk, dict) else "",
                score=_as_float(risk.get("score")) if isinstance(risk, dict) else 0.0,
            )
        )

    return findings


def annotate(document: dict[str, Any], outcome: TriageOutcome) -> dict[str, Any]:
    """Return a copy of the document carrying the triage verdicts.

    The input is not mutated: the caller keeps the scan exactly as it was,
    which matters when the annotated copy is what gets written somewhere.
    """
    _check_schema(document)

    annotated = dict(document)
    by_key = {result.dedup_key: result for result in outcome.results}

    findings = []
    for entry in annotated.get("findings", []):
        finding = dict(entry) if isinstance(entry, dict) else entry
        if isinstance(finding, dict):
            result = by_key.get(str(finding.get("dedup_key", "")))
            finding["triage"] = (
                {
                    "is_duplicate": result.is_duplicate,
                    "false_positive_confidence": result.false_positive_confidence,
                    "ownership_guess": result.ownership_guess,
                    "ownership_confidence": result.ownership_confidence,
                    "remediation_draft": result.remediation_draft,
                    "model": result.model,
                    "prompt_version": result.prompt_version,
                    "replay_id": result.replay_id,
                }
                if result is not None
                else None
            )
        findings.append(finding)

    annotated["findings"] = findings
    annotated["triage"] = {
        "ran": not outcome.skipped,
        "skipped": outcome.skipped,
        "skip_reason": outcome.skip_reason.value if outcome.skip_reason else "",
        "detail": outcome.detail,
        "judged": len(outcome.results),
        "note": outcome.note,
    }

    # The skip has to reach the same place a reader already looks for what a
    # scan could not do, not only a section they might not know about.
    summary = annotated.get("summary")
    if isinstance(summary, dict):
        summary = dict(summary)
        notes = list(summary.get("notes", []))
        if outcome.skipped:
            notes.append(outcome.note)
        summary["notes"] = notes
        annotated["summary"] = summary

    return annotated


def suppress(
    document: dict[str, Any], outcome: TriageOutcome, threshold: float
) -> dict[str, Any]:
    """Move findings the model is confident are noise into a separate list.

    Only ever called because the operator asked for it. Suppressed findings
    are moved, not deleted: the evidence stays in the document, so a wrong
    verdict costs a reader one extra look rather than an exposure they never
    saw.
    """
    filtered = dict(document)
    by_key = {
        result.dedup_key: result
        for result in outcome.results
        if result.false_positive_confidence is not None
    }

    kept = []
    suppressed = []
    for entry in filtered.get("findings", []):
        result = (
            by_key.get(str(entry.get("dedup_key", "")))
            if isinstance(entry, dict)
            else None
        )
        confidence = result.false_positive_confidence if result is not None else None
        if confidence is not None and confidence >= threshold:
            suppressed.append(entry)

            continue
        kept.append(entry)

    filtered["findings"] = kept
    filtered["suppressed"] = suppressed

    triage = dict(filtered.get("triage", {}))
    triage["suppressed"] = len(suppressed)
    triage["suppression_threshold"] = threshold
    filtered["triage"] = triage

    return filtered


def _check_schema(document: dict[str, Any]) -> None:
    """Reject anything that is not a readable scan document."""
    version = document.get("schema_version")
    if version is None:
        message = "input is not a SurfaceMatrix scan document: no schema_version"
        raise DocumentError(message)

    if str(version) not in SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(sorted(SUPPORTED_SCHEMA_VERSIONS))
        message = (
            f"scan document schema_version {version!r} is not readable by this "
            f"build (supports {supported})"
        )
        raise DocumentError(message)


def _as_float(value: object) -> float:
    """Read a score, treating anything unreadable as absent."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)

    return 0.0
