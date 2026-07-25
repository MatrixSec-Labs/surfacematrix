# SPDX-License-Identifier: Apache-2.0
"""Command line entry point.

Reads a scan document, annotates it with triage verdicts, writes it back:

    surfacematrix scan example.com --json | surfacematrix-triage > triaged.json

With no gateway configured the document passes through unchanged apart from a
note saying triage was skipped, and the exit code stays 0 — a pipeline that
broke when the optional AI was absent would make the AI mandatory in practice.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import IO, Any

from surfacematrix_triage.config import load_config
from surfacematrix_triage.document import (
    DocumentError,
    annotate,
    load_findings,
    suppress,
)
from surfacematrix_triage.triage import build_triage

# Exit codes, matching the scan command's vocabulary.
EXIT_OK = 0
EXIT_USAGE = 1
EXIT_REQUIRED_BUT_SKIPPED = 2


def main(argv: list[str] | None = None) -> int:
    """Run the triage command."""
    parser = argparse.ArgumentParser(
        prog="surfacematrix-triage",
        description=(
            "Annotate a SurfaceMatrix scan document with AI triage verdicts. "
            "Every model call goes through the Matrix AI Gateway; with no "
            "gateway configured the document passes through and says so."
        ),
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        help="scan --json document, or - for stdin (default)",
    )
    parser.add_argument(
        "--min-confidence",
        type=float,
        default=None,
        metavar="X",
        help=(
            "move findings the model is at least X confident are false "
            "positives into a 'suppressed' list. Off by default: triage "
            "annotates, and hiding an exposure stays your decision"
        ),
    )
    parser.add_argument(
        "--drafts",
        type=int,
        default=10,
        metavar="N",
        help=(
            "draft remediation for the N highest-ranked exposures (0 to turn "
            "drafting off). Ownership is still guessed for every asset"
        ),
    )
    parser.add_argument(
        "--require-model",
        action="store_true",
        help=(
            "fail instead of degrading when triage cannot run; for pipelines "
            "that would rather stop than silently ship un-triaged results"
        ),
    )
    arguments = parser.parse_args(argv)

    try:
        document = _read_document(arguments.input)
        findings = load_findings(document)
    except DocumentError as error:
        print(f"surfacematrix-triage: {error}", file=sys.stderr)

        return EXIT_USAGE
    except (OSError, json.JSONDecodeError) as error:
        print(f"surfacematrix-triage: read scan document: {error}", file=sys.stderr)

        return EXIT_USAGE

    if arguments.min_confidence is not None and not (
        0.0 <= arguments.min_confidence <= 1.0
    ):
        print(
            "surfacematrix-triage: --min-confidence must be within 0..1",
            file=sys.stderr,
        )

        return EXIT_USAGE

    outcome = build_triage(load_config(), draft_count=arguments.drafts).judge(findings)
    annotated = annotate(document, outcome)
    if arguments.min_confidence is not None:
        annotated = suppress(annotated, outcome, arguments.min_confidence)

    json.dump(annotated, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")

    if outcome.skipped:
        print(f"surfacematrix-triage: {outcome.note}", file=sys.stderr)
        if arguments.require_model:
            return EXIT_REQUIRED_BUT_SKIPPED

    return EXIT_OK


def _read_document(path: str) -> dict[str, Any]:
    """Read the scan document from a file or stdin."""
    if path == "-":
        return _decode(sys.stdin)

    with open(path, encoding="utf-8") as handle:
        return _decode(handle)


def _decode(handle: IO[str]) -> dict[str, Any]:
    """Decode a JSON object, rejecting anything else."""
    document = json.load(handle)
    if not isinstance(document, dict):
        message = "input is not a SurfaceMatrix scan document: expected an object"
        raise DocumentError(message)

    return document


if __name__ == "__main__":  # pragma: no cover - exercised through the console script
    raise SystemExit(main())
