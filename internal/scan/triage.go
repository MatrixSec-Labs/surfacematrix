// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"

	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

// applyTriage runs the AI layer over the ranked findings and annotates them.
//
// Annotation is additive: findings are never removed, reordered or re-scored
// here. Denoising says what it believes about a finding; deciding that an
// operator should not see it is a separate, explicit choice
// (Options.SuppressAbove), and even then the finding is moved rather than
// dropped.
func (pipeline *Pipeline) applyTriage(ctx context.Context, result *Result) {
	if pipeline.triage == nil {
		// No model configured. The scan is complete either way; saying so is
		// better than leaving the reader to wonder.
		result.Triage = triage.Outcome{
			Skipped:    true,
			SkipReason: triage.SkipNotConfigured,
			Detail:     "set " + triage.EnvURL + " to enable AI triage",
		}

		return
	}

	findings := make([]triage.Finding, 0, len(result.Findings))
	for _, scored := range result.Findings {
		findings = append(findings, triage.Finding{
			DedupKey:    scored.Record.DedupKey,
			Title:       scored.Record.Finding.Title,
			Kind:        string(scored.Record.Finding.Kind),
			SeverityRaw: scored.Record.Finding.Severity,
			TemplateID:  scored.Record.Finding.Template,
			CVE:         scored.Record.Finding.CVE,
			AssetValue:  scored.Record.Finding.AssetValue,
			MatchedAt:   scored.Record.Finding.MatchedAt,
			Tier:        scored.Risk.Tier.String(),
			Score:       scored.Risk.Score,
		})
	}

	outcome := pipeline.triage.Judge(ctx, findings)
	result.Triage = outcome

	verdicts := make(map[string]triage.Result, len(outcome.Results))
	for _, verdict := range outcome.Results {
		// A verdict that claims a model but carries no replay handle cannot
		// be reviewed later, so it is not shown as one.
		if !verdict.IsAuditable() {
			continue
		}
		verdicts[verdict.DedupKey] = verdict
	}

	kept := make([]ScannedFinding, 0, len(result.Findings))
	suppressed := make([]ScannedFinding, 0)
	for _, scored := range result.Findings {
		if verdict, judged := verdicts[scored.Record.DedupKey]; judged {
			copied := verdict
			scored.Triage = &copied
		}

		if pipeline.shouldSuppress(scored) {
			suppressed = append(suppressed, scored)

			continue
		}
		kept = append(kept, scored)
	}

	result.Findings = kept
	result.Suppressed = suppressed
}

// shouldSuppress reports whether the operator asked for this finding to be
// hidden. Without an explicit threshold nothing is ever hidden.
func (pipeline *Pipeline) shouldSuppress(scored ScannedFinding) bool {
	if pipeline.suppressAbove <= 0 || scored.Triage == nil {
		return false
	}
	if scored.Triage.FalsePositiveConfidence == nil {
		return false
	}

	return *scored.Triage.FalsePositiveConfidence >= pipeline.suppressAbove
}
