// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

// stubTriage returns a fixed verdict per dedup key.
type stubTriage struct {
	confidence map[string]float64
	skipped    bool
	calls      int
}

func (stub *stubTriage) Judge(_ context.Context, findings []triage.Finding) triage.Outcome {
	stub.calls++
	if stub.skipped {
		return triage.Outcome{
			Skipped:    true,
			SkipReason: triage.SkipGatewayUnavailable,
			Detail:     "down",
		}
	}

	results := make([]triage.Result, 0, len(findings))
	for _, finding := range findings {
		confidence, judged := stub.confidence[finding.DedupKey]
		if !judged {
			continue
		}
		value := confidence
		results = append(results, triage.Result{
			DedupKey:                finding.DedupKey,
			FalsePositiveConfidence: &value,
			RemediationDraft:        "restrict it",
			Model:                   "llama3.1",
			ReplayID:                "rpl_1",
		})
	}

	return triage.Outcome{Results: results}
}

func triagedRunner(t *testing.T) *fixtureRunner {
	t.Helper()

	runner := goldenPathRunner()
	runner.summaries[fakeNuclei.Name()] = okSummary(fakeNuclei, discovery.Output{
		Findings: []graph.Finding{
			{
				AssetValue: "api.example.com", Kind: graph.FindingKindMisconfig,
				Template: "exposed-panel", Port: 443, Title: "Exposed admin panel",
				Severity: "high", SourceEngine: "nuclei",
			},
			{
				// Deliberately not informational: those are diagnostics now
				// and never reach the ranking, so a triage test built on one
				// would be testing the wrong thing.
				AssetValue: "api.example.com", Kind: graph.FindingKindMisconfig,
				Template: "directory-listing", Port: 443, Title: "Directory listing enabled",
				Severity: "medium", SourceEngine: "nuclei",
			},
		},
	})

	return runner
}

func TestTriageAnnotatesWithoutRemovingFindings(t *testing.T) {
	runner := triagedRunner(t)
	stub := &stubTriage{confidence: map[string]float64{}}
	result := runScanWithTriage(t, runner, stub, 0)

	if len(result.Findings) != 2 {
		t.Fatalf("findings = %d, want both kept", len(result.Findings))
	}
	if len(result.Suppressed) != 0 {
		t.Errorf("suppressed = %d, want nothing hidden by default", len(result.Suppressed))
	}
	if stub.calls != 1 {
		t.Errorf("triage calls = %d, want one", stub.calls)
	}
}

func TestTriageSuppressesOnlyWhenAsked(t *testing.T) {
	runner := triagedRunner(t)
	first := runScanWithTriage(t, runner, &stubTriage{confidence: map[string]float64{}}, 0)

	noisy := first.Findings[len(first.Findings)-1].Record.DedupKey
	stub := &stubTriage{confidence: map[string]float64{noisy: 0.95}}

	// Without a threshold the verdict is annotation only.
	annotated := runScanWithTriage(t, triagedRunner(t), stub, 0)
	if len(annotated.Suppressed) != 0 {
		t.Errorf("suppressed = %d, want annotation only", len(annotated.Suppressed))
	}
	var judged bool
	for _, finding := range annotated.Findings {
		if finding.Record.DedupKey == noisy && finding.Triage != nil {
			judged = true
		}
	}
	if !judged {
		t.Error("the verdict did not reach the finding")
	}

	// With one, the finding is moved rather than deleted.
	hidden := runScanWithTriage(t, triagedRunner(t), stub, 0.8)
	if len(hidden.Suppressed) != 1 || hidden.Suppressed[0].Record.DedupKey != noisy {
		t.Fatalf("suppressed = %+v, want the noisy finding moved", hidden.Suppressed)
	}
	if len(hidden.Findings)+len(hidden.Suppressed) != 2 {
		t.Error("a finding disappeared instead of moving")
	}
}

func TestTriageSkipIsReported(t *testing.T) {
	result := runScanWithTriage(t, triagedRunner(t), &stubTriage{skipped: true}, 0)

	if !result.Triage.Skipped {
		t.Fatal("outcome does not report the skip")
	}
	// An operator has to be able to tell "flagged nothing" from "never ran".
	if !containsSubstring(result.Summary().Notes, "triage skipped") {
		t.Errorf("notes = %v, want the skip reported", result.Summary().Notes)
	}
}

func TestTriageIsOffWithoutALayer(t *testing.T) {
	result := runScanWithTriage(t, triagedRunner(t), nil, 0)

	if !result.Triage.Skipped || result.Triage.SkipReason != triage.SkipNotConfigured {
		t.Errorf("outcome = %+v, want a not-configured skip", result.Triage)
	}
	if !strings.Contains(result.Triage.Detail, triage.EnvURL) {
		t.Errorf("detail = %q, want it to say how to enable triage", result.Triage.Detail)
	}
}

// TestUnauditableVerdictIsNotShown covers the rule that a verdict claiming a
// model but carrying no replay handle cannot be reviewed, so it is not shown.
func TestUnauditableVerdictIsNotShown(t *testing.T) {
	result := runScanWithTriage(t, triagedRunner(t), unauditableTriage{}, 0)

	for _, finding := range result.Findings {
		if finding.Triage != nil {
			t.Errorf("finding %q carries an unauditable verdict", finding.Record.DedupKey)
		}
	}
}

type unauditableTriage struct{}

func (unauditableTriage) Judge(_ context.Context, findings []triage.Finding) triage.Outcome {
	results := make([]triage.Result, 0, len(findings))
	for _, finding := range findings {
		results = append(results, triage.Result{
			DedupKey:         finding.DedupKey,
			Model:            "llama3.1",
			RemediationDraft: "do something",
		})
	}

	return triage.Outcome{Results: results}
}

func runScanWithTriage(
	t *testing.T,
	runner *fixtureRunner,
	layer triage.Triage,
	suppressAbove float64,
) Result {
	t.Helper()

	pipeline := New(Options{
		Engines:       fakeEngineSet(),
		Runner:        runner,
		Now:           steppingClock(),
		Triage:        layer,
		SuppressAbove: suppressAbove,
	})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	return result
}
