// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// mixedRunner reports one exposure alongside the informational matches a real
// template set produces on any host that answers at all.
func mixedRunner() *fixtureRunner {
	runner := goldenPathRunner()
	runner.summaries[fakeNuclei.Name()] = okSummary(fakeNuclei, discovery.Output{
		Findings: []graph.Finding{
			{
				AssetValue: "api.example.com", Kind: graph.FindingKindMisconfig,
				Template: "exposed-panel", Port: 443, Title: "Exposed admin panel",
				Severity: "high", SourceEngine: "nuclei",
			},
			{
				AssetValue: "api.example.com", Kind: graph.FindingKindInfo,
				Template: "tech-detect", Port: 443, Title: "Wappalyzer Technology Detection",
				Severity: "info", SourceEngine: "nuclei",
			},
			{
				// Filed under a real kind but rated informational: the rating
				// is what a reader goes by.
				AssetValue: "api.example.com", Kind: graph.FindingKindMisconfig,
				Template: "http-missing-security-headers", Port: 443,
				Title: "HTTP Missing Security Headers", Severity: "info",
				SourceEngine: "nuclei",
			},
		},
	})

	return runner
}

// TestInformationalMatchesAreNotFindings is the ruling: an observation is not
// a thing to fix, and filing it as one is how a findings list becomes a pile
// nobody works through.
func TestInformationalMatchesAreNotFindings(t *testing.T) {
	pipeline := New(Options{Engines: fakeEngineSet(), Runner: mixedRunner(), Now: steppingClock()})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	if len(result.Findings) != 1 {
		t.Fatalf("findings = %d, want only the exposure: %v",
			len(result.Findings), titlesOf(result))
	}
	if result.Findings[0].Record.Finding.Template != "exposed-panel" {
		t.Errorf("finding = %q, want the exposure",
			result.Findings[0].Record.Finding.Template)
	}

	// Reported, not discarded: an operator may still want the inventory
	// detail, and silently dropping engine output is its own problem.
	if len(result.Diagnostics) != 2 {
		t.Errorf("diagnostics = %d, want both informational matches", len(result.Diagnostics))
	}

	summary := result.Summary()
	if summary.Findings != 1 || summary.Diagnostics != 2 {
		t.Errorf("summary = %d findings / %d diagnostics, want 1 / 2",
			summary.Findings, summary.Diagnostics)
	}
}

// TestInformationalMatchesAreNotRankedOrStored: keeping them out of the list
// is only half of it. A diagnostic that still carried a tier, a lifecycle or
// a row in the store would be a finding wearing another name.
func TestInformationalMatchesAreNotRankedOrStored(t *testing.T) {
	clock := &scanClock{at: scanOne}
	backend := sharedStore(clock)

	pipeline := New(Options{
		Engines: fakeEngineSet(),
		Runner:  mixedRunner(),
		Store:   backend,
		Now:     clock.now,
	})

	if _, err := pipeline.Run(context.Background(), []string{"example.com"}); err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	page, err := backend.ListFindings(context.Background(), store.FindingFilter{Limit: 50})
	if err != nil {
		t.Fatalf("list stored findings: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("stored findings = %d, want only the exposure", len(page.Items))
	}
	if page.Items[0].TemplateID != "exposed-panel" {
		t.Errorf("stored finding = %q, want the exposure", page.Items[0].TemplateID)
	}
}

// TestDiagnosticsAreReportedInBothOutputs: an operator has to be able to see
// what the engines observed, in a place that cannot be mistaken for work.
func TestDiagnosticsAreReportedInBothOutputs(t *testing.T) {
	pipeline := New(Options{Engines: fakeEngineSet(), Runner: mixedRunner(), Now: steppingClock()})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	var document bytes.Buffer
	if err := WriteJSON(&document, result); err != nil {
		t.Fatalf("write JSON: %v", err)
	}

	var decoded struct {
		Findings    []map[string]any `json:"findings"`
		Diagnostics []struct {
			Title    string `json:"title"`
			Template string `json:"template"`
			Severity string `json:"severity_raw"`
		} `json:"diagnostics"`
		Summary struct {
			Findings    int `json:"findings"`
			Diagnostics int `json:"diagnostics"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(document.Bytes(), &decoded); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if len(decoded.Findings) != 1 || len(decoded.Diagnostics) != 2 {
		t.Errorf("document = %d findings / %d diagnostics, want 1 / 2",
			len(decoded.Findings), len(decoded.Diagnostics))
	}
	if decoded.Summary.Diagnostics != 2 {
		t.Errorf("summary diagnostics = %d, want 2", decoded.Summary.Diagnostics)
	}

	var table bytes.Buffer
	if err := WriteTable(&table, result); err != nil {
		t.Fatalf("write table: %v", err)
	}
	rendered := table.String()
	if !strings.Contains(rendered, "DIAGNOSTICS (2, not ranked)") {
		t.Error("the table does not report the diagnostics, or does not say they are unranked")
	}
	if !strings.Contains(rendered, "FINDINGS (1)") {
		t.Errorf("findings section does not report one finding:\n%s", rendered)
	}
}

func titlesOf(result Result) []string {
	titles := make([]string, 0, len(result.Findings))
	for _, finding := range result.Findings {
		titles = append(titles, finding.Record.Finding.Title)
	}

	return titles
}
