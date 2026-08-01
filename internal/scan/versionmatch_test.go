// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/cvematch"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/lifecycle"
)

// solrRuleset is one rule, so these tests are about the wiring rather than
// about the ruleset's contents.
func solrRuleset() cvematch.Ruleset {
	return cvematch.Ruleset{
		SchemaVersion: cvematch.RulesetVersion,
		Source:        "test ruleset",
		Rules: []cvematch.Rule{{
			Product:    "Apache Solr",
			Aliases:    []string{"solr"},
			CVE:        "CVE-2021-44228",
			Introduced: "7.4.0",
			Fixed:      "8.11.1",
			Severity:   "critical",
			Title:      "Log4Shell",
		}},
	}
}

// fingerprintedRunner is the golden path with a web probe that saw a version.
func fingerprintedRunner(webserver string, technologies ...string) *fixtureRunner {
	runner := goldenPathRunner()
	runner.summaries[fakeHTTPX.Name()] = okSummary(fakeHTTPX, discovery.Output{
		Services: []graph.Service{{
			AssetValue: "api.example.com",
			Protocol:   "tcp",
			Port:       443,
			HTTP: &graph.HTTPInfo{
				Scheme:       "https",
				URL:          "https://api.example.com",
				StatusCode:   200,
				Webserver:    webserver,
				Technologies: technologies,
			},
		}},
	})

	return runner
}

// TestVersionMatchProducesRankedFindings is the point of the feature: a
// service that announces a vulnerable version becomes a finding, and that
// finding goes through the same ranking as one a template confirmed.
func TestVersionMatchProducesRankedFindings(t *testing.T) {
	pipeline := New(Options{
		Engines: fakeEngineSet(),
		Runner:  fingerprintedRunner("nginx/1.27.5", "Apache Solr:8.11.0"),
		Matcher: cvematch.NewMatcher(solrRuleset()),
		Now:     steppingClock(),
	})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	var matched *ScannedFinding
	for index, finding := range result.Findings {
		if finding.Record.Finding.CVE == "CVE-2021-44228" {
			matched = &result.Findings[index]
		}
	}
	if matched == nil {
		t.Fatalf("no version-matched finding in %d findings", len(result.Findings))
	}

	if matched.Record.Finding.SourceEngine != cvematch.SourceEngine {
		t.Errorf("source engine = %q, want %q: a banner match must never read as a "+
			"check that ran", matched.Record.Finding.SourceEngine, cvematch.SourceEngine)
	}
	if matched.Record.Finding.AssetValue != "api.example.com" ||
		matched.Record.Finding.Port != 443 {
		t.Errorf("finding = %+v, want it on the service that announced the version",
			matched.Record.Finding)
	}
	// It has to be ranked, not merely present: an unranked finding is invisible
	// in an ordered list.
	if matched.Risk.DedupKey == "" || matched.Risk.Tier.String() == "" {
		t.Errorf("risk = %+v, want the finding ranked like any other", matched.Risk)
	}
	if !strings.Contains(matched.Record.Finding.Title, "8.11.0") {
		t.Errorf("title = %q, want the version the claim rests on",
			matched.Record.Finding.Title)
	}
}

// TestVersionMatchIsReportedAsAStage: a step that quietly adds findings is a
// step nobody can audit, and "it found nothing" has to be distinguishable
// from "it never ran".
func TestVersionMatchIsReportedAsAStage(t *testing.T) {
	t.Run("matched", func(t *testing.T) {
		pipeline := New(Options{
			Engines: fakeEngineSet(),
			Runner:  fingerprintedRunner("nginx/1.27.5", "Apache Solr:8.11.0"),
			Matcher: cvematch.NewMatcher(solrRuleset()),
			Now:     steppingClock(),
		})

		result, err := pipeline.Run(context.Background(), []string{"example.com"})
		if err != nil {
			t.Fatalf("run pipeline: %v", err)
		}

		stage := stageNamed(t, result, StageVersionMatch)
		if stage.Status != StageStatusOK || stage.Findings != 1 {
			t.Errorf("stage = %+v, want ok with one finding", stage)
		}
		if !strings.Contains(stage.Reason, "test ruleset") {
			t.Errorf("reason = %q, want the ruleset named", stage.Reason)
		}
	})

	t.Run("nothing announced a version", func(t *testing.T) {
		pipeline := New(Options{
			Engines: fakeEngineSet(),
			Runner:  fingerprintedRunner("", "Java"),
			Matcher: cvematch.NewMatcher(solrRuleset()),
			Now:     steppingClock(),
		})

		result, err := pipeline.Run(context.Background(), []string{"example.com"})
		if err != nil {
			t.Fatalf("run pipeline: %v", err)
		}

		stage := stageNamed(t, result, StageVersionMatch)
		if stage.Status != StageStatusSkippedNoInput {
			t.Errorf("stage = %+v, want it reported as having nothing to work with", stage)
		}
	})

	t.Run("disabled", func(t *testing.T) {
		pipeline := New(Options{
			Engines: fakeEngineSet(),
			Runner:  fingerprintedRunner("nginx/1.27.5", "Apache Solr:8.11.0"),
			Now:     steppingClock(),
		})

		result, err := pipeline.Run(context.Background(), []string{"example.com"})
		if err != nil {
			t.Fatalf("run pipeline: %v", err)
		}

		for _, stage := range result.Stages {
			if stage.Stage == StageVersionMatch {
				t.Errorf("stage %+v reported while version matching is off", stage)
			}
		}
		for _, finding := range result.Findings {
			if finding.Record.Finding.SourceEngine == cvematch.SourceEngine {
				t.Error("a version-matched finding appeared with the matcher disabled")
			}
		}
	})
}

// TestVersionMatchedFindingPersistsAndLives checks the parts a finding only
// gets by going through the graph: a dedup key, a lifecycle, and a place in
// the store.
func TestVersionMatchedFindingPersistsAndLives(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)
	clock.at = scanOne

	pipeline := New(Options{
		Engines: fakeEngineSet(),
		Runner:  fingerprintedRunner("nginx/1.27.5", "Apache Solr:8.11.0"),
		Matcher: cvematch.NewMatcher(solrRuleset()),
		Store:   backend,
		Now:     func() time.Time { return clock.at },
	})

	if _, err := pipeline.Run(context.Background(), []string{"example.com"}); err != nil {
		t.Fatalf("first scan: %v", err)
	}

	clock.at = scanTwo
	second, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}

	for _, finding := range second.Findings {
		if finding.Record.Finding.CVE != "CVE-2021-44228" {
			continue
		}
		// Seen before, so this is not new: version-matched findings carry a
		// history like everything else, which is what makes "still there next
		// week" answerable.
		if finding.Lifecycle.State != lifecycle.StateOpen {
			t.Errorf("lifecycle = %q, want it recognised from the first scan",
				finding.Lifecycle.State)
		}

		return
	}
	t.Fatal("the version-matched finding did not survive the rescan")
}

func stageNamed(t *testing.T, result Result, name string) StageReport {
	t.Helper()

	for _, stage := range result.Stages {
		if stage.Stage == name {
			return stage
		}
	}
	t.Fatalf("no %q stage in %+v", name, result.Stages)

	return StageReport{}
}
