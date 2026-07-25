// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/lifecycle"
)

// findingFixture is one exposure a fixture scan reports.
type findingFixture struct {
	template string
	port     uint16
	title    string
}

// scanWith runs the golden path with a chosen set of findings and a chosen
// clock, which is how a rescan is simulated without any network or engine.
func scanWith(
	t *testing.T,
	baseline *lifecycle.Baseline,
	at time.Time,
	fixtures ...findingFixture,
) Result {
	t.Helper()

	findings := make([]graph.Finding, 0, len(fixtures))
	for _, fixture := range fixtures {
		findings = append(findings, graph.Finding{
			AssetValue:   "api.example.com",
			Kind:         graph.FindingKindMisconfig,
			Template:     fixture.template,
			Port:         fixture.port,
			Title:        fixture.title,
			Severity:     "high",
			SourceEngine: "nuclei",
		})
	}

	runner := goldenPathRunner()
	runner.summaries[fakeNuclei.Name()] = okSummary(fakeNuclei, discovery.Output{
		Findings: findings,
	})

	clock := at
	pipeline := New(Options{
		Engines:  fakeEngineSet(),
		Runner:   runner,
		Baseline: baseline,
		Now: func() time.Time {
			now := clock
			clock = clock.Add(time.Second)

			return now
		},
	})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	return result
}

// roundTrip writes a result as JSON and reads it back as a baseline, which is
// exactly what `--json > scan.json` followed by `--baseline scan.json` does.
func roundTrip(t *testing.T, result Result) *lifecycle.Baseline {
	t.Helper()

	var document bytes.Buffer
	if err := WriteJSON(&document, result); err != nil {
		t.Fatalf("write JSON: %v", err)
	}

	baseline, err := LoadBaseline(bytes.NewReader(document.Bytes()))
	if err != nil {
		t.Fatalf("load baseline: %v", err)
	}

	return baseline
}

func stateOf(t *testing.T, result Result, template string) lifecycle.Entry {
	t.Helper()

	for _, finding := range result.Findings {
		if finding.Record.Finding.Template == template {
			return finding.Lifecycle
		}
	}
	for _, entry := range result.Fixed {
		if entry.Record.Template == template {
			return entry
		}
	}

	t.Fatalf("no finding or fixed entry for template %q", template)

	return lifecycle.Entry{}
}

var (
	scanOne   = time.Date(2026, time.July, 1, 9, 0, 0, 0, time.UTC)
	scanTwo   = time.Date(2026, time.July, 8, 9, 0, 0, 0, time.UTC)
	scanThree = time.Date(2026, time.July, 15, 9, 0, 0, 0, time.UTC)
)

// TestRescanLifecycleThroughJSONBaseline is the end-to-end acceptance case:
// three scans, communicating only through the JSON document, producing the
// four lifecycle states.
func TestRescanLifecycleThroughJSONBaseline(t *testing.T) {
	first := scanWith(t, nil, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
		findingFixture{template: "dir-listing", port: 443, title: "Directory listing"},
	)
	if first.Changes.HasBaseline {
		t.Error("the first scan claims a baseline it never had")
	}
	for _, finding := range first.Findings {
		if finding.Lifecycle.State != lifecycle.StateUnknown {
			t.Errorf("state = %q, want it unknown on a first scan", finding.Lifecycle.State)
		}
	}

	// Second scan: one persists, one is gone, one is new.
	second := scanWith(t, roundTrip(t, first), scanTwo,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
		findingFixture{template: "default-creds", port: 443, title: "Default credentials"},
	)

	if !second.Changes.HasBaseline || !second.Changes.BaselineAt.Equal(scanOne) {
		t.Fatalf("changes = %+v, want the first scan as baseline", second.Changes)
	}
	if second.Changes.New != 1 || second.Changes.Open != 1 || second.Changes.Fixed != 1 {
		t.Errorf("changes = %+v, want 1 new, 1 open, 1 fixed", second.Changes)
	}
	if got := stateOf(t, second, "exposed-panel"); got.State != lifecycle.StateOpen {
		t.Errorf("persisting exposure = %q, want open", got.State)
	}
	if got := stateOf(t, second, "default-creds"); got.State != lifecycle.StateNew {
		t.Errorf("appearing exposure = %q, want new", got.State)
	}
	gone := stateOf(t, second, "dir-listing")
	if gone.State != lifecycle.StateFixed || !gone.FixedAt.Equal(scanTwo) {
		t.Errorf("disappeared exposure = %+v, want fixed at the second scan", gone)
	}
	if gone.Record.Title != "Directory listing" {
		t.Errorf("fixed entry = %+v, want its detail preserved through JSON", gone.Record)
	}

	// Third scan: the fixed one returns, so it is a regression rather than
	// something new. This is the case that only works because the fixed entry
	// survived the JSON round trip.
	third := scanWith(t, roundTrip(t, second), scanThree,
		findingFixture{template: "dir-listing", port: 443, title: "Directory listing"},
	)

	if third.Changes.Regression != 1 {
		t.Fatalf("changes = %+v, want 1 regression", third.Changes)
	}
	returned := stateOf(t, third, "dir-listing")
	if returned.State != lifecycle.StateRegression {
		t.Errorf("returning exposure = %q, want regression", returned.State)
	}
	if returned.Regressions != 1 {
		t.Errorf("regressions = %d, want 1", returned.Regressions)
	}
	if !returned.FirstSeen.Equal(scanOne) {
		t.Errorf("first seen = %v, want the original sighting from scan one", returned.FirstSeen)
	}
	if returned.TimesSeen != 2 {
		t.Errorf("times seen = %d, want the count carried across scans", returned.TimesSeen)
	}
}

func TestRescanPortChangeIsANewExposure(t *testing.T) {
	first := scanWith(t, nil, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)
	second := scanWith(t, roundTrip(t, first), scanTwo,
		findingFixture{template: "exposed-panel", port: 8443, title: "Exposed admin panel"},
	)

	// Same template, different port: a different dedup_key, so the contract
	// says these are two exposures and the output must not pretend otherwise.
	if second.Changes.New != 1 || second.Changes.Fixed != 1 {
		t.Fatalf("changes = %+v, want the moved exposure reported as new plus fixed",
			second.Changes)
	}
	if len(second.Fixed) != 1 || second.Fixed[0].Record.Port != 443 {
		t.Errorf("fixed = %+v, want the original port reported fixed", second.Fixed)
	}
	if second.Findings[0].Lifecycle.State != lifecycle.StateNew {
		t.Errorf("state = %q, want new for the exposure on the new port",
			second.Findings[0].Lifecycle.State)
	}
}

func TestLoadBaselineRejectsUnusableDocuments(t *testing.T) {
	testCases := []struct {
		name     string
		document string
		wantErr  string
	}{
		{
			name:     "not JSON",
			document: "{ truncated",
			wantErr:  "read baseline",
		},
		{
			name:     "not a scan document",
			document: `{"findings": []}`,
			wantErr:  "no schema_version",
		},
		{
			name:     "future schema",
			document: `{"schema_version": "9.0"}`,
			wantErr:  "not readable by this build",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := LoadBaseline(strings.NewReader(testCase.document))
			if err == nil {
				t.Fatal("load succeeded, want an error")
			}
			if !strings.Contains(err.Error(), testCase.wantErr) {
				t.Errorf("error = %v, want it to mention %q", err, testCase.wantErr)
			}
		})
	}
}

// TestLoadBaselineAcceptsPreLifecycleDocument covers an operator upgrading
// mid-flight: a document written before the lifecycle existed still works as
// a baseline, its findings simply counting as already open.
func TestLoadBaselineAcceptsPreLifecycleDocument(t *testing.T) {
	document := `{
	  "schema_version": "0.1",
	  "scan": {"started_at": "2026-07-01T09:00:00Z"},
	  "findings": [
	    {"dedup_key": "abc", "asset_value": "api.example.com", "title": "Old finding",
	     "template": "exposed-panel", "port": 443}
	  ]
	}`

	baseline, err := LoadBaseline(strings.NewReader(document))
	if err != nil {
		t.Fatalf("load baseline: %v", err)
	}
	if !baseline.ScannedAt.Equal(scanOne) {
		t.Errorf("scanned at = %v, want the document timestamp", baseline.ScannedAt)
	}

	entry, ok := baseline.Entries["abc"]
	if !ok {
		t.Fatalf("baseline entries = %v, want the finding carried over", baseline.Entries)
	}
	if entry.State != lifecycle.StateOpen {
		t.Errorf("state = %q, want a pre-lifecycle finding treated as open", entry.State)
	}
	if entry.TimesSeen != 1 || !entry.FirstSeen.Equal(scanOne) {
		t.Errorf("entry = %+v, want it seeded from the document's scan time", entry)
	}
}

func TestLoadBaselineKeepsFixedEntriesFixed(t *testing.T) {
	first := scanWith(t, nil, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)
	second := scanWith(t, roundTrip(t, first), scanTwo)

	baseline := roundTrip(t, second)
	if len(baseline.Entries) != 1 {
		t.Fatalf("baseline entries = %d, want the fixed exposure remembered", len(baseline.Entries))
	}
	for _, entry := range baseline.Entries {
		if entry.State != lifecycle.StateFixed {
			t.Errorf("state = %q, want fixed", entry.State)
		}
		if !entry.FixedAt.Equal(scanTwo) {
			t.Errorf("fixed at = %v, want the scan that noticed it", entry.FixedAt)
		}
	}
}

func TestJSONDocumentCarriesLifecycle(t *testing.T) {
	first := scanWith(t, nil, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)
	second := scanWith(t, roundTrip(t, first), scanTwo,
		findingFixture{template: "default-creds", port: 443, title: "Default credentials"},
	)

	var buffer bytes.Buffer
	if err := WriteJSON(&buffer, second); err != nil {
		t.Fatalf("write JSON: %v", err)
	}

	var document map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &document); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}

	changes, _ := document["changes"].(map[string]any)
	if changes["has_baseline"] != true || changes["new"] != float64(1) || changes["fixed"] != float64(1) {
		t.Errorf("changes = %v, want the comparison reported", changes)
	}
	if changes["baseline_at"] != "2026-07-01T09:00:00Z" {
		t.Errorf("baseline_at = %v, want the baseline timestamp", changes["baseline_at"])
	}

	findings, _ := document["findings"].([]any)
	finding, _ := findings[0].(map[string]any)
	state, _ := finding["lifecycle"].(map[string]any)
	if state["state"] != "new" || state["times_seen"] != float64(1) {
		t.Errorf("lifecycle = %v, want the new state recorded", state)
	}

	fixed, _ := document["fixed"].([]any)
	if len(fixed) != 1 {
		t.Fatalf("fixed = %d, want the disappeared exposure listed", len(fixed))
	}
	entry, _ := fixed[0].(map[string]any)
	if entry["title"] != "Exposed admin panel" || entry["port"] != float64(443) {
		t.Errorf("fixed entry = %v, want its detail preserved", entry)
	}
}

func TestTableReportsChangesOnlyWithBaseline(t *testing.T) {
	first := scanWith(t, nil, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)

	var withoutBaseline bytes.Buffer
	if err := WriteTable(&withoutBaseline, first); err != nil {
		t.Fatalf("write table: %v", err)
	}
	if strings.Contains(withoutBaseline.String(), "CHANGES SINCE") {
		t.Errorf("a first scan claims to report changes:\n%s", withoutBaseline.String())
	}

	second := scanWith(t, roundTrip(t, first), scanTwo,
		findingFixture{template: "default-creds", port: 443, title: "Default credentials"},
	)

	var withBaseline bytes.Buffer
	if err := WriteTable(&withBaseline, second); err != nil {
		t.Fatalf("write table: %v", err)
	}

	rendered := withBaseline.String()
	for _, want := range []string{
		"CHANGES SINCE 2026-07-01T09:00:00Z",
		"new 1", "fixed 1",
		"Default credentials", // the new exposure
		"Exposed admin panel", // the fixed one, still described
		"LIFECYCLE",           // the findings table names the state
		"first seen 2026-07-08",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("table is missing %q:\n%s", want, rendered)
		}
	}
}
