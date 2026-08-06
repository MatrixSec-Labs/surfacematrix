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
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// findingFixture is one exposure a fixture scan reports.
type findingFixture struct {
	template string
	port     uint16
	title    string
	severity string
}

// scanInto runs the golden path against a store, which is how a rescan is
// simulated: the same backend carries the history from one scan to the next.
func scanInto(
	t *testing.T,
	backend store.Store,
	clock *scanClock,
	at time.Time,
	fixtures ...findingFixture,
) Result {
	t.Helper()

	clock.at = at

	findings := make([]graph.Finding, 0, len(fixtures))
	for _, fixture := range fixtures {
		severity := fixture.severity
		if severity == "" {
			severity = "high"
		}
		findings = append(findings, graph.Finding{
			AssetValue:   "api.example.com",
			Kind:         graph.FindingKindMisconfig,
			Template:     fixture.template,
			Port:         fixture.port,
			Title:        fixture.title,
			Severity:     severity,
			SourceEngine: "nuclei",
		})
	}

	runner := goldenPathRunner()
	runner.summaries[fakeNuclei.Name()] = okSummary(fakeNuclei, discovery.Output{
		Findings: findings,
	})

	elapsed := at
	pipeline := New(Options{
		Engines: fakeEngineSet(),
		Runner:  runner,
		Store:   backend,
		Now: func() time.Time {
			now := elapsed
			elapsed = elapsed.Add(time.Second)

			return now
		},
	})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	return result
}

// scanClock is the clock a rescan sequence shares: the store and the pipeline
// both read it, so a record written by one scan carries that scan's time.
type scanClock struct {
	at time.Time
}

func (clock *scanClock) now() time.Time {
	return clock.at
}

// sharedStore returns a backend on a controllable clock, so timestamps across
// a rescan sequence are exact rather than wall-clock.
func sharedStore(clock *scanClock) *store.Memory {
	return store.NewMemory(store.MemoryConfig{Now: clock.now})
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

// TestRescanLifecycleAcrossScansSharingAStore is the acceptance case: three
// scans against one backend, producing the four lifecycle states with no file
// passed between them.
func TestRescanLifecycleAcrossScansSharingAStore(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)

	first := scanInto(t, backend, clock, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
		findingFixture{template: "dir-listing", port: 443, title: "Directory listing"},
	)
	if first.Changes.HasBaseline {
		t.Error("the first scan claims a baseline, but the store was empty")
	}
	for _, finding := range first.Findings {
		if finding.Lifecycle.State != lifecycle.StateUnknown {
			t.Errorf("state = %q, want it unknown on a first scan", finding.Lifecycle.State)
		}
	}

	// Second scan: one persists, one disappears, one appears.
	second := scanInto(t, backend, clock, scanTwo,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
		findingFixture{template: "default-creds", port: 443, title: "Default credentials"},
	)

	if !second.Changes.HasBaseline {
		t.Fatal("the second scan found no history in the store")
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
	if gone.State != lifecycle.StateFixed {
		t.Errorf("disappeared exposure = %q, want fixed", gone.State)
	}
	if gone.Record.Title != "Directory listing" {
		t.Errorf("fixed entry = %+v, want its detail read back from the store", gone.Record)
	}

	// Third scan: the fixed one returns. This only reads as a regression
	// because the store kept it as fixed instead of forgetting it.
	third := scanInto(t, backend, clock, scanThree,
		findingFixture{template: "dir-listing", port: 443, title: "Directory listing"},
	)

	if third.Changes.Regression != 1 {
		t.Fatalf("changes = %+v, want 1 regression", third.Changes)
	}
	returned := stateOf(t, third, "dir-listing")
	if returned.State != lifecycle.StateRegression {
		t.Errorf("returning exposure = %q, want regression", returned.State)
	}
	// The store owns first_seen, so the original sighting survives rescans
	// without any file carrying it.
	if !returned.FirstSeen.Equal(scanOne) {
		t.Errorf("first seen = %v, want the first scan %v", returned.FirstSeen, scanOne)
	}
}

func TestRerunningTheSameJobIsIdempotent(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)
	fixture := findingFixture{
		template: "exposed-panel", port: 443, title: "Exposed admin panel",
	}

	first := scanInto(t, backend, clock, scanOne, fixture)
	second := scanInto(t, backend, clock, scanTwo, fixture)

	if len(first.Findings) != 1 || len(second.Findings) != 1 {
		t.Fatalf("findings per run = %d/%d, want one each", len(first.Findings), len(second.Findings))
	}
	if second.Changes.New != 0 || second.Changes.Changed != 0 ||
		second.Changes.Open != 1 || second.Changes.Unchanged != 1 {
		t.Errorf("second changes = %+v, want one unchanged exposure", second.Changes)
	}
	if second.Findings[0].Lifecycle.State != lifecycle.StateOpen {
		t.Errorf("second state = %q, want open/unchanged",
			second.Findings[0].Lifecycle.State)
	}

	page, err := backend.ListFindings(context.Background(), store.FindingFilter{})
	if err != nil {
		t.Fatalf("list stored findings: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("stored findings = %d, want one deduplicated exposure", len(page.Items))
	}
}

func TestPostureMovementAppearsInScanOutputs(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)
	first := findingFixture{
		template: "exposed-panel", port: 443, title: "Exposed admin panel", severity: "low",
	}
	moved := first
	moved.severity = "critical"

	scanInto(t, backend, clock, scanOne, first)
	second := scanInto(t, backend, clock, scanTwo, moved)
	if second.Changes.Changed != 1 || second.Changes.Open != 0 {
		t.Fatalf("changes = %+v, want one changed exposure", second.Changes)
	}
	if second.Findings[0].Lifecycle.State != lifecycle.StateChanged {
		t.Fatalf("state = %q, want changed", second.Findings[0].Lifecycle.State)
	}

	var document bytes.Buffer
	if err := WriteJSON(&document, second); err != nil {
		t.Fatalf("write JSON: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(document.Bytes(), &decoded); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	changes, _ := decoded["changes"].(map[string]any)
	if changes["changed"] != float64(1) {
		t.Errorf("JSON changes = %v, want changed=1", changes)
	}

	var table bytes.Buffer
	if err := WriteTable(&table, second); err != nil {
		t.Fatalf("write table: %v", err)
	}
	rendered := table.String()
	start := strings.Index(rendered, "CHANGES SINCE")
	if start < 0 {
		t.Fatalf("table has no CHANGES section:\n%s", rendered)
	}
	changeSection := rendered[start:]
	for _, want := range []string{"changed 1", "changed", "Exposed admin panel"} {
		if !strings.Contains(changeSection, want) {
			t.Errorf("CHANGES section is missing %q:\n%s", want, changeSection)
		}
	}
}

// TestStoreCarriesTheLifecycleAsFindingStatus pins the mapping onto the
// contract enum: the store itself is the history, not a side file.
func TestStoreCarriesTheLifecycleAsFindingStatus(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)

	scanInto(t, backend, clock, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)
	scanInto(t, backend, clock, scanTwo,
		findingFixture{template: "default-creds", port: 443, title: "Default credentials"},
	)

	page, err := backend.ListFindings(context.Background(), store.FindingFilter{})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("stored findings = %d, want both exposures kept", len(page.Items))
	}

	statuses := map[string]store.FindingStatus{}
	for _, finding := range page.Items {
		statuses[finding.TemplateID] = finding.Status
	}
	if statuses["exposed-panel"] != store.FindingStatusFixed {
		t.Errorf("status = %q, want the disappeared exposure stored as fixed",
			statuses["exposed-panel"])
	}
	if statuses["default-creds"] != store.FindingStatusOpen {
		t.Errorf("status = %q, want the current exposure stored as open",
			statuses["default-creds"])
	}

	// The ranking is stored with the finding, so a consumer reading the store
	// gets the same order the scan printed.
	for _, finding := range page.Items {
		if finding.Score == nil {
			t.Errorf("finding %q was stored without its score", finding.TemplateID)
		}
		if finding.Factors["tier"] == nil {
			t.Errorf("finding %q was stored without its tier", finding.TemplateID)
		}
	}
}

// TestScanStoresAssetsServicesAndEdges checks the write path covers the graph,
// within what the contract can express.
func TestScanStoresAssetsServicesAndEdges(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)
	scanInto(t, backend, clock, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)

	page, err := backend.ListAssets(context.Background(), store.AssetFilter{Limit: store.MaxLimit})
	if err != nil {
		t.Fatalf("list assets: %v", err)
	}

	byType := map[store.AssetType][]string{}
	for _, asset := range page.Items {
		byType[asset.Type] = append(byType[asset.Type], asset.Value)
	}
	if len(byType[store.AssetTypeDomain]) == 0 {
		t.Errorf("assets = %v, want the requested domain stored", byType)
	}
	if len(byType[store.AssetTypeSubdomain]) == 0 {
		t.Errorf("assets = %v, want discovered subdomains stored", byType)
	}
	if len(byType[store.AssetTypeIP]) == 0 {
		t.Errorf("assets = %v, want the resolved address stored", byType)
	}
	// Services have no endpoint of their own in v0.1.0, so they are stored as
	// assets of type service, which is what makes them edge endpoints.
	if len(byType[store.AssetTypeService]) == 0 {
		t.Errorf("assets = %v, want services stored as service assets", byType)
	}
}

func TestRescanPortChangeIsANewExposure(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)
	scanInto(t, backend, clock, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)
	second := scanInto(t, backend, clock, scanTwo,
		findingFixture{template: "exposed-panel", port: 8443, title: "Exposed admin panel"},
	)

	// Same template, different port: a different dedup_key, so the contract
	// says these are two exposures and the output must not pretend otherwise.
	if second.Changes.New != 1 || second.Changes.Fixed != 1 {
		t.Fatalf("changes = %+v, want the moved exposure reported as new plus fixed",
			second.Changes)
	}
	if len(second.Fixed) != 1 {
		t.Fatalf("fixed = %+v, want the exposure on the old port reported fixed", second.Fixed)
	}
	if second.Fixed[0].Record.Template != "exposed-panel" {
		t.Errorf("fixed = %+v, want the original exposure", second.Fixed[0].Record)
	}
	// Known contract gap: data-model v0.1.0 has no port on a Finding (it
	// belongs to the Service entity, which /v1/data does not expose), so an
	// exposure that exists only in history comes back without one.
	if second.Fixed[0].Record.Port != 0 {
		t.Errorf("port = %d, want it absent until the contract carries one",
			second.Fixed[0].Record.Port)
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
	clock := &scanClock{}
	backend := sharedStore(clock)
	scanInto(t, backend, clock, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)
	second := scanInto(t, backend, clock, scanTwo)

	baseline := roundTrip(t, second)
	if len(baseline.Entries) != 1 {
		t.Fatalf("baseline entries = %d, want the fixed exposure remembered", len(baseline.Entries))
	}
	for _, entry := range baseline.Entries {
		if entry.State != lifecycle.StateFixed {
			t.Errorf("state = %q, want fixed", entry.State)
		}
		if entry.FixedAt.IsZero() {
			t.Errorf("entry = %+v, want the fix date recorded", entry)
		}
	}
}

func TestJSONDocumentCarriesLifecycle(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)
	scanInto(t, backend, clock, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)
	second := scanInto(t, backend, clock, scanTwo,
		findingFixture{template: "default-creds", port: 443, title: "Default credentials"},
	)
	second.Changes.Changed = 2

	var buffer bytes.Buffer
	if err := WriteJSON(&buffer, second); err != nil {
		t.Fatalf("write JSON: %v", err)
	}

	var document map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &document); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}

	changes, _ := document["changes"].(map[string]any)
	if changes["has_baseline"] != true || changes["new"] != float64(1) ||
		changes["changed"] != float64(2) || changes["fixed"] != float64(1) {
		t.Errorf("changes = %v, want the comparison reported", changes)
	}
	if changes["baseline_at"] == "" {
		t.Error("baseline_at is empty although the store held history")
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
	if entry["title"] != "Exposed admin panel" {
		t.Errorf("fixed entry = %v, want its detail preserved", entry)
	}
	// Known contract gap: v0.1.0 stores no port on a Finding, so a
	// history-only exposure is reported without one.
	if entry["port"] != float64(0) {
		t.Errorf("fixed entry port = %v, want it absent", entry["port"])
	}
}

func TestTableReportsChangesOnlyWithBaseline(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)
	first := scanInto(t, backend, clock, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)

	var withoutBaseline bytes.Buffer
	if err := WriteTable(&withoutBaseline, first); err != nil {
		t.Fatalf("write table: %v", err)
	}
	if strings.Contains(withoutBaseline.String(), "CHANGES SINCE") {
		t.Errorf("a first scan claims to report changes:\n%s", withoutBaseline.String())
	}

	second := scanInto(t, backend, clock, scanTwo,
		findingFixture{template: "default-creds", port: 443, title: "Default credentials"},
	)

	var withBaseline bytes.Buffer
	if err := WriteTable(&withBaseline, second); err != nil {
		t.Fatalf("write table: %v", err)
	}

	rendered := withBaseline.String()
	for _, want := range []string{
		"CHANGES SINCE",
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

	changed := second
	changed.Fixed = nil
	changed.Changes = lifecycle.Summary{
		HasBaseline: true,
		BaselineAt:  scanOne,
		Changed:     1,
	}
	changed.Findings[0].Lifecycle.State = lifecycle.StateChanged
	var withChanged bytes.Buffer
	if err := WriteTable(&withChanged, changed); err != nil {
		t.Fatalf("write changed table: %v", err)
	}
	for _, want := range []string{"changed 1", "changed", "Default credentials"} {
		if !strings.Contains(withChanged.String(), want) {
			t.Errorf("changed table is missing %q:\n%s", want, withChanged.String())
		}
	}
}
