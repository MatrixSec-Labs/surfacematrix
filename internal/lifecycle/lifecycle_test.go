// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"testing"
	"time"
)

var (
	firstScan  = time.Date(2026, time.July, 1, 9, 0, 0, 0, time.UTC)
	secondScan = time.Date(2026, time.July, 8, 9, 0, 0, 0, time.UTC)
	thirdScan  = time.Date(2026, time.July, 15, 9, 0, 0, 0, time.UTC)
)

func record(key string) Record {
	return Record{
		DedupKey:   key,
		AssetValue: "api.example.com",
		Kind:       "misconfig",
		Title:      "Exposed admin panel",
		Severity:   "high",
		Template:   "exposed-panel",
		Port:       443,
		Tier:       "P2",
		Score:      62.5,
	}
}

func entryFor(result Result, key string) (Entry, bool) {
	for _, entry := range result.Current {
		if entry.Record.DedupKey == key {
			return entry, true
		}
	}
	for _, entry := range result.Fixed {
		if entry.Record.DedupKey == key {
			return entry, true
		}
	}

	return Entry{}, false
}

func TestDiffWithoutBaselineLeavesStateUnknown(t *testing.T) {
	result := Diff(nil, []Record{record("a"), record("b")}, firstScan)

	if result.Summary.HasBaseline {
		t.Error("summary claims a baseline that was never supplied")
	}
	if len(result.Current) != 2 || len(result.Fixed) != 0 {
		t.Fatalf("current/fixed = %d/%d, want 2/0", len(result.Current), len(result.Fixed))
	}
	for _, entry := range result.Current {
		if entry.State != StateUnknown {
			t.Errorf("state = %q, want it left unknown without a baseline", entry.State)
		}
		if entry.TimesSeen != 1 || !entry.FirstSeen.Equal(firstScan) {
			t.Errorf("entry = %+v, want it seeded from this scan", entry)
		}
	}
}

func TestDiffFourStates(t *testing.T) {
	// Scan 1 finds two exposures.
	first := Diff(nil, []Record{record("stays"), record("gets-fixed")}, firstScan)
	baseline := NewBaseline(firstScan, first)

	// Scan 2: one persists, one disappears, one appears.
	second := Diff(baseline, []Record{record("stays"), record("appears")}, secondScan)

	if second.Summary.New != 1 || second.Summary.Open != 1 || second.Summary.Fixed != 1 {
		t.Fatalf("summary = %+v, want 1 new, 1 open, 1 fixed", second.Summary)
	}
	if !second.Summary.HasBaseline || !second.Summary.BaselineAt.Equal(firstScan) {
		t.Errorf("summary = %+v, want the baseline timestamp reported", second.Summary)
	}

	stays, _ := entryFor(second, "stays")
	if stays.State != StateOpen {
		t.Errorf("persisting exposure = %q, want open", stays.State)
	}
	if stays.TimesSeen != 2 || !stays.FirstSeen.Equal(firstScan) || !stays.LastSeen.Equal(secondScan) {
		t.Errorf("persisting entry = %+v, want its history carried forward", stays)
	}

	appears, _ := entryFor(second, "appears")
	if appears.State != StateNew {
		t.Errorf("new exposure = %q, want new", appears.State)
	}
	if !appears.FirstSeen.Equal(secondScan) {
		t.Errorf("new entry first seen = %v, want this scan", appears.FirstSeen)
	}

	fixed, ok := entryFor(second, "gets-fixed")
	if !ok || fixed.State != StateFixed {
		t.Fatalf("disappeared exposure = %+v, want fixed", fixed)
	}
	if !fixed.FixedAt.Equal(secondScan) {
		t.Errorf("fixed at = %v, want this scan", fixed.FixedAt)
	}
	// A fixed exposure stays describable after it is gone from the scan.
	if fixed.Record.Title != "Exposed admin panel" {
		t.Errorf("fixed record = %+v, want its detail preserved", fixed.Record)
	}

	// Scan 3: the fixed one comes back.
	third := Diff(NewBaseline(secondScan, second), []Record{record("gets-fixed")}, thirdScan)

	if third.Summary.Regression != 1 {
		t.Fatalf("summary = %+v, want 1 regression", third.Summary)
	}
	regression, _ := entryFor(third, "gets-fixed")
	if regression.State != StateRegression {
		t.Errorf("returning exposure = %q, want regression", regression.State)
	}
	if regression.Regressions != 1 {
		t.Errorf("regression count = %d, want 1", regression.Regressions)
	}
	if !regression.FirstSeen.Equal(firstScan) {
		t.Errorf("first seen = %v, want the original sighting kept", regression.FirstSeen)
	}
	// The exposures that vanished in scan 3 are reported, and "stays" was
	// open before, so it is newly fixed rather than still fixed.
	if third.Summary.Fixed != 2 {
		t.Errorf("summary = %+v, want the two absent exposures reported fixed", third.Summary)
	}
}

func TestDiffRemembersFixedExposures(t *testing.T) {
	first := Diff(nil, []Record{record("gone")}, firstScan)
	second := Diff(NewBaseline(firstScan, first), nil, secondScan)

	if second.Summary.Fixed != 1 || second.Summary.StillFixed != 0 {
		t.Fatalf("summary = %+v, want 1 newly fixed", second.Summary)
	}

	// Still absent one scan later: remembered, but not re-announced.
	third := Diff(NewBaseline(secondScan, second), nil, thirdScan)
	if third.Summary.Fixed != 0 || third.Summary.StillFixed != 1 {
		t.Fatalf("summary = %+v, want it counted as still fixed", third.Summary)
	}
	remembered, ok := entryFor(third, "gone")
	if !ok {
		t.Fatal("a fixed exposure was forgotten, so a regression could never be seen")
	}
	if !remembered.FixedAt.Equal(secondScan) {
		t.Errorf("fixed at = %v, want the original fix date kept", remembered.FixedAt)
	}
}

// TestDiffTreatsIdentityChangesAsSeparateExposures pins the dedup_key
// contract: a changed port or template is a different exposure, not the same
// one moving.
func TestDiffTreatsIdentityChangesAsSeparateExposures(t *testing.T) {
	testCases := []struct {
		name    string
		mutate  func(Record) Record
		wantOld State
		wantNew State
	}{
		{
			name: "port change",
			mutate: func(current Record) Record {
				current.DedupKey = "key-8443"
				current.Port = 8443

				return current
			},
			wantOld: StateFixed,
			wantNew: StateNew,
		},
		{
			name: "template change",
			mutate: func(current Record) Record {
				current.DedupKey = "key-other-template"
				current.Template = "exposed-panel-v2"

				return current
			},
			wantOld: StateFixed,
			wantNew: StateNew,
		},
		{
			name: "same identity, changed detail",
			mutate: func(current Record) Record {
				// The identity is unchanged, so only the display detail moves.
				current.Severity = "critical"
				current.Score = 71.0

				return current
			},
			wantOld: StateChanged,
			wantNew: StateChanged,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			original := record("key-443")
			first := Diff(nil, []Record{original}, firstScan)
			second := Diff(
				NewBaseline(firstScan, first),
				[]Record{testCase.mutate(original)},
				secondScan,
			)

			old, ok := entryFor(second, "key-443")
			if !ok {
				t.Fatalf("the original exposure disappeared entirely: %+v", second)
			}
			if old.State != testCase.wantOld {
				t.Errorf("original exposure = %q, want %q", old.State, testCase.wantOld)
			}
			if testCase.wantOld != StateFixed {
				// Detail refreshes even when the identity does not change.
				if old.Record.Severity != "critical" || old.Record.Score != 71.0 {
					t.Errorf("record = %+v, want the current detail", old.Record)
				}

				return
			}

			current := second.Current[0]
			if current.State != testCase.wantNew {
				t.Errorf("changed exposure = %q, want %q", current.State, testCase.wantNew)
			}
		})
	}
}

func TestDiffClassifiesPostureMovement(t *testing.T) {
	testCases := []struct {
		name         string
		baseline     map[string]Entry
		current      []Record
		wantState    State
		wantCounts   [6]int
		wantDedupKey string
	}{
		{
			name: "tier moved",
			baseline: map[string]Entry{
				"exposure": baselineEntry(record("exposure"), StateOpen),
			},
			current: []Record{func() Record {
				moved := record("exposure")
				moved.Tier = "P1"

				return moved
			}()},
			wantState:    StateChanged,
			wantCounts:   [6]int{0, 1, 0, 0, 0, 0},
			wantDedupKey: "exposure",
		},
		{
			name: "score moved",
			baseline: map[string]Entry{
				"exposure": baselineEntry(record("exposure"), StateOpen),
			},
			current: []Record{func() Record {
				moved := record("exposure")
				moved.Score += 0.1

				return moved
			}()},
			wantState:    StateChanged,
			wantCounts:   [6]int{0, 1, 0, 0, 0, 0},
			wantDedupKey: "exposure",
		},
		{
			name: "both identical",
			baseline: map[string]Entry{
				"exposure": baselineEntry(record("exposure"), StateOpen),
			},
			current:      []Record{record("exposure")},
			wantState:    StateOpen,
			wantCounts:   [6]int{0, 0, 1, 0, 0, 1},
			wantDedupKey: "exposure",
		},
		{
			name:         "new",
			baseline:     map[string]Entry{},
			current:      []Record{record("exposure")},
			wantState:    StateNew,
			wantCounts:   [6]int{1, 0, 0, 0, 0, 0},
			wantDedupKey: "exposure",
		},
		{
			name: "regression takes precedence over movement",
			baseline: map[string]Entry{
				"exposure": baselineEntry(record("exposure"), StateFixed),
			},
			current: []Record{func() Record {
				moved := record("exposure")
				moved.Tier = "P1"
				moved.Score++

				return moved
			}()},
			wantState:    StateRegression,
			wantCounts:   [6]int{0, 0, 0, 1, 0, 0},
			wantDedupKey: "exposure",
		},
		{
			name: "fixed",
			baseline: map[string]Entry{
				"exposure": baselineEntry(record("exposure"), StateOpen),
			},
			wantState:    StateFixed,
			wantCounts:   [6]int{0, 0, 0, 0, 1, 0},
			wantDedupKey: "exposure",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			result := Diff(&Baseline{ScannedAt: firstScan, Entries: testCase.baseline},
				testCase.current, secondScan)
			entry, ok := entryFor(result, testCase.wantDedupKey)
			if !ok {
				t.Fatalf("no lifecycle entry for %q", testCase.wantDedupKey)
			}
			if entry.State != testCase.wantState {
				t.Errorf("state = %q, want %q", entry.State, testCase.wantState)
			}

			gotCounts := [6]int{
				result.Summary.New,
				result.Summary.Changed,
				result.Summary.Open,
				result.Summary.Regression,
				result.Summary.Fixed,
				result.Summary.Unchanged,
			}
			if gotCounts != testCase.wantCounts {
				t.Errorf("counts = %v, want %v", gotCounts, testCase.wantCounts)
			}
		})
	}
}

func baselineEntry(record Record, state State) Entry {
	return Entry{
		Record:    record,
		State:     state,
		FirstSeen: firstScan,
		LastSeen:  firstScan,
		TimesSeen: 1,
	}
}

func TestDiffOrdersFixedDeterministically(t *testing.T) {
	first := Diff(nil, []Record{record("zeta"), record("alpha"), record("mid")}, firstScan)
	baseline := NewBaseline(firstScan, first)

	for range 5 {
		second := Diff(baseline, nil, secondScan)
		if len(second.Fixed) != 3 {
			t.Fatalf("fixed = %d, want 3", len(second.Fixed))
		}
		keys := []string{
			second.Fixed[0].Record.DedupKey,
			second.Fixed[1].Record.DedupKey,
			second.Fixed[2].Record.DedupKey,
		}
		if keys[0] != "alpha" || keys[1] != "mid" || keys[2] != "zeta" {
			t.Fatalf("fixed order = %v, want it sorted by dedup_key", keys)
		}
	}
}

func TestDiffPreservesCurrentOrder(t *testing.T) {
	// The ranking decides the order of findings; the lifecycle must not
	// reshuffle them.
	current := []Record{record("c"), record("a"), record("b")}
	result := Diff(&Baseline{Entries: map[string]Entry{}}, current, firstScan)

	for index, entry := range result.Current {
		if entry.Record.DedupKey != current[index].DedupKey {
			t.Fatalf("current order = %v, want the input order preserved", result.Current)
		}
	}
}

func TestNewBaselineCarriesBothLists(t *testing.T) {
	first := Diff(nil, []Record{record("open-one"), record("will-be-fixed")}, firstScan)
	second := Diff(NewBaseline(firstScan, first), []Record{record("open-one")}, secondScan)

	baseline := NewBaseline(secondScan, second)
	if !baseline.ScannedAt.Equal(secondScan) {
		t.Errorf("baseline scanned at = %v, want the scan time", baseline.ScannedAt)
	}
	if len(baseline.Entries) != 2 {
		t.Fatalf("baseline entries = %d, want the open and the fixed one", len(baseline.Entries))
	}
	if baseline.Entries["will-be-fixed"].State != StateFixed {
		t.Error("the fixed exposure was not carried into the next baseline")
	}
	if baseline.Entries["open-one"].State != StateOpen {
		t.Error("the open exposure was not carried into the next baseline")
	}

	// A first scan with no baseline still produces a usable one.
	seeded := NewBaseline(firstScan, first)
	if seeded.Entries["open-one"].State != StateOpen {
		t.Errorf("unknown state = %q, want it recorded as open in the baseline",
			seeded.Entries["open-one"].State)
	}
}
