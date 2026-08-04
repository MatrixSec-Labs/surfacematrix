// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// TestRescanCountersComeFromTheServer is the v0.2.2 adoption: how often an
// exposure has been seen is the store's count, not this process's guess.
//
// It matters for the question an operator actually asks — "is this one
// getting worse, or has it just always been here" — and a client-side count
// could never answer it: another scanner writing the same exposure would keep
// its own tally and neither would be right.
func TestRescanCountersComeFromTheServer(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)

	exposure := findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"}

	first := scanInto(t, backend, clock, scanOne, exposure)
	if got := stateOf(t, first, "exposed-panel").TimesSeen; got != 1 {
		t.Errorf("first scan reports times_seen = %d, want 1", got)
	}

	second := scanInto(t, backend, clock, scanTwo, exposure)
	if got := stateOf(t, second, "exposed-panel").TimesSeen; got != 2 {
		t.Errorf("second scan reports times_seen = %d, want the server's count of 2", got)
	}

	third := scanInto(t, backend, clock, scanThree, exposure)
	if got := stateOf(t, third, "exposed-panel").TimesSeen; got != 3 {
		t.Errorf("third scan reports times_seen = %d, want the server's count of 3", got)
	}
}

// TestRegressionsAreCountedByTheStore: an exposure that keeps coming back is
// a process problem rather than a patch problem, and that is only visible if
// somebody counts the returns.
func TestRegressionsAreCountedByTheStore(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)

	exposure := findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"}

	scanInto(t, backend, clock, scanOne, exposure)
	// Nothing found: the exposure is recorded as fixed.
	scanInto(t, backend, clock, scanTwo)
	// And back again.
	third := scanInto(t, backend, clock, scanThree, exposure)

	entry := stateOf(t, third, "exposed-panel")
	if entry.Regressions != 1 {
		t.Errorf("regressions = %d, want the return counted once", entry.Regressions)
	}
}

// TestCountersSurviveABackendWithoutThem keeps an older runtime usable: no
// counters is not the same as never seen, and reporting zero for an exposure
// that is in the store because a scan saw it would be the one answer that is
// certainly wrong.
func TestCountersSurviveABackendWithoutThem(t *testing.T) {
	if got := counterOf(nil, 1); got != 1 {
		t.Errorf("times_seen fallback = %d, want 1", got)
	}
	if got := counterOf(nil, 0); got != 0 {
		t.Errorf("regressions fallback = %d, want 0", got)
	}

	value := 9
	if got := counterOf(&value, 1); got != 9 {
		t.Errorf("counter = %d, want the server's 9", got)
	}
}

// TestStoredFindingCarriesCounters checks the store contract itself, so a
// backend that stopped counting is caught here rather than in a report
// somebody reads next quarter.
func TestStoredFindingCarriesCounters(t *testing.T) {
	clock := &scanClock{at: scanOne}
	backend := sharedStore(clock)

	exposure := findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"}
	scanInto(t, backend, clock, scanOne, exposure)
	scanInto(t, backend, clock, scanTwo, exposure)

	page, err := backend.ListFindings(context.Background(), store.FindingFilter{Limit: 10})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(page.Items) == 0 {
		t.Fatal("no stored findings")
	}

	stored := page.Items[0]
	if stored.TimesSeen == nil || *stored.TimesSeen != 2 {
		t.Errorf("stored times_seen = %v, want 2", stored.TimesSeen)
	}
	if stored.Regressions == nil || *stored.Regressions != 0 {
		t.Errorf("stored regressions = %v, want 0", stored.Regressions)
	}
}
