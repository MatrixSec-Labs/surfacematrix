// SPDX-License-Identifier: Apache-2.0

// Package lifecycle tracks an exposure across rescans: whether it is new,
// still open, changed, back after being fixed, or gone.
//
// Alignment is by the contract dedup_key and nothing else. That makes the
// comparison stable across engines and scan orders, and it makes one rule
// explicit: a finding whose port or template changed has a different
// dedup_key, so it is a different exposure — the old one is reported fixed
// and the new one reported new, rather than silently treated as the same
// thing moving around.
package lifecycle

import (
	"sort"
	"time"
)

// State is where an exposure sits between two scans.
type State string

const (
	// StateUnknown means no baseline was supplied, so no comparison was made.
	StateUnknown State = ""
	// StateNew means the exposure was not in the baseline.
	StateNew State = "new"
	// StateOpen means the exposure was in the baseline, is still present, and
	// has the same posture detail.
	StateOpen State = "open"
	// StateChanged means the exposure is still present but its posture moved.
	StateChanged State = "changed"
	// StateRegression means the exposure was fixed and has come back.
	StateRegression State = "regression"
	// StateFixed means the baseline had it and this scan did not find it.
	StateFixed State = "fixed"
)

// Record is the identity and display detail of one exposure. It is a copy
// rather than a reference so a fixed exposure stays describable after it has
// disappeared from the scan.
type Record struct {
	DedupKey   string
	AssetValue string
	Kind       string
	Title      string
	Severity   string
	Template   string
	CVE        string
	Port       uint16
	Tier       string
	Score      float64
}

// Entry is one exposure's lifecycle.
type Entry struct {
	Record      Record
	State       State
	FirstSeen   time.Time
	LastSeen    time.Time
	FixedAt     time.Time
	TimesSeen   int
	Regressions int
}

// Baseline is the lifecycle carried over from the previous scan.
type Baseline struct {
	ScannedAt time.Time
	Entries   map[string]Entry
}

// Summary counts what moved between the two scans.
type Summary struct {
	New         int
	Open        int
	Changed     int
	Regression  int
	Fixed       int
	StillFixed  int
	Unchanged   int
	BaselineAt  time.Time
	HasBaseline bool
}

// Result is the lifecycle of one scan relative to its baseline.
type Result struct {
	// Current holds one entry per finding in this scan, in the order the
	// findings were given.
	Current []Entry
	// Fixed holds exposures the baseline knew that this scan did not find,
	// ordered by dedup_key so reruns produce identical output.
	Fixed   []Entry
	Summary Summary
}

// Diff compares this scan's findings against the baseline.
//
// Exposures that stay fixed are carried forward rather than forgotten: that
// memory is the only thing that lets a later scan report a regression instead
// of announcing the same exposure as new all over again.
func Diff(baseline *Baseline, current []Record, now time.Time) Result {
	result := Result{
		Current: make([]Entry, 0, len(current)),
		Fixed:   []Entry{},
	}
	if baseline == nil {
		for _, record := range current {
			result.Current = append(result.Current, Entry{
				Record:    record,
				State:     StateUnknown,
				FirstSeen: now,
				LastSeen:  now,
				TimesSeen: 1,
			})
		}

		return result
	}

	result.Summary.HasBaseline = true
	result.Summary.BaselineAt = baseline.ScannedAt

	seen := make(map[string]struct{}, len(current))
	for _, record := range current {
		seen[record.DedupKey] = struct{}{}
		result.Current = append(result.Current, advance(baseline.Entries[record.DedupKey], record, now))
	}
	for index := range result.Current {
		switch result.Current[index].State {
		case StateNew:
			result.Summary.New++
		case StateChanged:
			result.Summary.Changed++
		case StateRegression:
			result.Summary.Regression++
		default:
			result.Summary.Open++
		}
	}

	for key, previous := range baseline.Entries {
		if _, present := seen[key]; present {
			continue
		}

		if previous.State == StateFixed {
			result.Summary.StillFixed++
			result.Fixed = append(result.Fixed, previous)

			continue
		}

		previous.State = StateFixed
		previous.FixedAt = now
		result.Summary.Fixed++
		result.Fixed = append(result.Fixed, previous)
	}

	sort.SliceStable(result.Fixed, func(first, second int) bool {
		return result.Fixed[first].Record.DedupKey < result.Fixed[second].Record.DedupKey
	})
	result.Summary.Unchanged = result.Summary.Open

	return result
}

// advance moves one exposure forward by one scan.
func advance(previous Entry, record Record, now time.Time) Entry {
	if previous.Record.DedupKey == "" && previous.TimesSeen == 0 {
		return Entry{
			Record:    record,
			State:     StateNew,
			FirstSeen: now,
			LastSeen:  now,
			TimesSeen: 1,
		}
	}

	state := StateOpen
	// Record has no verification verdict today, so posture movement can only
	// be compared through the tier and score the baseline carries.
	if previous.Record.Tier != record.Tier || previous.Record.Score != record.Score {
		state = StateChanged
	}

	entry := Entry{
		Record:      record,
		State:       state,
		FirstSeen:   previous.FirstSeen,
		LastSeen:    now,
		TimesSeen:   previous.TimesSeen + 1,
		Regressions: previous.Regressions,
	}
	if entry.FirstSeen.IsZero() {
		entry.FirstSeen = now
	}
	if previous.State == StateFixed {
		entry.State = StateRegression
		entry.Regressions = previous.Regressions + 1
	}

	return entry
}

// NewBaseline builds the baseline a following scan compares against: the
// exposures this scan saw, plus the ones it remembers as fixed.
func NewBaseline(scannedAt time.Time, result Result) *Baseline {
	baseline := &Baseline{
		ScannedAt: scannedAt,
		Entries:   make(map[string]Entry, len(result.Current)+len(result.Fixed)),
	}
	for _, entry := range result.Current {
		if entry.State == StateUnknown {
			entry.State = StateOpen
		}
		baseline.Entries[entry.Record.DedupKey] = entry
	}
	for _, entry := range result.Fixed {
		baseline.Entries[entry.Record.DedupKey] = entry
	}

	return baseline
}
