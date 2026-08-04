// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/target"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/lifecycle"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize"
	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

// Stage names identify one engine step of the golden path. They are stable
// output values: the JSON and table renderers print them verbatim.
const (
	StageSubdomainEnumeration = "subdomain-enumeration"
	StageActiveEnumeration    = "active-enumeration"
	StageDNSResolution        = "dns-resolution"
	StagePortScan             = "port-scan"
	StageWebProbe             = "web-probe"
	StageExposureDetection    = "exposure-detection"
	StageVersionMatch         = "version-match"
)

// StageStatus is the outcome of one pipeline stage. The engine-sourced values
// mirror discovery.EngineStatus; the skipped-no-input and
// skipped-not-configured values are decided by the pipeline itself.
type StageStatus string

const (
	StageStatusOK                   StageStatus = "ok"
	StageStatusSkippedNoInput       StageStatus = "skipped-no-input"
	StageStatusSkippedNotConfigured StageStatus = "skipped-not-configured"
	StageStatusSkippedMissingBinary StageStatus = "skipped-missing-binary"
	StageStatusTimeout              StageStatus = "timeout"
	StageStatusError                StageStatus = "error"
)

// IsSkipped reports whether the stage never executed an engine.
func (status StageStatus) IsSkipped() bool {
	switch status {
	case StageStatusSkippedNoInput,
		StageStatusSkippedNotConfigured,
		StageStatusSkippedMissingBinary:
		return true
	default:
		return false
	}
}

// stageStatusFrom maps a runner engine status onto a stage status.
func stageStatusFrom(status discovery.EngineStatus) StageStatus {
	switch status {
	case discovery.EngineStatusOK:
		return StageStatusOK
	case discovery.EngineStatusSkippedMissingBinary:
		return StageStatusSkippedMissingBinary
	case discovery.EngineStatusTimeout:
		return StageStatusTimeout
	default:
		return StageStatusError
	}
}

// StageReport describes what one stage was given, what it produced, and why it
// did not run when it was skipped.
type StageReport struct {
	Stage         string
	Engine        string
	Binary        string
	Status        StageStatus
	Reason        string
	Inputs        int
	Assets        int
	Services      int
	Findings      int
	Relationships int
	Duration      time.Duration
}

// TargetReport records every authorization decision the pipeline made, for the
// requested targets and for the values discovered by engines mid-run.
type TargetReport struct {
	Requested []string
	Accepted  []target.Target
	Excluded  []target.ExcludedTarget
	Invalid   []target.InvalidTarget
	// ExcludedDiscovered holds engine-discovered values that matched the
	// exclusion list. They stay in the asset inventory (discovery already
	// happened) but were never handed to a downstream engine.
	ExcludedDiscovered []target.ExcludedTarget
	// InvalidDiscovered holds engine-discovered values that could not be
	// parsed as a target and were therefore not scanned further (fail-closed).
	InvalidDiscovered []target.InvalidTarget
}

// Summary is the aggregate view rendered at the top of both output formats.
type Summary struct {
	Assets   int
	Services int
	Findings int
	// Diagnostics counts informational matches, which are reported but never
	// ranked. Kept separate from Findings so "nothing to fix" cannot be
	// confused with "nothing observed".
	Diagnostics int
	// OutOfScope counts assets found outside the authorisation boundary and
	// therefore never probed.
	OutOfScope           int
	Relationships        int
	DuplicatesCollapsed  int
	DerivedRelationships int
	FindingsByTier       map[string]int
	StagesOK             int
	StagesSkipped        int
	StagesFailed         int
	Degraded             bool
	Notes                []string
}

// OutOfScopeAsset is something discovery found outside the authorisation
// boundary.
type OutOfScopeAsset struct {
	Value string
	// Reason names the scope entry that decided, or says none covered it.
	Reason string
	// WithheldFrom is the stage that would have touched it next.
	WithheldFrom string
}

// ScannedFinding is one exposure as this scan sees it: the merged graph
// record, how it ranks, why it ranks there, and where it sits in its
// lifecycle across rescans.
type ScannedFinding struct {
	Record      graph.FindingRecord
	Risk        prioritize.RiskScore
	Explanation prioritize.Explanation
	Lifecycle   lifecycle.Entry
	// Triage is the AI verdict, nil when no model judged this finding.
	Triage *triage.Result
}

// Result is the complete in-memory outcome of one scan. Assets, services,
// findings and relationships come from the unified graph: deduplicated across
// engines, each carrying the engines that reported it. Assets, services and
// relationships keep first-seen order; findings are ranked by exploitability.
type Result struct {
	Targets       TargetReport
	Assets        []graph.AssetRecord
	Services      []graph.ServiceRecord
	Findings      []ScannedFinding
	Relationships []graph.RelationshipRecord
	Graph         graph.Stats
	Stages        []StageReport
	// Fixed holds exposures the baseline knew that this scan did not find.
	// It is empty when no baseline was supplied.
	Fixed []lifecycle.Entry
	// Changes counts what moved since the baseline.
	Changes lifecycle.Summary
	// OutOfScope are assets this scan found and did not touch, because the
	// operator's authorisation does not cover them.
	//
	// They are reported rather than hidden: knowing that a name exists next
	// to yours is inventory an operator needs, and it is also the record that
	// the boundary held.
	OutOfScope []OutOfScopeAsset
	// Scope records the authorisation this scan ran under, and whether it was
	// supplied or inferred.
	Scope        []string
	ScopeDerived bool
	// Diagnostics are informational engine matches: a technology fingerprint,
	// a missing header, an end-of-life banner. They are reported and never
	// ranked, persisted or counted as findings.
	//
	// A findings list is meant to answer "what should be fixed". An engine
	// that files every observation there makes that list a pile to be counted
	// rather than a queue to be worked, which is the habit this product
	// exists to break. They are kept visible rather than discarded: an
	// operator may still want the inventory detail.
	Diagnostics []graph.FindingRecord
	// Suppressed holds findings the operator asked to hide because the model
	// was confident they are false positives. They are moved, never deleted:
	// a wrong verdict costs a reader one extra look rather than an exposure
	// nobody saw.
	Suppressed []ScannedFinding
	// Triage is what the AI layer produced, including the case where it
	// produced nothing and why.
	Triage triage.Outcome
	// RankingNotes explain what the ranking had to work without, for example
	// a missing or stale exploitability feed.
	RankingNotes []string
	StartedAt    time.Time
	FinishedAt   time.Time
	Duration     time.Duration
}

// Summary computes the aggregate counters and the degradation notes.
func (result Result) Summary() Summary {
	summary := Summary{
		Assets:        len(result.Assets),
		Services:      len(result.Services),
		Findings:      len(result.Findings),
		Diagnostics:   len(result.Diagnostics),
		OutOfScope:    len(result.OutOfScope),
		Relationships: len(result.Relationships),
		DuplicatesCollapsed: result.Graph.DuplicateAssets +
			result.Graph.DuplicateServices +
			result.Graph.DuplicateFindings +
			result.Graph.DuplicateRelationships,
		DerivedRelationships: result.Graph.DerivedRelationships,
		FindingsByTier:       map[string]int{},
		Notes:                []string{},
	}

	for _, scored := range result.Findings {
		summary.FindingsByTier[scored.Risk.Tier.String()]++
	}

	for _, stage := range result.Stages {
		switch {
		case stage.Status == StageStatusOK:
			summary.StagesOK++
		case stage.Status.IsSkipped():
			summary.StagesSkipped++
		default:
			summary.StagesFailed++
		}

		if stage.Status != StageStatusOK {
			summary.Notes = append(summary.Notes, stageNote(stage))
		}
	}

	summary.Degraded = summary.StagesSkipped > 0 || summary.StagesFailed > 0
	if summary.StagesOK == 0 && len(result.Stages) > 0 {
		summary.Notes = append(
			summary.Notes,
			"no discovery engine ran: results contain requested targets only",
		)
	}
	for _, excluded := range result.Targets.ExcludedDiscovered {
		summary.Notes = append(summary.Notes, fmt.Sprintf(
			"discovered %s was not scanned: %s",
			excluded.Target.Value,
			excluded.Reason,
		))
	}
	// Ranking without an exploitability feed still works, but the operator
	// must know the ranking was made without it.
	summary.Notes = append(summary.Notes, result.RankingNotes...)
	// A skipped triage is reported in the same place: an operator has to be
	// able to tell "the AI flagged nothing" from "the AI never ran".
	if result.Triage.Skipped {
		summary.Notes = append(summary.Notes, result.Triage.Note())
	}

	return summary
}

func stageNote(stage StageReport) string {
	engine := stage.Engine
	if engine == "" {
		engine = "engine"
	}

	note := fmt.Sprintf("stage %s (%s) %s", stage.Stage, engine, stage.Status)
	if stage.Reason != "" {
		note += ": " + stage.Reason
	}

	return note
}

// ProducedResults reports whether at least one stage executed an engine
// successfully. A false value means the scan output carries no engine data.
func (result Result) ProducedResults() bool {
	for _, stage := range result.Stages {
		if stage.Status == StageStatusOK {
			return true
		}
	}

	return false
}
