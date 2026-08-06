// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/target"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/lifecycle"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize"
	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

// SchemaVersion identifies the layout of the JSON scan document. It is bumped
// whenever a consumer-visible field changes, so exports stay readable by the
// M3 store and by external tooling.
//
// 0.2 adds merge provenance, ranking and the rescan lifecycle. LoadBaseline
// still reads a 0.1 document: it simply has no lifecycle to carry forward.
const SchemaVersion = "0.2"

// SchemaVersionBaseline is the oldest document LoadBaseline accepts.
const SchemaVersionBaseline = "0.1"

type jsonDocument struct {
	SchemaVersion string             `json:"schema_version"`
	Scan          jsonScan           `json:"scan"`
	Targets       jsonTargets        `json:"targets"`
	Assets        []jsonAsset        `json:"assets"`
	Services      []jsonService      `json:"services"`
	Findings      []jsonFinding      `json:"findings"`
	Diagnostics   []jsonDiagnostic   `json:"diagnostics"`
	OutOfScope    []jsonOutOfScope   `json:"out_of_scope"`
	Scope         jsonScope          `json:"scope"`
	Suppressed    []jsonFinding      `json:"suppressed"`
	Fixed         []jsonFixed        `json:"fixed"`
	Relationships []jsonRelationship `json:"relationships"`
	Stages        []jsonStage        `json:"stages"`
	Changes       jsonChanges        `json:"changes"`
	Triage        jsonTriage         `json:"triage"`
	Summary       jsonSummary        `json:"summary"`
}

// jsonFixed is an exposure the baseline knew and this scan did not find. It
// keeps the detail from the last scan that saw it, so it stays readable after
// it is gone.
type jsonFixed struct {
	DedupKey    string        `json:"dedup_key"`
	AssetValue  string        `json:"asset_value"`
	Kind        string        `json:"kind"`
	Title       string        `json:"title"`
	SeverityRaw string        `json:"severity_raw"`
	Template    string        `json:"template"`
	CVE         string        `json:"cve"`
	Port        uint16        `json:"port"`
	Tier        string        `json:"tier"`
	Score       float64       `json:"score"`
	Lifecycle   jsonLifecycle `json:"lifecycle"`
}

// jsonChanges is what moved since the baseline. HasBaseline distinguishes
// "nothing changed" from "nothing to compare against".
type jsonChanges struct {
	HasBaseline bool   `json:"has_baseline"`
	BaselineAt  string `json:"baseline_at"`
	New         int    `json:"new"`
	Open        int    `json:"open"`
	Changed     int    `json:"changed"`
	Regression  int    `json:"regression"`
	Fixed       int    `json:"fixed"`
	StillFixed  int    `json:"still_fixed"`
}

// jsonTriage is what the AI layer produced, including the case where it
// produced nothing and why.
type jsonTriage struct {
	Ran        bool   `json:"ran"`
	Skipped    bool   `json:"skipped"`
	SkipReason string `json:"skip_reason"`
	Detail     string `json:"detail"`
	Judged     int    `json:"judged"`
	Suppressed int    `json:"suppressed"`
	Note       string `json:"note"`
}

// jsonVerdict is one finding's AI verdict.
type jsonVerdict struct {
	IsDuplicate             bool     `json:"is_duplicate"`
	FalsePositiveConfidence *float64 `json:"false_positive_confidence"`
	OwnershipGuess          string   `json:"ownership_guess"`
	OwnershipConfidence     *float64 `json:"ownership_confidence"`
	RemediationDraft        string   `json:"remediation_draft"`
	Model                   string   `json:"model"`
	PromptVersion           string   `json:"prompt_version"`
	ReplayID                string   `json:"replay_id"`
}

// jsonLifecycle is where one exposure sits across rescans.
type jsonLifecycle struct {
	State       string `json:"state"`
	FirstSeen   string `json:"first_seen"`
	LastSeen    string `json:"last_seen"`
	FixedAt     string `json:"fixed_at"`
	TimesSeen   int    `json:"times_seen"`
	Regressions int    `json:"regressions"`
}

type jsonScan struct {
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
	DurationMS int64  `json:"duration_ms"`
}

type jsonTargets struct {
	Requested          []string       `json:"requested"`
	Accepted           []jsonTarget   `json:"accepted"`
	Excluded           []jsonExcluded `json:"excluded"`
	Invalid            []jsonInvalid  `json:"invalid"`
	ExcludedDiscovered []jsonExcluded `json:"excluded_discovered"`
	InvalidDiscovered  []jsonInvalid  `json:"invalid_discovered"`
}

type jsonTarget struct {
	Raw   string `json:"raw"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type jsonExcluded struct {
	Target jsonTarget `json:"target"`
	Reason string     `json:"reason"`
}

type jsonInvalid struct {
	Raw   string `json:"raw"`
	Error string `json:"error"`
}

type jsonAsset struct {
	Value       string   `json:"value"`
	Sources     []string `json:"sources"`
	Occurrences int      `json:"occurrences"`
}

type jsonService struct {
	AssetValue  string    `json:"asset_value"`
	Protocol    string    `json:"protocol"`
	Port        uint16    `json:"port"`
	HTTP        *jsonHTTP `json:"http,omitempty"`
	Sources     []string  `json:"sources"`
	Occurrences int       `json:"occurrences"`
}

type jsonHTTP struct {
	Scheme       string   `json:"scheme"`
	URL          string   `json:"url"`
	StatusCode   int      `json:"status_code"`
	Title        string   `json:"title"`
	Webserver    string   `json:"webserver"`
	Technologies []string `json:"technologies"`
	TLS          *jsonTLS `json:"tls,omitempty"`
}

type jsonTLS struct {
	Issuer    string   `json:"issuer"`
	Subject   string   `json:"subject"`
	SubjectAN []string `json:"subject_an"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
}

type jsonFinding struct {
	DedupKey     string   `json:"dedup_key"`
	AssetValue   string   `json:"asset_value"`
	Kind         string   `json:"kind"`
	Title        string   `json:"title"`
	SeverityRaw  string   `json:"severity_raw"`
	SourceEngine string   `json:"source_engine"`
	Template     string   `json:"template"`
	CVE          string   `json:"cve"`
	Port         uint16   `json:"port"`
	MatchedAt    string   `json:"matched_at"`
	Sources      []string `json:"sources"`
	Occurrences  int      `json:"occurrences"`
	Risk         jsonRisk `json:"risk"`
	// Lifecycle is empty-stated when the scan had no baseline to compare
	// against.
	Lifecycle jsonLifecycle `json:"lifecycle"`
	// Triage is null when no model judged this finding.
	Triage *jsonVerdict `json:"triage"`
}

// jsonOutOfScope is an asset discovery found and probing never touched.
type jsonOutOfScope struct {
	Value        string `json:"value"`
	Reason       string `json:"reason"`
	WithheldFrom string `json:"withheld_from"`
}

// jsonScope is what the scan was authorised to touch, and where that
// authorisation came from. A reader has to be able to tell an operator's
// scope from one this scan inferred.
type jsonScope struct {
	Entries []string `json:"entries"`
	Derived bool     `json:"derived_from_targets"`
}

// jsonDiagnostic is an informational engine match: reported, never ranked.
//
// It carries no risk block on purpose. A tier or a score here would invite a
// reader to compare it with the findings, which is exactly the confusion that
// keeping it out of that list avoids.
type jsonDiagnostic struct {
	AssetValue   string   `json:"asset_value"`
	Kind         string   `json:"kind"`
	Title        string   `json:"title"`
	SeverityRaw  string   `json:"severity_raw"`
	SourceEngine string   `json:"source_engine"`
	Template     string   `json:"template"`
	Port         uint16   `json:"port"`
	MatchedAt    string   `json:"matched_at"`
	Sources      []string `json:"sources"`
}

// jsonRisk is the explainable ranking of one finding. Factors keep their raw
// inputs so a consumer can recompute or audit the score.
type jsonRisk struct {
	Tier      string   `json:"tier"`
	Score     float64  `json:"score"`
	KEV       bool     `json:"kev"`
	EPSS      *float64 `json:"epss"`
	Reachable bool     `json:"reachable"`
	Shadow    bool     `json:"shadow_asset"`
	// Verification is present only when a verifier recorded a verdict. It is
	// the one input that overrides the exploitability heuristics, so it is
	// reported alongside them rather than buried in the factor details.
	Verification *jsonVerification `json:"verification,omitempty"`
	Factors      []jsonFactor      `json:"factors"`
	Explanation  jsonExplanation   `json:"explanation"`
}

// jsonVerification is a verifier's verdict: what was decided, by whom, and
// the replay handle that makes it checkable.
type jsonVerification struct {
	State      string `json:"state"`
	VerifiedBy string `json:"verified_by"`
	ReplayID   string `json:"replay_id"`
	VerifiedAt string `json:"verified_at,omitempty"`
}

// jsonExplanation is the deterministic "why does this rank here" rationale.
// The same wording appears in the table output.
type jsonExplanation struct {
	Headline string       `json:"headline"`
	Reasons  []jsonReason `json:"reasons"`
}

type jsonReason struct {
	Code         string  `json:"code"`
	Factor       string  `json:"factor"`
	Text         string  `json:"text"`
	Value        float64 `json:"value"`
	Contribution float64 `json:"contribution"`
	// Scored is false for a note that qualifies a factor already counted
	// above, so a consumer summing contributions cannot double-count it.
	Scored bool `json:"scored"`
}

type jsonFactor struct {
	Name         string            `json:"name"`
	Value        float64           `json:"value"`
	Weight       float64           `json:"weight"`
	Contribution float64           `json:"contribution"`
	Available    bool              `json:"available"`
	Basis        string            `json:"basis"`
	Details      map[string]string `json:"details"`
}

type jsonRelationship struct {
	SourceAssetValue string   `json:"source_asset_value"`
	TargetAssetValue string   `json:"target_asset_value"`
	RelType          string   `json:"rel_type"`
	Derived          bool     `json:"derived"`
	Sources          []string `json:"sources"`
	Occurrences      int      `json:"occurrences"`
}

type jsonStage struct {
	Stage         string `json:"stage"`
	Engine        string `json:"engine"`
	Binary        string `json:"binary"`
	Status        string `json:"status"`
	Reason        string `json:"reason"`
	Inputs        int    `json:"inputs"`
	Assets        int    `json:"assets"`
	Services      int    `json:"services"`
	Findings      int    `json:"findings"`
	Relationships int    `json:"relationships"`
	DurationMS    int64  `json:"duration_ms"`
}

type jsonSummary struct {
	Assets   int `json:"assets"`
	Services int `json:"services"`
	Findings int `json:"findings"`
	// Diagnostics are reported separately from findings on purpose: an
	// informational match is not a thing to fix.
	Diagnostics int `json:"diagnostics"`
	// OutOfScope counts what was found outside the authorisation boundary and
	// therefore never probed.
	OutOfScope           int            `json:"out_of_scope"`
	Relationships        int            `json:"relationships"`
	DuplicatesCollapsed  int            `json:"duplicates_collapsed"`
	DerivedRelationships int            `json:"derived_relationships"`
	FindingsByTier       map[string]int `json:"findings_by_tier"`
	StagesOK             int            `json:"stages_ok"`
	StagesSkipped        int            `json:"stages_skipped"`
	StagesFailed         int            `json:"stages_failed"`
	Degraded             bool           `json:"degraded"`
	Notes                []string       `json:"notes"`
}

// WriteJSON renders the result as an indented JSON document terminated by a
// newline. Collections are always arrays, never null, so consumers can index
// them without a nil check.
func WriteJSON(writer io.Writer, result Result) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(newJSONDocument(result)); err != nil {
		return fmt.Errorf("write scan JSON: %w", err)
	}

	return nil
}

func newJSONDocument(result Result) jsonDocument {
	summary := result.Summary()

	return jsonDocument{
		SchemaVersion: SchemaVersion,
		Scan: jsonScan{
			StartedAt:  formatTime(result.StartedAt),
			FinishedAt: formatTime(result.FinishedAt),
			DurationMS: result.Duration.Milliseconds(),
		},
		Targets:     newJSONTargets(result.Targets),
		Assets:      newJSONAssets(result.Assets),
		Services:    newJSONServices(result.Services),
		Findings:    newJSONFindings(result.Findings),
		Diagnostics: newJSONDiagnostics(result.Diagnostics),
		OutOfScope:  newJSONOutOfScope(result.OutOfScope),
		Scope: jsonScope{
			Entries: nonNilStrings(result.Scope),
			Derived: result.ScopeDerived,
		},
		Suppressed:    newJSONFindings(result.Suppressed),
		Fixed:         newJSONFixed(result.Fixed),
		Relationships: newJSONRelationships(result.Relationships),
		Stages:        newJSONStages(result.Stages),
		Changes:       newJSONChanges(result.Changes),
		Triage:        newJSONTriage(result),
		// jsonSummary mirrors Summary field for field and adds only the JSON
		// tags, so the conversion keeps the two in lockstep.
		Summary: jsonSummary(summary),
	}
}

func newJSONTargets(report TargetReport) jsonTargets {
	targets := jsonTargets{
		Requested:          nonNilStrings(report.Requested),
		Accepted:           make([]jsonTarget, 0, len(report.Accepted)),
		Excluded:           make([]jsonExcluded, 0, len(report.Excluded)),
		Invalid:            make([]jsonInvalid, 0, len(report.Invalid)),
		ExcludedDiscovered: make([]jsonExcluded, 0, len(report.ExcludedDiscovered)),
		InvalidDiscovered:  make([]jsonInvalid, 0, len(report.InvalidDiscovered)),
	}

	for _, accepted := range report.Accepted {
		targets.Accepted = append(targets.Accepted, jsonTarget{
			Raw:   accepted.Raw,
			Kind:  string(accepted.Kind),
			Value: accepted.Value,
		})
	}
	for _, excluded := range report.Excluded {
		targets.Excluded = append(targets.Excluded, newJSONExcluded(excluded.Target, excluded.Reason))
	}
	for _, invalid := range report.Invalid {
		targets.Invalid = append(targets.Invalid, newJSONInvalid(invalid.Raw, invalid.Err))
	}
	for _, excluded := range report.ExcludedDiscovered {
		targets.ExcludedDiscovered = append(
			targets.ExcludedDiscovered,
			newJSONExcluded(excluded.Target, excluded.Reason),
		)
	}
	for _, invalid := range report.InvalidDiscovered {
		targets.InvalidDiscovered = append(
			targets.InvalidDiscovered,
			newJSONInvalid(invalid.Raw, invalid.Err),
		)
	}

	return targets
}

func newJSONExcluded(blocked target.Target, reason string) jsonExcluded {
	return jsonExcluded{
		Target: jsonTarget{
			Raw:   blocked.Raw,
			Kind:  string(blocked.Kind),
			Value: blocked.Value,
		},
		Reason: reason,
	}
}

func newJSONInvalid(raw string, err error) jsonInvalid {
	message := ""
	if err != nil {
		message = err.Error()
	}

	return jsonInvalid{Raw: raw, Error: message}
}

func newJSONAssets(assets []graph.AssetRecord) []jsonAsset {
	converted := make([]jsonAsset, 0, len(assets))
	for _, record := range assets {
		converted = append(converted, jsonAsset{
			Value:       record.Asset.Value,
			Sources:     nonNilStrings(record.Sources),
			Occurrences: record.Occurrences,
		})
	}

	return converted
}

func newJSONServices(services []graph.ServiceRecord) []jsonService {
	converted := make([]jsonService, 0, len(services))
	for _, record := range services {
		converted = append(converted, jsonService{
			AssetValue:  record.Service.AssetValue,
			Protocol:    record.Service.Protocol,
			Port:        record.Service.Port,
			HTTP:        newJSONHTTP(record.Service.HTTP),
			Sources:     nonNilStrings(record.Sources),
			Occurrences: record.Occurrences,
		})
	}

	return converted
}

func newJSONHTTP(info *graph.HTTPInfo) *jsonHTTP {
	if info == nil {
		return nil
	}

	return &jsonHTTP{
		Scheme:       info.Scheme,
		URL:          info.URL,
		StatusCode:   info.StatusCode,
		Title:        info.Title,
		Webserver:    info.Webserver,
		Technologies: nonNilStrings(info.Technologies),
		TLS:          newJSONTLS(info.TLS),
	}
}

func newJSONTLS(info *graph.TLSInfo) *jsonTLS {
	if info == nil {
		return nil
	}

	return &jsonTLS{
		Issuer:    info.Issuer,
		Subject:   info.Subject,
		SubjectAN: nonNilStrings(info.SubjectAN),
		NotBefore: info.NotBefore,
		NotAfter:  info.NotAfter,
	}
}

func newJSONFindings(findings []ScannedFinding) []jsonFinding {
	converted := make([]jsonFinding, 0, len(findings))
	for _, scored := range findings {
		record := scored.Record
		converted = append(converted, jsonFinding{
			DedupKey:     record.DedupKey,
			AssetValue:   record.Finding.AssetValue,
			Kind:         string(record.Finding.Kind),
			Title:        record.Finding.Title,
			SeverityRaw:  record.Finding.Severity,
			SourceEngine: record.Finding.SourceEngine,
			Template:     record.Finding.Template,
			CVE:          record.Finding.CVE,
			Port:         record.Finding.Port,
			MatchedAt:    record.Finding.MatchedAt,
			Sources:      nonNilStrings(record.Sources),
			Occurrences:  record.Occurrences,
			Risk:         newJSONRisk(scored.Risk, scored.Explanation),
			Lifecycle:    newJSONLifecycle(scored.Lifecycle),
			Triage:       newJSONVerdict(scored.Triage),
		})
	}

	return converted
}

func newJSONOutOfScope(assets []OutOfScopeAsset) []jsonOutOfScope {
	converted := make([]jsonOutOfScope, 0, len(assets))
	for _, asset := range assets {
		converted = append(converted, jsonOutOfScope(asset))
	}

	return converted
}

func newJSONDiagnostics(records []graph.FindingRecord) []jsonDiagnostic {
	diagnostics := make([]jsonDiagnostic, 0, len(records))
	for _, record := range records {
		diagnostics = append(diagnostics, jsonDiagnostic{
			AssetValue:   record.Finding.AssetValue,
			Kind:         string(record.Finding.Kind),
			Title:        record.Finding.Title,
			SeverityRaw:  record.Finding.Severity,
			SourceEngine: record.Finding.SourceEngine,
			Template:     record.Finding.Template,
			Port:         record.Finding.Port,
			MatchedAt:    record.Finding.MatchedAt,
			Sources:      record.Sources,
		})
	}

	return diagnostics
}

func newJSONRisk(risk prioritize.RiskScore, explanation prioritize.Explanation) jsonRisk {
	converted := jsonRisk{
		Tier:        risk.Tier.String(),
		Score:       risk.Score,
		KEV:         risk.KEV,
		Reachable:   risk.Reachable,
		Shadow:      risk.Shadow,
		Factors:     make([]jsonFactor, 0, len(risk.Factors)),
		Explanation: newJSONExplanation(explanation),
	}
	if risk.HasEPSS {
		epss := risk.EPSS
		converted.EPSS = &epss
	}
	if risk.Verification.Verified() {
		verification := jsonVerification{
			State:      risk.Verification.State,
			VerifiedBy: risk.Verification.VerifiedBy,
			ReplayID:   risk.Verification.ReplayID,
		}
		if !risk.Verification.VerifiedAt.IsZero() {
			verification.VerifiedAt = risk.Verification.VerifiedAt.UTC().Format(time.RFC3339)
		}
		converted.Verification = &verification
	}

	for _, factor := range risk.Factors {
		details := make(map[string]string, len(factor.Details))
		for _, detail := range factor.Details {
			details[detail.Key] = detail.Value
		}

		converted.Factors = append(converted.Factors, jsonFactor{
			Name:         factor.Name,
			Value:        factor.Value,
			Weight:       factor.Weight,
			Contribution: factor.Contribution,
			Available:    factor.Available,
			Basis:        factor.Basis,
			Details:      details,
		})
	}

	return converted
}

func newJSONTriage(result Result) jsonTriage {
	return jsonTriage{
		Ran:        !result.Triage.Skipped,
		Skipped:    result.Triage.Skipped,
		SkipReason: string(result.Triage.SkipReason),
		Detail:     result.Triage.Detail,
		Judged:     len(result.Triage.Results),
		Suppressed: len(result.Suppressed),
		Note:       result.Triage.Note(),
	}
}

func newJSONVerdict(verdict *triage.Result) *jsonVerdict {
	if verdict == nil {
		return nil
	}

	return &jsonVerdict{
		IsDuplicate:             verdict.IsDuplicate,
		FalsePositiveConfidence: verdict.FalsePositiveConfidence,
		OwnershipGuess:          verdict.OwnershipGuess,
		OwnershipConfidence:     verdict.OwnershipConfidence,
		RemediationDraft:        verdict.RemediationDraft,
		Model:                   verdict.Model,
		PromptVersion:           verdict.PromptVersion,
		ReplayID:                verdict.ReplayID,
	}
}

func newJSONLifecycle(entry lifecycle.Entry) jsonLifecycle {
	return jsonLifecycle{
		State:       string(entry.State),
		FirstSeen:   formatTime(entry.FirstSeen),
		LastSeen:    formatTime(entry.LastSeen),
		FixedAt:     formatTime(entry.FixedAt),
		TimesSeen:   entry.TimesSeen,
		Regressions: entry.Regressions,
	}
}

func newJSONFixed(entries []lifecycle.Entry) []jsonFixed {
	converted := make([]jsonFixed, 0, len(entries))
	for _, entry := range entries {
		converted = append(converted, jsonFixed{
			DedupKey:    entry.Record.DedupKey,
			AssetValue:  entry.Record.AssetValue,
			Kind:        entry.Record.Kind,
			Title:       entry.Record.Title,
			SeverityRaw: entry.Record.Severity,
			Template:    entry.Record.Template,
			CVE:         entry.Record.CVE,
			Port:        entry.Record.Port,
			Tier:        entry.Record.Tier,
			Score:       entry.Record.Score,
			Lifecycle:   newJSONLifecycle(entry),
		})
	}

	return converted
}

func newJSONChanges(summary lifecycle.Summary) jsonChanges {
	return jsonChanges{
		HasBaseline: summary.HasBaseline,
		BaselineAt:  formatTime(summary.BaselineAt),
		New:         summary.New,
		Open:        summary.Open,
		Changed:     summary.Changed,
		Regression:  summary.Regression,
		Fixed:       summary.Fixed,
		StillFixed:  summary.StillFixed,
	}
}

// LoadBaseline reads a previous scan document and returns the lifecycle to
// compare the next scan against.
//
// A 0.1 document predates the lifecycle and is accepted: its findings are
// carried forward as open, which is exactly what they were. Exposures the
// previous scan recorded as fixed are carried too — forgetting them would
// turn every regression into a fresh "new" finding.
func LoadBaseline(reader io.Reader) (*lifecycle.Baseline, error) {
	var document jsonDocument
	if err := json.NewDecoder(reader).Decode(&document); err != nil {
		return nil, fmt.Errorf("read baseline scan document: %w", err)
	}

	switch document.SchemaVersion {
	case SchemaVersion, SchemaVersionBaseline:
	case "":
		return nil, fmt.Errorf(
			"baseline is not a SurfaceMatrix scan document: no schema_version",
		)
	default:
		return nil, fmt.Errorf(
			"baseline schema_version %q is not readable by this build (supports %q and %q)",
			document.SchemaVersion,
			SchemaVersionBaseline,
			SchemaVersion,
		)
	}

	scannedAt := parseTime(document.Scan.StartedAt)
	baseline := &lifecycle.Baseline{
		ScannedAt: scannedAt,
		Entries:   make(map[string]lifecycle.Entry, len(document.Findings)+len(document.Fixed)),
	}

	for _, finding := range document.Findings {
		if finding.DedupKey == "" {
			continue
		}

		entry := baselineEntry(lifecycle.Record{
			DedupKey:   finding.DedupKey,
			AssetValue: finding.AssetValue,
			Kind:       finding.Kind,
			Title:      finding.Title,
			Severity:   finding.SeverityRaw,
			Template:   finding.Template,
			CVE:        finding.CVE,
			Port:       finding.Port,
			Tier:       finding.Risk.Tier,
			Score:      finding.Risk.Score,
		}, finding.Lifecycle, scannedAt)
		if entry.State == lifecycle.StateFixed || entry.State == lifecycle.StateUnknown {
			// A present finding is not fixed, whatever the document says.
			entry.State = lifecycle.StateOpen
		}
		baseline.Entries[finding.DedupKey] = entry
	}

	for _, fixed := range document.Fixed {
		if fixed.DedupKey == "" {
			continue
		}

		entry := baselineEntry(lifecycle.Record{
			DedupKey:   fixed.DedupKey,
			AssetValue: fixed.AssetValue,
			Kind:       fixed.Kind,
			Title:      fixed.Title,
			Severity:   fixed.SeverityRaw,
			Template:   fixed.Template,
			CVE:        fixed.CVE,
			Port:       fixed.Port,
			Tier:       fixed.Tier,
			Score:      fixed.Score,
		}, fixed.Lifecycle, scannedAt)
		entry.State = lifecycle.StateFixed
		if entry.FixedAt.IsZero() {
			entry.FixedAt = scannedAt
		}
		baseline.Entries[fixed.DedupKey] = entry
	}

	return baseline, nil
}

func baselineEntry(
	record lifecycle.Record,
	state jsonLifecycle,
	scannedAt time.Time,
) lifecycle.Entry {
	entry := lifecycle.Entry{
		Record:      record,
		State:       lifecycle.State(state.State),
		FirstSeen:   parseTime(state.FirstSeen),
		LastSeen:    parseTime(state.LastSeen),
		FixedAt:     parseTime(state.FixedAt),
		TimesSeen:   state.TimesSeen,
		Regressions: state.Regressions,
	}
	if entry.FirstSeen.IsZero() {
		entry.FirstSeen = scannedAt
	}
	if entry.LastSeen.IsZero() {
		entry.LastSeen = scannedAt
	}
	if entry.TimesSeen <= 0 {
		entry.TimesSeen = 1
	}

	return entry
}

func newJSONExplanation(explanation prioritize.Explanation) jsonExplanation {
	converted := jsonExplanation{
		Headline: explanation.Headline,
		Reasons:  make([]jsonReason, 0, len(explanation.Reasons)),
	}
	for _, reason := range explanation.Reasons {
		converted.Reasons = append(converted.Reasons, jsonReason{
			Code:         reason.Code,
			Factor:       reason.Factor,
			Text:         reason.Text,
			Value:        reason.Value,
			Contribution: reason.Contribution,
			Scored:       reason.Scored,
		})
	}

	return converted
}

func newJSONRelationships(relationships []graph.RelationshipRecord) []jsonRelationship {
	converted := make([]jsonRelationship, 0, len(relationships))
	for _, record := range relationships {
		converted = append(converted, jsonRelationship{
			SourceAssetValue: record.Relationship.SourceAssetValue,
			TargetAssetValue: record.Relationship.TargetAssetValue,
			RelType:          string(record.Relationship.RelType),
			Derived:          record.Derived,
			Sources:          nonNilStrings(record.Sources),
			Occurrences:      record.Occurrences,
		})
	}

	return converted
}

func newJSONStages(stages []StageReport) []jsonStage {
	converted := make([]jsonStage, 0, len(stages))
	for _, stage := range stages {
		converted = append(converted, jsonStage{
			Stage:         stage.Stage,
			Engine:        stage.Engine,
			Binary:        stage.Binary,
			Status:        string(stage.Status),
			Reason:        stage.Reason,
			Inputs:        stage.Inputs,
			Assets:        stage.Assets,
			Services:      stage.Services,
			Findings:      stage.Findings,
			Relationships: stage.Relationships,
			DurationMS:    stage.Duration.Milliseconds(),
		})
	}

	return converted
}

// parseTime reads a timestamp written by formatTime, returning the zero time
// for anything unreadable so a hand-edited baseline degrades instead of
// failing the scan.
func parseTime(value string) time.Time {
	if value == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}
	}

	return parsed.UTC()
}

func formatTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}

	return value.UTC().Format(time.RFC3339Nano)
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}

	return values
}
