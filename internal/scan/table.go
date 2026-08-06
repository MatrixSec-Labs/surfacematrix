// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/lifecycle"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize"
	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

const emptyCell = "-"

// WriteTable renders the result as human-readable sections.
//
// Every entity field carried by the JSON document appears here too, so the two
// formats describe the same scan; the only JSON-only field is the derived
// finding dedup_key, which is an identity hash rather than scan data.
func WriteTable(writer io.Writer, result Result) error {
	summary := result.Summary()
	sections := []func(io.Writer, Result, Summary) error{
		writeHeader,
		writeTargetSection,
		writeAssetSection,
		writeServiceSection,
		writeFindingSection,
		writeDiagnosticSection,
		writeOutOfScopeSection,
		writeChangeSection,
		writeRationaleSection,
		writeTriageSection,
		writeRelationshipSection,
		writeStageSection,
		writeNoteSection,
	}

	for _, section := range sections {
		if err := section(writer, result, summary); err != nil {
			return err
		}
	}

	return nil
}

func writeHeader(writer io.Writer, result Result, summary Summary) error {
	status := "complete"
	if summary.Degraded {
		status = fmt.Sprintf(
			"degraded (%d/%d stages ran)",
			summary.StagesOK,
			len(result.Stages),
		)
	}

	authorised := strings.Join(result.Scope, ", ")
	if result.ScopeDerived {
		authorised += "  (derived from the targets; no scope was supplied)"
	}

	return writeRows(writer, "SCAN", nil, [][]string{
		{"requested", strings.Join(result.Targets.Requested, ", ")},
		{"authorised", authorised},
		{"started", formatTime(result.StartedAt)},
		{"duration", result.Duration.Round(time.Millisecond).String()},
		{"status", status},
		{"totals", fmt.Sprintf(
			"%d assets, %d services, %d findings, %d relationships",
			summary.Assets,
			summary.Services,
			summary.Findings,
			summary.Relationships,
		)},
		{"merged", fmt.Sprintf(
			"%d duplicate reports collapsed, %d relationships derived",
			summary.DuplicatesCollapsed,
			summary.DerivedRelationships,
		)},
		{"triaged", result.Triage.Note()},
		{"ranked", fmt.Sprintf(
			"P0 %d, P1 %d, P2 %d, P3 %d",
			summary.FindingsByTier[prioritize.TierP0.String()],
			summary.FindingsByTier[prioritize.TierP1.String()],
			summary.FindingsByTier[prioritize.TierP2.String()],
			summary.FindingsByTier[prioritize.TierP3.String()],
		)},
	})
}

func writeTargetSection(writer io.Writer, result Result, _ Summary) error {
	report := result.Targets
	rows := make([][]string, 0,
		len(report.Accepted)+len(report.Excluded)+len(report.Invalid)+
			len(report.ExcludedDiscovered)+len(report.InvalidDiscovered))

	for _, accepted := range report.Accepted {
		rows = append(rows, []string{"accepted", accepted.Value, string(accepted.Kind), emptyCell})
	}
	for _, excluded := range report.Excluded {
		rows = append(rows, []string{
			"excluded", excluded.Target.Value, string(excluded.Target.Kind), excluded.Reason,
		})
	}
	for _, invalid := range report.Invalid {
		rows = append(rows, []string{"invalid", invalid.Raw, emptyCell, errorText(invalid.Err)})
	}
	for _, excluded := range report.ExcludedDiscovered {
		rows = append(rows, []string{
			"excluded-discovered",
			excluded.Target.Value,
			string(excluded.Target.Kind),
			excluded.Reason,
		})
	}
	for _, invalid := range report.InvalidDiscovered {
		rows = append(rows, []string{
			"invalid-discovered", invalid.Raw, emptyCell, errorText(invalid.Err),
		})
	}

	return writeRows(
		writer,
		fmt.Sprintf("TARGETS (%d)", len(rows)),
		[]string{"STATE", "VALUE", "KIND", "DETAIL"},
		rows,
	)
}

func writeAssetSection(writer io.Writer, result Result, _ Summary) error {
	rows := make([][]string, 0, len(result.Assets))
	for _, record := range result.Assets {
		rows = append(rows, []string{
			text(record.Asset.Value),
			sourcesCell(record.Sources),
		})
	}

	return writeRows(
		writer,
		fmt.Sprintf("ASSETS (%d)", len(result.Assets)),
		[]string{"VALUE", "SOURCES"},
		rows,
	)
}

func writeServiceSection(writer io.Writer, result Result, _ Summary) error {
	rows := make([][]string, 0, len(result.Services))
	for _, record := range result.Services {
		rows = append(rows, append(serviceRow(record.Service), sourcesCell(record.Sources)))
	}

	return writeRows(
		writer,
		fmt.Sprintf("SERVICES (%d)", len(result.Services)),
		[]string{
			"ASSET", "PROTOCOL", "PORT", "SCHEME", "STATUS",
			"TITLE", "WEBSERVER", "TECHNOLOGIES", "URL", "TLS", "SOURCES",
		},
		rows,
	)
}

func serviceRow(service graph.Service) []string {
	row := []string{
		text(service.AssetValue),
		text(service.Protocol),
		formatPort(service.Port),
		emptyCell, emptyCell, emptyCell, emptyCell, emptyCell, emptyCell, emptyCell,
	}
	if service.HTTP == nil {
		return row
	}

	row[3] = text(service.HTTP.Scheme)
	row[4] = emptyCell
	if service.HTTP.StatusCode > 0 {
		row[4] = strconv.Itoa(service.HTTP.StatusCode)
	}
	row[5] = text(service.HTTP.Title)
	row[6] = text(service.HTTP.Webserver)
	row[7] = text(strings.Join(service.HTTP.Technologies, ","))
	row[8] = text(service.HTTP.URL)
	if tls := service.HTTP.TLS; tls != nil {
		row[9] = text(fmt.Sprintf(
			"issuer=%s subject=%s san=%s not_before=%s not_after=%s",
			text(tls.Issuer),
			text(tls.Subject),
			text(strings.Join(tls.SubjectAN, ",")),
			text(tls.NotBefore),
			text(tls.NotAfter),
		))
	}

	return row
}

// writeFindingSection prints findings in ranked order: tier first, then score.
func writeFindingSection(writer io.Writer, result Result, _ Summary) error {
	rows := make([][]string, 0, len(result.Findings))
	for _, scored := range result.Findings {
		record := scored.Record
		rows = append(rows, []string{
			tierCell(scored.Risk),
			strconv.FormatFloat(scored.Risk.Score, 'f', 1, 64),
			text(string(scored.Lifecycle.State)),
			text(record.Finding.Severity),
			text(string(record.Finding.Kind)),
			text(record.Finding.AssetValue),
			formatPort(record.Finding.Port),
			text(record.Finding.Title),
			text(record.Finding.Template),
			text(record.Finding.CVE),
			text(record.Finding.SourceEngine),
			text(record.Finding.MatchedAt),
			sourcesCell(record.Sources),
			triageCell(scored.Triage),
		})
	}

	return writeRows(
		writer,
		fmt.Sprintf("FINDINGS (%d)", len(result.Findings)),
		[]string{
			"TIER", "SCORE", "LIFECYCLE", "SEVERITY", "KIND", "ASSET", "PORT",
			"TITLE", "TEMPLATE", "CVE", "ENGINE", "MATCHED AT", "SOURCES", "AI",
		},
		rows,
	)
}

// writeDiagnosticSection prints informational matches, below the findings and
// without a tier.
//
// They are shown because an operator may want the inventory detail, and kept
// out of the findings table because they are not things to fix. A reader who
// sees "FINDINGS (2)" should be looking at two pieces of work, not at two
// pieces of work buried in twenty observations.
func writeDiagnosticSection(writer io.Writer, result Result, _ Summary) error {
	rows := make([][]string, 0, len(result.Diagnostics))
	for _, record := range result.Diagnostics {
		rows = append(rows, []string{
			text(record.Finding.Severity),
			text(string(record.Finding.Kind)),
			text(record.Finding.AssetValue),
			formatPort(record.Finding.Port),
			text(record.Finding.Title),
			text(record.Finding.Template),
			text(record.Finding.SourceEngine),
			sourcesCell(record.Sources),
		})
	}

	return writeRows(
		writer,
		fmt.Sprintf("DIAGNOSTICS (%d, not ranked)", len(result.Diagnostics)),
		[]string{"SEVERITY", "KIND", "ASSET", "PORT", "TITLE", "TEMPLATE", "ENGINE", "SOURCES"},
		rows,
	)
}

// writeOutOfScopeSection prints what discovery found and probing never
// touched.
//
// It is the record that the boundary held, and it is inventory in its own
// right: a name next to yours that you have no authorisation for is still
// something an operator wants to know exists.
func writeOutOfScopeSection(writer io.Writer, result Result, _ Summary) error {
	rows := make([][]string, 0, len(result.OutOfScope))
	for _, asset := range result.OutOfScope {
		rows = append(rows, []string{
			text(asset.Value),
			text(asset.WithheldFrom),
			text(asset.Reason),
		})
	}

	return writeRows(
		writer,
		fmt.Sprintf("OUT OF SCOPE (%d, discovered and not scanned)", len(result.OutOfScope)),
		[]string{"ASSET", "WITHHELD FROM", "WHY"},
		rows,
	)
}

// tierCell marks a tier that a verifier decided rather than the heuristics.
//
// Without it a KEV-listed exposure sitting in P3 reads as a bug in the
// ranking. The mark says the demotion was somebody's tested verdict; the
// rationale below the table says whose.
func tierCell(risk prioritize.RiskScore) string {
	tier := risk.Tier.String()
	switch risk.Verification.State {
	case prioritize.VerificationExploitable:
		return tier + " verified"
	case prioritize.VerificationNotExploitable:
		return tier + " verified-not"
	default:
		return tier
	}
}

// triageCell renders the AI verdict compactly: an empty cell means no model
// judged this finding, which is different from a model finding nothing.
func triageCell(verdict *triage.Result) string {
	if verdict == nil {
		return emptyCell
	}

	parts := make([]string, 0, 3)
	if verdict.FalsePositiveConfidence != nil {
		parts = append(parts, fmt.Sprintf("fp %.2f", *verdict.FalsePositiveConfidence))
	}
	if verdict.OwnershipGuess != "" {
		parts = append(parts, "owner "+verdict.OwnershipGuess)
	}
	if verdict.RemediationDraft != "" {
		parts = append(parts, "draft")
	}
	if len(parts) == 0 {
		return emptyCell
	}

	return text(strings.Join(parts, "; "))
}

// writeTriageSection prints the AI layer's output: the drafts an operator
// would act on, and anything it was asked to hide.
func writeTriageSection(writer io.Writer, result Result, _ Summary) error {
	if result.Triage.Skipped && len(result.Suppressed) == 0 {
		// Nothing ran and nothing was hidden; the skip is already in NOTES.
		return nil
	}

	title := fmt.Sprintf(
		"AI TRIAGE (judged %d, suppressed %d)",
		len(result.Triage.Results),
		len(result.Suppressed),
	)

	rows := make([][]string, 0, len(result.Findings)+len(result.Suppressed))
	for _, scored := range result.Findings {
		if scored.Triage == nil || scored.Triage.RemediationDraft == "" {
			continue
		}
		rows = append(rows, []string{
			"draft",
			scored.Risk.Tier.String(),
			text(findingLabel(scored.Record.Finding)),
			text(scored.Triage.RemediationDraft),
			text(scored.Triage.ReplayID),
		})
	}
	for _, scored := range result.Suppressed {
		confidence := emptyCell
		if scored.Triage != nil && scored.Triage.FalsePositiveConfidence != nil {
			confidence = fmt.Sprintf("fp %.2f", *scored.Triage.FalsePositiveConfidence)
		}
		replayID := emptyCell
		if scored.Triage != nil {
			replayID = text(scored.Triage.ReplayID)
		}
		rows = append(rows, []string{
			"suppressed",
			scored.Risk.Tier.String(),
			text(findingLabel(scored.Record.Finding)),
			confidence,
			replayID,
		})
	}

	return writeRows(writer, title, []string{"KIND", "TIER", "EXPOSURE", "DETAIL", "REPLAY"}, rows)
}

// writeChangeSection reports what moved since the baseline. It is omitted
// entirely when no baseline was supplied, because "nothing changed" and
// "nothing to compare against" are different statements.
func writeChangeSection(writer io.Writer, result Result, _ Summary) error {
	if !result.Changes.HasBaseline {
		return nil
	}

	title := fmt.Sprintf(
		"CHANGES SINCE %s (new %d, changed %d, regression %d, fixed %d, open %d)",
		formatTime(result.Changes.BaselineAt),
		result.Changes.New,
		result.Changes.Changed,
		result.Changes.Regression,
		result.Changes.Fixed,
		result.Changes.Open,
	)

	rows := make([][]string, 0, len(result.Findings)+len(result.Fixed))
	for _, scored := range result.Findings {
		state := scored.Lifecycle.State
		if state != lifecycle.StateNew && state != lifecycle.StateChanged &&
			state != lifecycle.StateRegression {
			continue
		}

		rows = append(rows, []string{
			string(state),
			scored.Risk.Tier.String(),
			text(findingLabel(scored.Record.Finding)),
			lifecycleDetail(scored.Lifecycle),
		})
	}
	for _, entry := range result.Fixed {
		if entry.FixedAt.Before(result.Changes.BaselineAt) {
			// Fixed in an earlier scan and still gone: remembered so a return
			// reads as a regression, but not re-announced as news.
			continue
		}

		rows = append(rows, []string{
			string(entry.State),
			text(entry.Record.Tier),
			text(fixedLabel(entry.Record)),
			lifecycleDetail(entry),
		})
	}

	return writeRows(writer, title, []string{"STATE", "TIER", "EXPOSURE", "HISTORY"}, rows)
}

func lifecycleDetail(entry lifecycle.Entry) string {
	detail := fmt.Sprintf("first seen %s", shortDate(entry.FirstSeen))
	if entry.TimesSeen > 1 {
		detail += fmt.Sprintf(", seen %d times", entry.TimesSeen)
	}
	if entry.Regressions > 0 {
		detail += fmt.Sprintf(", returned %d times", entry.Regressions)
	}
	if !entry.FixedAt.IsZero() {
		detail += fmt.Sprintf(", fixed %s", shortDate(entry.FixedAt))
	}

	return detail
}

func fixedLabel(record lifecycle.Record) string {
	label := record.AssetValue
	if record.Port != 0 {
		label += ":" + formatPort(record.Port)
	}
	if title := strings.TrimSpace(record.Title); title != "" {
		label += "  " + title
	}
	if identifier := firstNonEmptyCell(record.CVE, record.Template); identifier != emptyCell {
		label += "  [" + identifier + "]"
	}

	return label
}

func shortDate(value time.Time) string {
	if value.IsZero() {
		return emptyCell
	}

	return value.UTC().Format("2006-01-02")
}

// RationaleLimit is how many top-ranked findings get a printed rationale.
// The JSON document always carries the rationale for every finding.
const RationaleLimit = 10

// writeRationaleSection answers "why does this rank first" for the top
// findings, using the same wording the JSON document carries.
func writeRationaleSection(writer io.Writer, result Result, _ Summary) error {
	shown := min(len(result.Findings), RationaleLimit)
	title := fmt.Sprintf("WHY THESE RANK FIRST (%d)", shown)
	if shown < len(result.Findings) {
		title = fmt.Sprintf("WHY THESE RANK FIRST (top %d of %d)", shown, len(result.Findings))
	}

	if shown == 0 {
		return writeRows(writer, title, nil, nil)
	}

	if _, err := fmt.Fprintf(writer, "%s\n", title); err != nil {
		return fmt.Errorf("write scan table section %q: %w", title, err)
	}

	for index, scored := range result.Findings[:shown] {
		finding := scored.Record.Finding
		_, err := fmt.Fprintf(
			writer,
			"  %d. %s\n     %s\n",
			index+1,
			scored.Explanation.Headline,
			text(findingLabel(finding)),
		)
		if err != nil {
			return fmt.Errorf("write scan table section %q: %w", title, err)
		}

		table := tabwriter.NewWriter(writer, 0, 0, 2, ' ', 0)
		for _, reason := range scored.Explanation.Reasons {
			contribution := emptyCell
			if reason.Scored {
				contribution = fmt.Sprintf("%+.1f", reason.Contribution)
			}

			_, err := fmt.Fprintf(
				table,
				"       %s\t%s\t%s\n",
				strings.ReplaceAll(reason.Factor, "_", " "),
				contribution,
				text(reason.Text),
			)
			if err != nil {
				return fmt.Errorf("write scan table section %q: %w", title, err)
			}
		}
		if err := table.Flush(); err != nil {
			return fmt.Errorf("write scan table section %q: %w", title, err)
		}
	}

	if _, err := fmt.Fprintln(writer); err != nil {
		return fmt.Errorf("write scan table section %q: %w", title, err)
	}

	return nil
}

// findingLabel identifies a finding in one line of rationale output.
func findingLabel(finding graph.Finding) string {
	label := finding.AssetValue
	if finding.Port != 0 {
		label += ":" + formatPort(finding.Port)
	}
	if title := strings.TrimSpace(finding.Title); title != "" {
		label += "  " + title
	}
	if identifier := firstNonEmptyCell(finding.CVE, finding.Template); identifier != emptyCell {
		label += "  [" + identifier + "]"
	}

	return label
}

func firstNonEmptyCell(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}

	return emptyCell
}

func writeRelationshipSection(writer io.Writer, result Result, _ Summary) error {
	rows := make([][]string, 0, len(result.Relationships))
	for _, record := range result.Relationships {
		origin := "engine"
		if record.Derived {
			origin = "derived"
		}

		rows = append(rows, []string{
			text(record.Relationship.SourceAssetValue),
			text(string(record.Relationship.RelType)),
			text(record.Relationship.TargetAssetValue),
			origin,
			sourcesCell(record.Sources),
		})
	}

	return writeRows(
		writer,
		fmt.Sprintf("RELATIONSHIPS (%d)", len(result.Relationships)),
		[]string{"SOURCE", "REL TYPE", "TARGET", "ORIGIN", "SOURCES"},
		rows,
	)
}

func writeStageSection(writer io.Writer, result Result, _ Summary) error {
	rows := make([][]string, 0, len(result.Stages))
	for _, stage := range result.Stages {
		rows = append(rows, []string{
			stage.Stage,
			text(stage.Engine),
			text(stage.Binary),
			string(stage.Status),
			strconv.Itoa(stage.Inputs),
			strconv.Itoa(stage.Assets),
			strconv.Itoa(stage.Services),
			strconv.Itoa(stage.Findings),
			strconv.Itoa(stage.Relationships),
			stage.Duration.Round(time.Millisecond).String(),
			text(stage.Reason),
		})
	}

	return writeRows(
		writer,
		fmt.Sprintf("STAGES (%d)", len(result.Stages)),
		[]string{
			"STAGE", "ENGINE", "BINARY", "STATUS", "INPUTS", "ASSETS",
			"SERVICES", "FINDINGS", "RELATIONSHIPS", "DURATION", "DETAIL",
		},
		rows,
	)
}

func writeNoteSection(writer io.Writer, _ Result, summary Summary) error {
	rows := make([][]string, 0, len(summary.Notes))
	for _, note := range summary.Notes {
		rows = append(rows, []string{note})
	}

	return writeRows(writer, fmt.Sprintf("NOTES (%d)", len(summary.Notes)), nil, rows)
}

// writeRows prints one titled section. An empty body prints "none" so a reader
// can tell an empty section from a missing one.
func writeRows(writer io.Writer, title string, header []string, rows [][]string) error {
	if _, err := fmt.Fprintf(writer, "%s\n", title); err != nil {
		return fmt.Errorf("write scan table section %q: %w", title, err)
	}

	if len(rows) == 0 {
		if _, err := fmt.Fprint(writer, "  none\n\n"); err != nil {
			return fmt.Errorf("write scan table section %q: %w", title, err)
		}

		return nil
	}

	table := tabwriter.NewWriter(writer, 0, 0, 2, ' ', 0)
	if len(header) > 0 {
		if _, err := fmt.Fprintf(table, "  %s\n", strings.Join(header, "\t")); err != nil {
			return fmt.Errorf("write scan table section %q: %w", title, err)
		}
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(table, "  %s\n", strings.Join(row, "\t")); err != nil {
			return fmt.Errorf("write scan table section %q: %w", title, err)
		}
	}
	if err := table.Flush(); err != nil {
		return fmt.Errorf("write scan table section %q: %w", title, err)
	}

	if _, err := fmt.Fprintln(writer); err != nil {
		return fmt.Errorf("write scan table section %q: %w", title, err)
	}

	return nil
}

// sourcesCell lists the engines that reported a record, which is how a reader
// sees that two engines agreed on one merged row.
func sourcesCell(sources []string) string {
	return text(strings.Join(sources, ","))
}

func text(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return emptyCell
	}

	return strings.Join(strings.Fields(trimmed), " ")
}

func formatPort(port uint16) string {
	if port == 0 {
		return emptyCell
	}

	return strconv.FormatUint(uint64(port), 10)
}

func errorText(err error) string {
	if err == nil {
		return emptyCell
	}

	return text(err.Error())
}
