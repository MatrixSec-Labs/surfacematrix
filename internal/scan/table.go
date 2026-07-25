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

	return writeRows(writer, "SCAN", nil, [][]string{
		{"requested", strings.Join(result.Targets.Requested, ", ")},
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
	for _, asset := range result.Assets {
		rows = append(rows, []string{text(asset.Value)})
	}

	return writeRows(
		writer,
		fmt.Sprintf("ASSETS (%d)", len(result.Assets)),
		[]string{"VALUE"},
		rows,
	)
}

func writeServiceSection(writer io.Writer, result Result, _ Summary) error {
	rows := make([][]string, 0, len(result.Services))
	for _, service := range result.Services {
		rows = append(rows, serviceRow(service))
	}

	return writeRows(
		writer,
		fmt.Sprintf("SERVICES (%d)", len(result.Services)),
		[]string{
			"ASSET", "PROTOCOL", "PORT", "SCHEME", "STATUS",
			"TITLE", "WEBSERVER", "TECHNOLOGIES", "URL", "TLS",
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

func writeFindingSection(writer io.Writer, result Result, _ Summary) error {
	rows := make([][]string, 0, len(result.Findings))
	for _, finding := range result.Findings {
		rows = append(rows, []string{
			text(finding.Severity),
			text(string(finding.Kind)),
			text(finding.AssetValue),
			formatPort(finding.Port),
			text(finding.Title),
			text(finding.Template),
			text(finding.CVE),
			text(finding.SourceEngine),
			text(finding.MatchedAt),
		})
	}

	return writeRows(
		writer,
		fmt.Sprintf("FINDINGS (%d)", len(result.Findings)),
		[]string{
			"SEVERITY", "KIND", "ASSET", "PORT", "TITLE",
			"TEMPLATE", "CVE", "ENGINE", "MATCHED AT",
		},
		rows,
	)
}

func writeRelationshipSection(writer io.Writer, result Result, _ Summary) error {
	rows := make([][]string, 0, len(result.Relationships))
	for _, relationship := range result.Relationships {
		rows = append(rows, []string{
			text(relationship.SourceAssetValue),
			text(string(relationship.RelType)),
			text(relationship.TargetAssetValue),
		})
	}

	return writeRows(
		writer,
		fmt.Sprintf("RELATIONSHIPS (%d)", len(result.Relationships)),
		[]string{"SOURCE", "REL TYPE", "TARGET"},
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
