// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

// renderedResult runs the golden path fixture so both renderers describe the
// same scan.
func renderedResult(t *testing.T) Result {
	t.Helper()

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
				Title:        "API",
				Webserver:    "nginx",
				Technologies: []string{"nginx", "php"},
				TLS: &graph.TLSInfo{
					Issuer:    "CN=Example CA",
					Subject:   "CN=api.example.com",
					SubjectAN: []string{"api.example.com"},
					NotBefore: "2026-01-01T00:00:00Z",
					NotAfter:  "2027-01-01T00:00:00Z",
				},
			},
		}},
	})

	pipeline := New(Options{Engines: fakeEngineSet(), Runner: runner, Now: steppingClock()})
	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	return result
}

func TestWriteJSONDocumentShape(t *testing.T) {
	var buffer bytes.Buffer
	if err := WriteJSON(&buffer, renderedResult(t)); err != nil {
		t.Fatalf("write JSON: %v", err)
	}

	var document map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &document); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, buffer.String())
	}

	for _, key := range []string{
		"schema_version", "scan", "targets", "assets",
		"services", "findings", "relationships", "stages", "summary",
	} {
		if _, ok := document[key]; !ok {
			t.Errorf("document is missing key %q", key)
		}
	}
	if document["schema_version"] != SchemaVersion {
		t.Errorf("schema_version = %v, want %q", document["schema_version"], SchemaVersion)
	}

	scanSection, _ := document["scan"].(map[string]any)
	if scanSection["started_at"] != "2026-07-24T10:00:00Z" {
		t.Errorf("started_at = %v, want the injected clock value", scanSection["started_at"])
	}
	if _, ok := scanSection["duration_ms"]; !ok {
		t.Error("scan section is missing duration_ms")
	}

	findings, _ := document["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	finding, _ := findings[0].(map[string]any)
	for key, want := range map[string]any{
		"asset_value":   "api.example.com",
		"kind":          "misconfig",
		"title":         "Exposed admin panel",
		"severity_raw":  "high",
		"source_engine": "nuclei",
		"template":      "exposed-panel",
		"cve":           "",
		"port":          float64(443),
		"matched_at":    "https://api.example.com/admin",
	} {
		if finding[key] != want {
			t.Errorf("finding[%q] = %v, want %v", key, finding[key], want)
		}
	}

	wantKey := graph.Finding{
		AssetValue: "api.example.com",
		Kind:       graph.FindingKindMisconfig,
		Template:   "exposed-panel",
		Port:       443,
	}.DedupKey()
	if finding["dedup_key"] != wantKey {
		t.Errorf("dedup_key = %v, want the contract dedup key %s", finding["dedup_key"], wantKey)
	}

	// Each finding carries its ranking and the raw factor evidence behind it.
	risk, ok := finding["risk"].(map[string]any)
	if !ok {
		t.Fatalf("finding is missing its risk object: %v", finding)
	}
	if risk["tier"] != "P2" {
		t.Errorf("tier = %v, want P2 for a reachable high-severity exposure", risk["tier"])
	}
	if score, _ := risk["score"].(float64); score <= 0 {
		t.Errorf("score = %v, want a positive score", risk["score"])
	}
	if risk["reachable"] != true {
		t.Errorf("reachable = %v, want true", risk["reachable"])
	}
	if risk["epss"] != nil {
		t.Errorf("epss = %v, want null without a feed", risk["epss"])
	}
	factors, _ := risk["factors"].([]any)
	if len(factors) != 4 {
		t.Fatalf("factors = %d, want the four contract factors", len(factors))
	}
	exploitability, _ := factors[0].(map[string]any)
	if exploitability["name"] != "exploitability" || exploitability["basis"] != "template-match" {
		t.Errorf("first factor = %v, want the exploitability basis recorded", exploitability)
	}
	if details, _ := exploitability["details"].(map[string]any); details["template"] != "exposed-panel" {
		t.Errorf("factor details = %v, want the raw evidence preserved",
			exploitability["details"])
	}

	// The rationale travels with the finding, for every finding.
	explanation, ok := risk["explanation"].(map[string]any)
	if !ok {
		t.Fatalf("finding is missing its explanation: %v", risk)
	}
	headline, _ := explanation["headline"].(string)
	if !strings.HasPrefix(headline, "P2 ") {
		t.Errorf("headline = %q, want it to open with the tier", headline)
	}
	// Four scored factors plus the shadow note: the finding sits on a
	// subdomain the scan discovered rather than one the operator requested.
	reasons, _ := explanation["reasons"].([]any)
	if len(reasons) != 5 {
		t.Fatalf("reasons = %d, want one per factor plus the shadow note", len(reasons))
	}
	note, _ := reasons[len(reasons)-1].(map[string]any)
	if note["code"] != "shadow-asset" || note["scored"] != false {
		t.Errorf("last reason = %v, want the unscored shadow note", note)
	}
	firstReason, _ := reasons[0].(map[string]any)
	for _, key := range []string{"code", "factor", "text", "value", "contribution", "scored"} {
		if _, ok := firstReason[key]; !ok {
			t.Errorf("reason is missing %q: %v", key, firstReason)
		}
	}

	summary, _ := document["summary"].(map[string]any)
	byTier, _ := summary["findings_by_tier"].(map[string]any)
	if byTier["P2"] != float64(1) {
		t.Errorf("findings_by_tier = %v, want one P2 finding", byTier)
	}

	services, _ := document["services"].([]any)
	if len(services) != 2 {
		t.Fatalf("services = %d, want 2", len(services))
	}
	web, _ := services[1].(map[string]any)
	http, ok := web["http"].(map[string]any)
	if !ok {
		t.Fatalf("web service is missing the http object: %v", web)
	}
	if http["url"] != "https://api.example.com" || http["status_code"] != float64(200) {
		t.Errorf("http object = %v, want the probed URL and status", http)
	}
	if _, ok := http["tls"].(map[string]any); !ok {
		t.Errorf("http object is missing tls: %v", http)
	}
	if bare, _ := services[0].(map[string]any); bare["http"] != nil {
		t.Errorf("port-scan service carries an http object: %v", bare)
	}
}

func TestWriteJSONEmitsArraysNotNull(t *testing.T) {
	var buffer bytes.Buffer
	if err := WriteJSON(&buffer, Result{}); err != nil {
		t.Fatalf("write JSON: %v", err)
	}

	if strings.Contains(buffer.String(), "null") {
		t.Errorf("empty document contains null:\n%s", buffer.String())
	}

	var document map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &document); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	for _, key := range []string{"assets", "services", "findings", "relationships", "stages"} {
		values, ok := document[key].([]any)
		if !ok {
			t.Errorf("%s is not an array: %v", key, document[key])

			continue
		}
		if len(values) != 0 {
			t.Errorf("%s = %v, want an empty array", key, values)
		}
	}
	if !strings.HasSuffix(buffer.String(), "\n") {
		t.Error("document is not newline terminated")
	}
}

func TestWriteTableRendersEverySection(t *testing.T) {
	var buffer bytes.Buffer
	if err := WriteTable(&buffer, renderedResult(t)); err != nil {
		t.Fatalf("write table: %v", err)
	}

	rendered := buffer.String()
	for _, want := range []string{
		"SCAN", "TARGETS (1)", "ASSETS (5)", "SERVICES (2)",
		"FINDINGS (1)", "WHY THESE RANK FIRST (1)",
		"RELATIONSHIPS (8)", "STAGES (6)", "NOTES (",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("table is missing section %q:\n%s", want, rendered)
		}
	}
	for _, want := range []string{
		"example.com", "api.example.com", "93.184.216.34", "8080",
		"https://api.example.com", "Exposed admin panel", "exposed-panel",
		"high", "misconfig", "nginx", "CN=Example CA",
		"subdomain-enumeration", "exposure-detection",
		// Engine-reported and derived edges are both shown, and labelled.
		"resolves_to", "subdomain_of", "runs_service", "presents_cert", "exposes",
		"derived", "duplicate reports collapsed",
		// Ranked output and the reason the ranking had no feed data.
		"TIER", "SCORE", "P2", "kev feed unavailable",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("table is missing value %q:\n%s", want, rendered)
		}
	}
}

// TestOutputFormatsAgree pins the acceptance requirement that the table and the
// JSON document describe the same scan data.
func TestOutputFormatsAgree(t *testing.T) {
	result := renderedResult(t)

	var jsonBuffer, tableBuffer bytes.Buffer
	if err := WriteJSON(&jsonBuffer, result); err != nil {
		t.Fatalf("write JSON: %v", err)
	}
	if err := WriteTable(&tableBuffer, result); err != nil {
		t.Fatalf("write table: %v", err)
	}

	document := newJSONDocument(result)
	rendered := tableBuffer.String()

	for _, asset := range document.Assets {
		if !strings.Contains(rendered, asset.Value) {
			t.Errorf("table is missing asset %q", asset.Value)
		}
	}
	for _, service := range document.Services {
		if !strings.Contains(rendered, service.AssetValue) {
			t.Errorf("table is missing service asset %q", service.AssetValue)
		}
		if service.HTTP != nil && !strings.Contains(rendered, service.HTTP.URL) {
			t.Errorf("table is missing service URL %q", service.HTTP.URL)
		}
	}
	for _, finding := range document.Findings {
		for _, field := range []string{
			finding.AssetValue,
			finding.Kind,
			finding.Title,
			finding.SeverityRaw,
			finding.SourceEngine,
			finding.Template,
			finding.MatchedAt,
		} {
			if field != "" && !strings.Contains(rendered, field) {
				t.Errorf("table is missing finding field %q", field)
			}
		}
	}
	// The rationale is the same text in both formats, headline and every line.
	for _, finding := range document.Findings {
		if !strings.Contains(rendered, finding.Risk.Explanation.Headline) {
			t.Errorf("table is missing the rationale headline %q",
				finding.Risk.Explanation.Headline)
		}
		for _, reason := range finding.Risk.Explanation.Reasons {
			if !strings.Contains(rendered, reason.Text) {
				t.Errorf("table is missing the rationale line %q", reason.Text)
			}
		}
	}
	for _, relationship := range document.Relationships {
		if !strings.Contains(rendered, relationship.RelType) {
			t.Errorf("table is missing relationship type %q", relationship.RelType)
		}
	}
	for _, stage := range document.Stages {
		if !strings.Contains(rendered, stage.Stage) {
			t.Errorf("table is missing stage %q", stage.Stage)
		}
		if !strings.Contains(rendered, stage.Status) {
			t.Errorf("table is missing stage status %q", stage.Status)
		}
	}
}

func TestWriteTableReportsDegradation(t *testing.T) {
	runner := goldenPathRunner()
	runner.summaries[fakeSubfinder.Name()] = statusSummary(
		fakeSubfinder,
		discovery.EngineStatusSkippedMissingBinary,
		`required binary "subfinder" is unavailable`,
	)
	pipeline := New(Options{Engines: fakeEngineSet(), Runner: runner, Now: steppingClock()})
	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	var buffer bytes.Buffer
	if err := WriteTable(&buffer, result); err != nil {
		t.Fatalf("write table: %v", err)
	}

	rendered := buffer.String()
	for _, want := range []string{
		"degraded (5/6 stages ran)",
		"skipped-missing-binary",
		"NOTES (",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("table is missing %q:\n%s", want, rendered)
		}
	}
}

func TestWriteTableReportsEmptySections(t *testing.T) {
	var buffer bytes.Buffer
	if err := WriteTable(&buffer, Result{}); err != nil {
		t.Fatalf("write table: %v", err)
	}

	rendered := buffer.String()
	if strings.Count(rendered, "none") < 6 {
		t.Errorf("empty result does not mark its empty sections:\n%s", rendered)
	}
	if !strings.Contains(rendered, "complete") {
		t.Errorf("empty result is not reported as complete:\n%s", rendered)
	}
}
