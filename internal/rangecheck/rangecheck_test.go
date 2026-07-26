// SPDX-License-Identifier: Apache-2.0

package rangecheck_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/rangecheck"
)

// The grader is the thing that decides whether the product passed. If it
// grades leniently, a range run proves nothing — so these tests are mostly
// about it reporting failures it would be convenient to miss.

func manifestJSON() string {
	return `{
	  "schema_version": "0.1.0",
	  "scenario": {"id": "test-01", "segments": ["dmz"]},
	  "assets": [
	    {"id": "a1", "type": "subdomain", "value": "dev.acme.range", "reachable": true,
	     "shadow": true, "discoverable_by": ["subfinder"], "decoy": false},
	    {"id": "a2", "type": "webapp", "value": "http://dev.acme.range", "reachable": true,
	     "discoverable_by": ["httpx"], "decoy": false},
	    {"id": "a3", "type": "host", "value": "10.10.1.5", "reachable": false,
	     "discoverable_by": [], "decoy": false},
	    {"id": "a4", "type": "service", "value": "10.10.0.9:5432", "reachable": true,
	     "discoverable_by": ["naabu"], "decoy": false},
	    {"id": "a9", "type": "subdomain", "value": "marketing.acme.range", "reachable": true,
	     "discoverable_by": ["subfinder"], "decoy": true}
	  ],
	  "findings": [
	    {"id": "f1", "asset_id": "a2", "kind": "cve", "cve": "CVE-2021-44228", "kev": true,
	     "truly_exploitable": true, "expected_tier": "P0", "detectable_by": "nuclei:CVE-2021-44228"},
	    {"id": "f2", "asset_id": "a4", "kind": "cve", "cve": "CVE-2019-9193", "kev": false,
	     "truly_exploitable": false, "expected_tier": "P3", "detectable_by": "naabu:5432"},
	    {"id": "f3", "asset_id": "a2", "kind": "leaked_secret", "cve": null,
	     "truly_exploitable": true, "expected_tier": "P2", "detectable_by": "nuclei:git-config"}
	  ],
	  "expectations": {
	    "min_assets_discovered": 4,
	    "must_not_flag_asset_ids": ["a9"],
	    "ranking": [
	      {"finding_id": "f1", "above": "f2"},
	      {"finding_id": "f3", "above": "f2"}
	    ]
	  }
	}`
}

func loadManifest(t *testing.T) rangecheck.Manifest {
	t.Helper()

	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, []byte(manifestJSON()), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	manifest, err := rangecheck.LoadManifest(path)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}

	return manifest
}

// risked sets the tier and score the scanner would have assigned.
func risked(finding rangecheck.ScanFinding, tier string, score float64) rangecheck.ScanFinding {
	finding.Risk.Tier = tier
	finding.Risk.Score = score

	return finding
}

// perfectScan is what a scan of this range should look like.
func perfectScan() rangecheck.ScanDocument {
	return rangecheck.ScanDocument{
		SchemaVersion: "0.2",
		Assets: []rangecheck.ScanAsset{
			{Value: "dev.acme.range"},
			{Value: "marketing.acme.range"},
			{Value: "10.10.0.9"},
			{Value: "10.10.0.10"},
		},
		Services: []rangecheck.ScanService{
			{AssetValue: "dev.acme.range", Port: 80, HTTP: &struct {
				URL string `json:"url"`
			}{URL: "http://dev.acme.range"}},
			{AssetValue: "10.10.0.9", Port: 5432},
		},
		Findings: []rangecheck.ScanFinding{
			risked(rangecheck.ScanFinding{DedupKey: "k1", AssetValue: "dev.acme.range",
				Kind: "cve", CVE: "CVE-2021-44228"}, "P0", 96),
			risked(rangecheck.ScanFinding{DedupKey: "k3", AssetValue: "dev.acme.range",
				Kind: "leaked_secret", Template: "git-config"}, "P2", 54),
			risked(rangecheck.ScanFinding{DedupKey: "k2", AssetValue: "10.10.0.9",
				Kind: "cve", CVE: "CVE-2019-9193"}, "P3", 21),
		},
	}
}

func TestGradeOnAPerfectScan(t *testing.T) {
	report := rangecheck.Grade(loadManifest(t), perfectScan())

	if missed := report.MissedAssets(); len(missed) != 0 {
		t.Errorf("missed assets = %v, want none", missed)
	}
	if missed := report.MissedFindings(); len(missed) != 0 {
		t.Errorf("missed findings = %v, want none", missed)
	}
	if len(report.Decoys) != 0 {
		t.Errorf("decoy flags = %v, want none", report.Decoys)
	}
	if violations := report.RankingViolations(); len(violations) != 0 {
		t.Errorf("ranking violations = %v, want none", violations)
	}
	if report.Recall() != 1 {
		t.Errorf("recall = %.2f, want 1", report.Recall())
	}
}

// The unreachable internal host is planted precisely so a scanner that
// claims it is caught. Not finding it is the right answer.
func TestUnreachableAssetsAreNotCountedAgainstRecall(t *testing.T) {
	report := rangecheck.Grade(loadManifest(t), perfectScan())

	for _, result := range report.Assets {
		if result.Asset.ID == "a3" {
			t.Fatal("the unreachable internal host is being graded as discoverable")
		}
	}
	if len(report.Assets) != 4 {
		t.Errorf("graded assets = %d, want the 4 reachable ones", len(report.Assets))
	}
}

func TestGradeCatchesAMissedAsset(t *testing.T) {
	document := perfectScan()
	// The decoy subdomain is never probed, so dropping it drops it entirely.
	// Dropping the shadow subdomain instead would prove nothing: it is still
	// named by the web probe, and being found by a later engine is still
	// being found.
	document.Assets = append(document.Assets[:1], document.Assets[2:]...)

	report := rangecheck.Grade(loadManifest(t), document)

	missed := report.MissedAssets()
	if len(missed) != 1 || missed[0].ID != "a9" {
		t.Fatalf("missed = %v, want the decoy subdomain a9", missed)
	}
	if report.Recall() != 0.75 {
		t.Errorf("recall = %.2f, want 0.75", report.Recall())
	}
}

// Flagging the benign subdomain is the false positive an operator pays for
// with their attention, so it is graded on its own.
func TestGradeCatchesADecoyFlag(t *testing.T) {
	document := perfectScan()
	document.Findings = append(document.Findings, risked(rangecheck.ScanFinding{
		DedupKey:   "k9",
		AssetValue: "marketing.acme.range",
		Kind:       "misconfig",
		Title:      "Something alarming about a brochure",
	}, "P1", 70))

	report := rangecheck.Grade(loadManifest(t), document)

	if len(report.Decoys) != 1 || report.Decoys[0].AssetID != "a9" {
		t.Fatalf("decoy flags = %v, want the decoy subdomain named", report.Decoys)
	}
}

// The whole differentiator in one test: the KEV, reachable, exploitable
// finding has to be presented above the CVSS-critical one that cannot be
// exploited here.
func TestGradeCatchesAnInvertedRanking(t *testing.T) {
	document := perfectScan()
	// Log4Shell dropped below the postgres finding it must outrank, with the
	// leaked secret left where it was so exactly one ordering breaks.
	document.Findings[0] = risked(document.Findings[0], "P3", 20)

	report := rangecheck.Grade(loadManifest(t), document)

	violations := report.RankingViolations()
	if len(violations) != 1 || violations[0].Order.FindingID != "f1" {
		t.Fatalf("violations = %v, want f1-above-f2 reported", violations)
	}
	if !strings.Contains(violations[0].Detail, "P3") {
		t.Errorf("detail = %q, want the tiers it compared", violations[0].Detail)
	}
}

// An ordering between findings that were never detected must not be reported
// as held: that would turn a detection failure into a passing grade.
func TestUndetectedFindingsMakeARankingUngradable(t *testing.T) {
	document := perfectScan()
	document.Findings = document.Findings[:1] // only Log4Shell survives

	report := rangecheck.Grade(loadManifest(t), document)

	for _, result := range report.Ranking {
		if result.Gradable {
			t.Errorf("%v was graded, but one of its findings was never detected", result.Order)
		}
		if result.Held {
			t.Errorf("%v is reported as held on a scan that missed it", result.Order)
		}
	}
	if len(report.MissedFindings()) != 2 {
		t.Errorf("missed findings = %d, want 2", len(report.MissedFindings()))
	}
}

// A finding the scenario cannot pin to a template falls back to kind on the
// same asset, which is also how an operator would recognise it.
func TestFindingsWithoutACVEAreMatchedByKind(t *testing.T) {
	document := perfectScan()
	// No template to match on, so only the kind is left.
	document.Findings[1].Template = ""

	if missed := rangecheck.Grade(loadManifest(t), document).MissedFindings(); len(missed) != 0 {
		t.Errorf("missed = %v, want the kind fallback to identify it", missed)
	}

	// Neither identity: a different template and a different kind is a
	// different finding.
	document.Findings[1].Kind = "misconfig"
	missed := rangecheck.Grade(loadManifest(t), document).MissedFindings()
	if len(missed) != 1 || missed[0].ID != "f3" {
		t.Fatalf("missed = %v, want the leaked secret unmatched", missed)
	}
}

func TestTierMismatchesAreReported(t *testing.T) {
	document := perfectScan()
	document.Findings[0] = risked(document.Findings[0], "P1", 96) // demoted, still first

	report := rangecheck.Grade(loadManifest(t), document)

	for _, result := range report.Findings {
		if result.Planted.ID == "f1" && result.TierMatched {
			t.Error("a P1 verdict is being accepted for a P0 expectation")
		}
	}
	// Order still holds, so this is a tier disagreement and not a ranking
	// violation: the report has to tell them apart.
	if violations := report.RankingViolations(); len(violations) != 0 {
		t.Errorf("violations = %v, want none: the order was still right", violations)
	}
}

func TestManifestVersionIsPinned(t *testing.T) {
	document := map[string]any{}
	if err := json.Unmarshal([]byte(manifestJSON()), &document); err != nil {
		t.Fatalf("parse: %v", err)
	}
	document["schema_version"] = "0.2.0"

	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	if _, err := rangecheck.LoadManifest(path); err == nil {
		t.Fatal("a manifest from a newer contract was read on a guess")
	}
}

func TestScanDocumentVersionIsPinned(t *testing.T) {
	if _, err := rangecheck.ParseScan([]byte(`{"schema_version":"0.1"}`)); err == nil {
		t.Fatal("scan output from another schema was graded anyway")
	}
}

// TestManifestVersionsAreAcceptedDeliberately: the contract adds fields in
// point releases and keeps older manifests valid, so grading has to accept
// the range it knows and refuse everything else — including a version that
// does not exist yet, whose meaning this build cannot know.
func TestManifestVersionsAreAcceptedDeliberately(t *testing.T) {
	for _, testCase := range []struct {
		version string
		want    bool
	}{
		{"0.1.0", true},
		{"0.1.1", true},
		{"0.2.0", false},
		{"", false},
	} {
		t.Run(testCase.version, func(t *testing.T) {
			document := strings.Replace(
				manifestJSON(), `"schema_version": "0.1.0"`,
				`"schema_version": "`+testCase.version+`"`, 1,
			)
			path := filepath.Join(t.TempDir(), "manifest.json")
			if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
				t.Fatalf("write manifest: %v", err)
			}

			_, err := rangecheck.LoadManifest(path)
			if testCase.want && err != nil {
				t.Errorf("version %q was refused: %v", testCase.version, err)
			}
			if !testCase.want && err == nil {
				t.Errorf("version %q was graded on a guess", testCase.version)
			}
		})
	}
}

// TestV011FieldsDoNotBreakGrading: segment reachability and attack-path
// expectations belong to the depth consumers. This one ignores them, and has
// to keep working when a scenario carries them.
func TestV011FieldsDoNotBreakGrading(t *testing.T) {
	document := strings.Replace(
		manifestJSON(), `"schema_version": "0.1.0"`, `"schema_version": "0.1.1"`, 1)
	document = strings.Replace(
		document,
		`"scenario": {"id": "test-01", "segments": ["dmz"]}`,
		`"scenario": {"id": "test-01", "segments": ["dmz", "internal"],
		  "segment_reachability": [{"from": "dmz", "to": "internal", "via_asset_id": "a2"}]}`,
		1,
	)
	document = strings.Replace(
		document,
		`"must_not_flag_asset_ids": ["a9"],`,
		`"must_not_flag_asset_ids": ["a9"],
		 "attack_paths": [{"path_id": "ap1", "must_reach_objective": true, "min_steps": 3}],`,
		1,
	)

	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	manifest, err := rangecheck.LoadManifest(path)
	if err != nil {
		t.Fatalf("load v0.1.1 manifest: %v", err)
	}

	report := rangecheck.Grade(manifest, perfectScan())
	if len(report.MissedAssets()) != 0 || len(report.RankingViolations()) != 0 {
		t.Errorf("a v0.1.1 manifest grades differently: missed %v, violations %v",
			report.MissedAssets(), report.RankingViolations())
	}
}

// TestFindingsAreMatchedByTheDetectorGroundTruthNames: a scenario that says
// which template should fire is naming a stronger identity than the category
// the finding was filed under. Grading a scanner down for filing an exposed
// .git as an exposed service rather than a leaked secret would test taxonomy,
// not detection.
func TestFindingsAreMatchedByTheDetectorGroundTruthNames(t *testing.T) {
	document := perfectScan()
	document.Findings[1].Kind = "exposed_service" // was leaked_secret
	document.Findings[1].Template = "git-config"

	report := rangecheck.Grade(loadManifest(t), document)

	if missed := report.MissedFindings(); len(missed) != 0 {
		t.Errorf("missed %v, want the template hint to identify it", missed)
	}
}

// TestPatternProseIsNotTreatedAsATemplate: detectable_by is prose in the
// contract, so only the unambiguous engine:template form may be trusted.
func TestPatternProseIsNotTreatedAsATemplate(t *testing.T) {
	document := perfectScan()
	// f2's detectable_by is "naabu:5432", not a nuclei template, and its CVE
	// is what identifies it. Dropping the CVE leaves nothing to match on.
	document.Findings[2].CVE = ""

	report := rangecheck.Grade(loadManifest(t), document)

	missed := report.MissedFindings()
	if len(missed) != 1 || missed[0].ID != "f2" {
		t.Errorf("missed = %v, want only f2 unmatched", missed)
	}
}
