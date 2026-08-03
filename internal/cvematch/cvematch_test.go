// SPDX-License-Identifier: Apache-2.0

package cvematch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

func TestParseVersion(t *testing.T) {
	testCases := []struct {
		raw      string
		segments []int
		ok       bool
	}{
		{raw: "1.27.5", segments: []int{1, 27, 5}, ok: true},
		{raw: "8.11", segments: []int{8, 11}, ok: true},
		{raw: "10", segments: []int{10}, ok: true},
		// Real banners carry more than a version.
		{raw: "2.4.49 (Unix)", segments: []int{2, 4, 49}, ok: true},
		{raw: "1.21.6-alpine", segments: []int{1, 21, 6}, ok: true},
		{raw: "9.0.30.M1", segments: []int{9, 0, 30}, ok: true},
		{raw: "", ok: false},
		{raw: "unknown", ok: false},
		{raw: "v", ok: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.raw, func(t *testing.T) {
			parsed, ok := parseVersion(testCase.raw)
			if ok != testCase.ok {
				t.Fatalf("parsed = %v, want %v", ok, testCase.ok)
			}
			if !ok {
				return
			}
			if len(parsed.segments) != len(testCase.segments) {
				t.Fatalf("segments = %v, want %v", parsed.segments, testCase.segments)
			}
			for index, want := range testCase.segments {
				if parsed.segments[index] != want {
					t.Fatalf("segments = %v, want %v", parsed.segments, testCase.segments)
				}
			}
		})
	}
}

// A missing segment is a zero, so the same release written two ways compares
// equal. Getting this wrong puts 8.11 outside a range that ends at 8.11.1.
func TestVersionComparison(t *testing.T) {
	testCases := []struct {
		left, right string
		want        int
	}{
		{"8.11", "8.11.0", 0},
		{"8.11.0", "8.11.1", -1},
		{"8.11.1", "8.11.0", 1},
		{"9.0.30", "9.0.4", 1},
		{"1.4.0", "1.4.1", -1},
		{"2.4.49", "2.4.49", 0},
		{"10.7", "9.9.9", 1},
	}

	for _, testCase := range testCases {
		t.Run(testCase.left+" vs "+testCase.right, func(t *testing.T) {
			left, _ := parseVersion(testCase.left)
			right, _ := parseVersion(testCase.right)
			if got := left.compare(right); got != testCase.want {
				t.Errorf("compare = %d, want %d", got, testCase.want)
			}
		})
	}
}

// The boundaries are where a version rule is wrong or right: introduced is
// included and fixed is excluded, exactly as an advisory states it.
func TestRuleRangeBoundaries(t *testing.T) {
	rule := Rule{
		Product:    "Apache Solr",
		Aliases:    []string{"solr"},
		CVE:        "CVE-2021-44228",
		Introduced: "7.4.0",
		Fixed:      "8.11.1",
	}

	testCases := []struct {
		version string
		want    bool
	}{
		{"7.3.9", false},
		{"7.4.0", true},
		{"8.11.0", true},
		{"8.11", true},
		{"8.11.1", false},
		{"9.0.0", false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.version, func(t *testing.T) {
			observed, ok := parseVersion(testCase.version)
			if !ok {
				t.Fatalf("unreadable test version")
			}
			if got := rule.matches("solr", observed); got != testCase.want {
				t.Errorf("matches(%s) = %v, want %v", testCase.version, got, testCase.want)
			}
		})
	}
}

// An open-ended rule ("everything before the fix") is how a branch advisory
// reads, and must not become "everything ever".
func TestOpenEndedRule(t *testing.T) {
	rule := Rule{Product: "GitLab", CVE: "CVE-2021-22205", Fixed: "13.8.8"}

	for version, want := range map[string]bool{
		"11.0.0": true,
		"13.8.7": true,
		"13.8.8": false,
		"14.0.0": false,
	} {
		observed, _ := parseVersion(version)
		if got := rule.matches("gitlab", observed); got != want {
			t.Errorf("matches(%s) = %v, want %v", version, got, want)
		}
	}
}

// Product matching is exact on a normalised name: a rule for nginx must not
// fire on nginx-ingress, which is a different product with its own versions.
func TestProductMatchingIsExact(t *testing.T) {
	rule := Rule{Product: "nginx", CVE: "CVE-2013-2028", Introduced: "1.3.9", Fixed: "1.4.1"}
	observed, _ := parseVersion("1.4.0")

	for product, want := range map[string]bool{
		"nginx":         true,
		"NGINX":         true,
		"  nginx  ":     true,
		"nginx-ingress": false,
		"openresty":     false,
		"":              false,
	} {
		if got := rule.matches(product, observed); got != want {
			t.Errorf("matches(%q) = %v, want %v", product, got, want)
		}
	}
}

func TestFingerprintsOf(t *testing.T) {
	service := graph.Service{
		AssetValue: "api.example.com",
		Port:       443,
		HTTP: &graph.HTTPInfo{
			URL:       "https://api.example.com",
			Webserver: "Apache/2.4.49 (Unix)",
			Technologies: []string{
				"Apache Solr:8.11.0",
				"Java", // no version: nothing can be concluded
				"",
			},
		},
	}

	fingerprints := FingerprintsOf(service)
	if len(fingerprints) != 2 {
		t.Fatalf("fingerprints = %+v, want the two with versions", fingerprints)
	}
	if fingerprints[0].Product != "Apache" || fingerprints[0].Version != "2.4.49" ||
		fingerprints[0].Origin != OriginServerHeader {
		t.Errorf("server header fingerprint = %+v", fingerprints[0])
	}
	if fingerprints[1].Product != "Apache Solr" || fingerprints[1].Version != "8.11.0" ||
		fingerprints[1].Origin != OriginTechDetect {
		t.Errorf("tech-detect fingerprint = %+v", fingerprints[1])
	}
}

func TestServiceWithoutHTTPHasNoFingerprints(t *testing.T) {
	if got := FingerprintsOf(graph.Service{AssetValue: "10.0.0.9", Port: 5432}); got != nil {
		t.Errorf("fingerprints = %+v, want none: a bare open port announces nothing", got)
	}
}

func testRuleset() Ruleset {
	return Ruleset{
		SchemaVersion: RulesetVersion,
		Source:        "test",
		Rules: []Rule{
			{
				Product: "Apache Solr", Aliases: []string{"solr"},
				CVE: "CVE-2021-44228", Introduced: "7.4.0", Fixed: "8.11.1",
				Severity: "critical", Title: "Log4Shell",
			},
			{
				Product: "nginx", CVE: "CVE-2013-2028",
				Introduced: "1.3.9", Fixed: "1.4.1", Severity: "high",
			},
		},
	}
}

func TestFindingsFromFingerprints(t *testing.T) {
	matcher := NewMatcher(testRuleset())

	findings := matcher.Findings([]graph.ServiceRecord{{Service: graph.Service{
		AssetValue: "dev.example.com",
		Port:       80,
		HTTP: &graph.HTTPInfo{
			URL:          "http://dev.example.com",
			Webserver:    "nginx/1.27.5", // current: no rule applies
			Technologies: []string{"Apache Solr:8.11.0"},
		},
	}}})

	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want just the Solr match", findings)
	}
	finding := findings[0]
	if finding.CVE != "CVE-2021-44228" || finding.Kind != graph.FindingKindCVE {
		t.Errorf("finding = %+v, want the Log4Shell CVE", finding)
	}
	if finding.SourceEngine != SourceEngine {
		t.Errorf("source engine = %q, want %q so a banner match is never mistaken "+
			"for a check that ran", finding.SourceEngine, SourceEngine)
	}
	if finding.Port != 80 || finding.AssetValue != "dev.example.com" {
		t.Errorf("finding = %+v, want it placed on the service it was seen on", finding)
	}
	// The operator has to be able to see what the claim rests on.
	if !strings.Contains(finding.Title, "8.11.0") ||
		!strings.Contains(finding.Title, "detected technology") {
		t.Errorf("title = %q, want the version and where it came from", finding.Title)
	}
}

func TestFindingsDeduplicateAcrossFingerprintSources(t *testing.T) {
	matcher := NewMatcher(testRuleset())

	findings := matcher.Findings([]graph.ServiceRecord{{Service: graph.Service{
		AssetValue: "dev.example.com",
		Port:       80,
		HTTP: &graph.HTTPInfo{
			// The same product announced twice must not be reported twice.
			Webserver:    "Solr/8.11.0",
			Technologies: []string{"Apache Solr:8.11.0"},
		},
	}}})

	if len(findings) != 1 {
		t.Errorf("findings = %d, want one per product and CVE", len(findings))
	}
}

func TestUnversionedAndUnmatchedServicesProduceNothing(t *testing.T) {
	matcher := NewMatcher(testRuleset())

	findings := matcher.Findings([]graph.ServiceRecord{
		{Service: graph.Service{AssetValue: "a.example.com", Port: 443, HTTP: &graph.HTTPInfo{
			Webserver: "nginx", Technologies: []string{"Java"},
		}}},
		{Service: graph.Service{AssetValue: "b.example.com", Port: 443, HTTP: &graph.HTTPInfo{
			Webserver: "nginx/1.27.5",
		}}},
		{Service: graph.Service{AssetValue: "10.0.0.9", Port: 5432}},
	})

	if len(findings) != 0 {
		t.Errorf("findings = %+v, want none: no version, no conclusion", findings)
	}
}

func TestRulesetValidation(t *testing.T) {
	testCases := map[string]Ruleset{
		"wrong schema": {SchemaVersion: "9.9", Rules: testRuleset().Rules},
		"no rules":     {SchemaVersion: RulesetVersion},
		"no cve": {SchemaVersion: RulesetVersion, Rules: []Rule{
			{Product: "nginx", Introduced: "1.0.0", Fixed: "1.1.0"},
		}},
		"no product": {SchemaVersion: RulesetVersion, Rules: []Rule{
			{CVE: "CVE-2020-0001", Introduced: "1.0.0", Fixed: "1.1.0"},
		}},
		// A rule with no bounds would flag every version of a product, which
		// is never what an advisory says.
		"no version range": {SchemaVersion: RulesetVersion, Rules: []Rule{
			{Product: "nginx", CVE: "CVE-2020-0001"},
		}},
		"unreadable version": {SchemaVersion: RulesetVersion, Rules: []Rule{
			{Product: "nginx", CVE: "CVE-2020-0001", Fixed: "latest"},
		}},
	}

	for name, ruleset := range testCases {
		t.Run(name, func(t *testing.T) {
			if err := ruleset.validate(); err == nil {
				t.Error("ruleset was accepted, want it refused")
			}
		})
	}

	if err := testRuleset().validate(); err != nil {
		t.Errorf("a good ruleset was refused: %v", err)
	}
}

func TestLoadRuleset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	document := `{"schema_version":"0.1","rules":[{"product":"nginx","cve":"CVE-2013-2028",
	  "introduced":"1.3.9","fixed":"1.4.1","severity":"high"}]}`
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatalf("write ruleset: %v", err)
	}

	ruleset, err := LoadRuleset(path)
	if err != nil {
		t.Fatalf("load ruleset: %v", err)
	}
	if len(ruleset.Rules) != 1 {
		t.Errorf("rules = %d, want 1", len(ruleset.Rules))
	}
	// An operator reading a finding needs to know which file it came from.
	if ruleset.Source != path {
		t.Errorf("source = %q, want the file it was read from", ruleset.Source)
	}

	if _, err := LoadRuleset(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing ruleset was accepted")
	}
}

// The shipped ruleset is the one nobody reviews before running: it has to be
// valid, and every rule has to carry the caveat that makes a version match
// judgeable.
func TestBuiltinRuleset(t *testing.T) {
	ruleset, err := Builtin()
	if err != nil {
		t.Fatalf("built-in ruleset: %v", err)
	}
	if len(ruleset.Rules) < 5 {
		t.Errorf("rules = %d, want a useful starting set", len(ruleset.Rules))
	}

	for _, rule := range ruleset.Rules {
		name := rule.Product + " " + rule.CVE
		if !strings.HasPrefix(strings.ToUpper(rule.CVE), "CVE-") {
			t.Errorf("%s: CVE id is not a CVE", name)
		}
		if rule.Severity == "" {
			t.Errorf("%s: no severity, so the finding would rank on nothing", name)
		}
		if rule.Title == "" {
			t.Errorf("%s: no title", name)
		}
		if rule.Note == "" {
			t.Errorf("%s: no note saying what the version alone cannot establish", name)
		}
		if rule.Introduced != "" && rule.Fixed != "" {
			introduced, _ := parseVersion(rule.Introduced)
			fixed, _ := parseVersion(rule.Fixed)
			if !introduced.below(fixed) {
				t.Errorf("%s: range %s..%s is empty or inverted",
					name, rule.Introduced, rule.Fixed)
			}
		}
	}
}

// A current release must not match anything in the shipped ruleset. If it
// does, the range is wrong: every scan of a well-patched host would report a
// critical.
func TestBuiltinRulesetDoesNotFlagCurrentReleases(t *testing.T) {
	ruleset, err := Builtin()
	if err != nil {
		t.Fatalf("built-in ruleset: %v", err)
	}
	matcher := NewMatcher(ruleset)

	current := []struct{ product, version string }{
		{"nginx", "1.27.5"},
		{"Apache", "2.4.62"},
		{"Apache Solr", "9.6.1"},
		{"Apache Tomcat", "10.1.24"},
		{"Grafana", "11.1.0"},
		{"GitLab", "17.1.0"},
		{"Spring Framework", "6.1.10"},
		{"Atlassian Confluence", "8.9.0"},
	}

	for _, release := range current {
		t.Run(release.product+" "+release.version, func(t *testing.T) {
			findings := matcher.Findings([]graph.ServiceRecord{{Service: graph.Service{
				AssetValue: "host.example.com",
				Port:       443,
				HTTP: &graph.HTTPInfo{
					Technologies: []string{release.product + ":" + release.version},
				},
			}}})
			if len(findings) != 0 {
				t.Errorf("a current release matched %d rules: %+v", len(findings), findings)
			}
		})
	}
}
