// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"regexp"
	"testing"
)

func TestFindingDedupKeyNormalization(t *testing.T) {
	tests := []struct {
		name  string
		left  Finding
		right Finding
		equal bool
	}{
		{
			name: "same exposure from different engines",
			left: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindExposedService,
				Template:   "exposed-api",
				Port:       443,
			},
			right: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindExposedService,
				Template:   "exposed-api",
				Port:       443,
			},
			equal: true,
		},
		{
			name: "asset and identifier casing and whitespace",
			left: Finding{
				AssetValue: " API.Example.COM ",
				Kind:       FindingKindExposedService,
				Template:   " EXPOSED-API ",
				Port:       443,
			},
			right: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindExposedService,
				Template:   "exposed-api",
				Port:       443,
			},
			equal: true,
		},
		{
			name: "omitted port equals zero port",
			left: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindExposedService,
				Template:   "exposed-api",
			},
			right: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindExposedService,
				Template:   "exposed-api",
				Port:       0,
			},
			equal: true,
		},
		{
			name: "omitted identifier equals blank identifier",
			left: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindExposedService,
				Port:       443,
			},
			right: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindExposedService,
				Template:   " ",
				CVE:        " ",
				Port:       443,
			},
			equal: true,
		},
		{
			name: "reported port differs from omitted port",
			left: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindExposedService,
				Template:   "exposed-api",
				Port:       443,
			},
			right: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindExposedService,
				Template:   "exposed-api",
			},
			equal: false,
		},
		{
			name: "CVE takes precedence over engine template",
			left: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindCVE,
				Template:   "engine-one-template",
				CVE:        "CVE-2026-1234",
				Port:       443,
			},
			right: Finding{
				AssetValue: "api.example.com",
				Kind:       FindingKindCVE,
				Template:   "engine-two-template",
				CVE:        " cve-2026-1234 ",
				Port:       443,
			},
			equal: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			leftKey := test.left.DedupKey()
			rightKey := test.right.DedupKey()
			if got := leftKey == rightKey; got != test.equal {
				t.Fatalf("key equality = %t, want %t\nleft:  %s\nright: %s", got, test.equal, leftKey, rightKey)
			}
		})
	}
}

func TestFindingDedupKeyDistinguishesFindings(t *testing.T) {
	base := Finding{
		AssetValue: "api.example.com",
		Kind:       FindingKindCVE,
		CVE:        "CVE-2026-1234",
		Port:       443,
	}
	findings := []struct {
		name    string
		finding Finding
	}{
		{name: "base", finding: base},
		{name: "different asset", finding: Finding{AssetValue: "admin.example.com", Kind: base.Kind, CVE: base.CVE, Port: base.Port}},
		{name: "different kind", finding: Finding{AssetValue: base.AssetValue, Kind: FindingKindExposedService, CVE: base.CVE, Port: base.Port}},
		{name: "different CVE", finding: Finding{AssetValue: base.AssetValue, Kind: base.Kind, CVE: "CVE-2026-5678", Port: base.Port}},
		{name: "different port", finding: Finding{AssetValue: base.AssetValue, Kind: base.Kind, CVE: base.CVE, Port: 8443}},
		{name: "different template-only finding", finding: Finding{AssetValue: base.AssetValue, Kind: base.Kind, Template: "engine-template", Port: base.Port}},
	}

	keys := make(map[string]string, len(findings))
	for _, fixture := range findings {
		key := fixture.finding.DedupKey()
		if previous, exists := keys[key]; exists {
			t.Fatalf("%q and %q unexpectedly share key %s", previous, fixture.name, key)
		}
		keys[key] = fixture.name
	}
}

func TestFindingDedupKeyFormatAndStability(t *testing.T) {
	finding := Finding{
		AssetValue: "api.example.com",
		Kind:       FindingKindExposedService,
		Template:   "exposed-api",
		Port:       443,
	}
	const want = "18afc0fd60c249ed5bc7eb23f179383ea5b9b7b12e6087e675edb6748e4d53e3"

	first := finding.DedupKey()
	second := finding.DedupKey()
	if first != second {
		t.Fatalf("DedupKey is not stable: first %q, second %q", first, second)
	}
	if first != want {
		t.Fatalf("DedupKey = %q, want %q", first, want)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(first) {
		t.Fatalf("DedupKey %q is not a lowercase SHA-256 hex string", first)
	}
}

func TestFindingDedupKeyIgnoresOptionalEngineMetadata(t *testing.T) {
	base := Finding{
		AssetValue: "api.example.com",
		Kind:       FindingKindCVE,
		Template:   "cve-template",
		CVE:        "CVE-2026-1234",
		Port:       443,
	}
	enriched := base
	enriched.Title = "Human-readable title"
	enriched.Severity = "high"
	enriched.SourceEngine = "nuclei"
	enriched.MatchedAt = "https://api.example.com/check"

	if base.DedupKey() != enriched.DedupKey() {
		t.Fatalf(
			"optional metadata changed DedupKey: base %q, enriched %q",
			base.DedupKey(),
			enriched.DedupKey(),
		)
	}
}
