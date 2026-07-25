// SPDX-License-Identifier: Apache-2.0

package prioritize

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize/feeds"
)

// The fixture catalog knows one exploited CVE and scores two more.
const kevFixture = `{
  "catalogVersion": "2026.07.20",
  "dateReleased": "2026-07-20T00:00:00Z",
  "vulnerabilities": [
    {
      "cveID": "CVE-2021-44228",
      "vendorProject": "Apache",
      "product": "Log4j2",
      "vulnerabilityName": "Apache Log4j2 RCE",
      "dateAdded": "2021-12-10",
      "dueDate": "2021-12-24",
      "knownRansomwareCampaignUse": "Known"
    }
  ]
}
`

const epssFixture = `#model_version:v2025.03.14,score_date:2026-07-23T00:00:00+0000
cve,epss,percentile
CVE-2021-44228,0.944120,0.999500
CVE-2024-0700,0.612000,0.981000
CVE-2024-0300,0.135000,0.902000
CVE-2024-0001,0.000450,0.150000
`

// loadedFeeds writes the fixtures into a cache directory and loads them.
func loadedFeeds(t *testing.T) *feeds.Feeds {
	t.Helper()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, feeds.KEVFileName), []byte(kevFixture), 0o600); err != nil {
		t.Fatalf("write KEV fixture: %v", err)
	}

	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte(epssFixture)); err != nil {
		t.Fatalf("gzip EPSS fixture: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, feeds.EPSSFileName), compressed.Bytes(), 0o600); err != nil {
		t.Fatalf("write EPSS fixture: %v", err)
	}

	loaded, err := feeds.Load(feeds.Config{Dir: dir})
	if err != nil {
		t.Fatalf("load feeds: %v", err)
	}

	return loaded
}

func findingRecord(finding graph.Finding, sources ...string) graph.FindingRecord {
	if len(sources) == 0 {
		sources = []string{"nuclei"}
	}

	return graph.FindingRecord{
		Finding:     finding,
		DedupKey:    finding.DedupKey(),
		Sources:     sources,
		Occurrences: 1,
	}
}

func webService(asset string, port uint16) graph.ServiceRecord {
	return graph.ServiceRecord{
		Service: graph.Service{
			AssetValue: asset,
			Protocol:   "tcp",
			Port:       port,
			HTTP: &graph.HTTPInfo{
				Scheme:     "https",
				URL:        "https://" + asset,
				StatusCode: 200,
			},
		},
		Sources: []string{"httpx"},
	}
}

func portService(asset string, port uint16) graph.ServiceRecord {
	return graph.ServiceRecord{
		Service: graph.Service{AssetValue: asset, Protocol: "tcp", Port: port},
		Sources: []string{"naabu"},
	}
}

// TestRankPutsReachableExploitedAboveUnreachableCritical is the acceptance
// case from the PRD: what an attacker can actually use outranks what a
// scanner rated highest.
func TestRankPutsReachableExploitedAboveUnreachableCritical(t *testing.T) {
	exploitedAndReachable := findingRecord(graph.Finding{
		AssetValue:   "www.example.com",
		Kind:         graph.FindingKindCVE,
		CVE:          "CVE-2021-44228",
		Port:         443,
		Title:        "Apache Log4j2 RCE",
		Severity:     "critical",
		SourceEngine: "nuclei",
		Template:     "CVE-2021-44228",
	})
	criticalButUnreachable := findingRecord(graph.Finding{
		AssetValue:   "internal.example.com",
		Kind:         graph.FindingKindCVE,
		CVE:          "CVE-2024-0001",
		Port:         8443,
		Title:        "Critical rating, nothing reachable",
		Severity:     "critical",
		SourceEngine: "nuclei",
	})

	engine := New(Config{Feeds: loadedFeeds(t)})
	ranked := engine.Rank(Input{
		Findings: []graph.FindingRecord{criticalButUnreachable, exploitedAndReachable},
		Services: []graph.ServiceRecord{webService("www.example.com", 443)},
	})

	if len(ranked) != 2 {
		t.Fatalf("ranked = %d, want 2", len(ranked))
	}
	if ranked[0].Record.DedupKey != exploitedAndReachable.DedupKey {
		t.Fatalf("top finding = %q, want the reachable known-exploited one",
			ranked[0].Record.Finding.Title)
	}
	if ranked[0].Risk.Tier != TierP0 {
		t.Errorf("tier = %s, want P0", ranked[0].Risk.Tier)
	}
	if ranked[1].Risk.Tier != TierP3 {
		t.Errorf("unreachable critical tier = %s, want P3", ranked[1].Risk.Tier)
	}
	if ranked[0].Risk.Score <= ranked[1].Risk.Score {
		t.Errorf("scores = %v vs %v, want the exploitable one higher",
			ranked[0].Risk.Score, ranked[1].Risk.Score)
	}
}

func TestTierRules(t *testing.T) {
	testCases := []struct {
		name     string
		finding  graph.Finding
		services []graph.ServiceRecord
		wantTier Tier
	}{
		{
			name: "KEV on a reachable service is P0",
			finding: graph.Finding{
				AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
				CVE: "CVE-2021-44228", Port: 443, Severity: "critical",
			},
			services: []graph.ServiceRecord{webService("www.example.com", 443)},
			wantTier: TierP0,
		},
		{
			name: "KEV with nothing reachable is P1",
			finding: graph.Finding{
				AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
				CVE: "CVE-2021-44228", Port: 9999, Severity: "critical",
			},
			wantTier: TierP1,
		},
		{
			name: "high EPSS on a reachable service is P1",
			finding: graph.Finding{
				AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
				CVE: "CVE-2024-0700", Port: 443, Severity: "high",
			},
			services: []graph.ServiceRecord{webService("www.example.com", 443)},
			wantTier: TierP1,
		},
		{
			name: "high EPSS with nothing reachable falls to P2",
			finding: graph.Finding{
				AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
				CVE: "CVE-2024-0700", Port: 9999, Severity: "high",
			},
			wantTier: TierP2,
		},
		{
			name: "notable EPSS is P2",
			finding: graph.Finding{
				AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
				CVE: "CVE-2024-0300", Port: 9999, Severity: "medium",
			},
			wantTier: TierP2,
		},
		{
			name: "reachable high-severity exposure without a CVE is P2",
			finding: graph.Finding{
				AssetValue: "www.example.com", Kind: graph.FindingKindMisconfig,
				Template: "exposed-panel", Port: 443, Severity: "high",
			},
			services: []graph.ServiceRecord{webService("www.example.com", 443)},
			wantTier: TierP2,
		},
		{
			name: "unreachable misconfiguration is P3",
			finding: graph.Finding{
				AssetValue: "www.example.com", Kind: graph.FindingKindMisconfig,
				Template: "exposed-panel", Port: 8443, Severity: "high",
			},
			wantTier: TierP3,
		},
		{
			name: "reachable informational finding is P3",
			finding: graph.Finding{
				AssetValue: "www.example.com", Kind: graph.FindingKindInfo,
				Template: "tech-detect", Port: 443, Severity: "info",
			},
			services: []graph.ServiceRecord{webService("www.example.com", 443)},
			wantTier: TierP3,
		},
	}

	engine := New(Config{Feeds: loadedFeeds(t)})
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			ranked := engine.Rank(Input{
				Findings: []graph.FindingRecord{findingRecord(testCase.finding)},
				Services: testCase.services,
			})

			if got := ranked[0].Risk.Tier; got != testCase.wantTier {
				t.Errorf("tier = %s, want %s (score %v, factors %+v)",
					got, testCase.wantTier, ranked[0].Risk.Score, ranked[0].Risk.Factors)
			}
		})
	}
}

func TestExploitabilityBasisPrecedence(t *testing.T) {
	testCases := []struct {
		name      string
		finding   graph.Finding
		wantBasis string
		wantValue float64
	}{
		{
			name:      "known exploitation beats everything",
			finding:   graph.Finding{AssetValue: "a.example.com", CVE: "CVE-2021-44228", Template: "x", Severity: "low"},
			wantBasis: BasisKEV,
			wantValue: 1.0,
		},
		{
			name:      "probability beats a rating",
			finding:   graph.Finding{AssetValue: "a.example.com", CVE: "CVE-2024-0700", Severity: "low"},
			wantBasis: BasisEPSS,
			wantValue: 0.3 + 0.6*0.612,
		},
		{
			name:      "a matched template beats a rating",
			finding:   graph.Finding{AssetValue: "a.example.com", Template: "exposed-panel", Severity: "critical"},
			wantBasis: BasisTemplateMatch,
			wantValue: 0.5,
		},
		{
			name:      "a rating is the last resort",
			finding:   graph.Finding{AssetValue: "a.example.com", Severity: "critical"},
			wantBasis: BasisSeverity,
			wantValue: 0.4,
		},
	}

	engine := New(Config{Feeds: loadedFeeds(t)})
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			ranked := engine.Rank(Input{Findings: []graph.FindingRecord{findingRecord(testCase.finding)}})
			factor, ok := ranked[0].Risk.Factor(FactorExploitability)
			if !ok {
				t.Fatal("no exploitability factor was produced")
			}
			if factor.Basis != testCase.wantBasis {
				t.Errorf("basis = %q, want %q", factor.Basis, testCase.wantBasis)
			}
			if diff := factor.Value - testCase.wantValue; diff > 0.0001 || diff < -0.0001 {
				t.Errorf("value = %v, want %v", factor.Value, testCase.wantValue)
			}
		})
	}
}

func TestExposureFactorUsesObservedServices(t *testing.T) {
	testCases := []struct {
		name          string
		finding       graph.Finding
		services      []graph.ServiceRecord
		wantBasis     string
		wantValue     float64
		wantReachable bool
	}{
		{
			name:          "a probed web service is fully exposed",
			finding:       graph.Finding{AssetValue: "a.example.com", Port: 443, Template: "t"},
			services:      []graph.ServiceRecord{webService("a.example.com", 443)},
			wantBasis:     BasisWebReachable,
			wantValue:     1.0,
			wantReachable: true,
		},
		{
			name:          "an open port without a web probe is still reachable",
			finding:       graph.Finding{AssetValue: "a.example.com", Port: 22, Template: "t"},
			services:      []graph.ServiceRecord{portService("a.example.com", 22)},
			wantBasis:     BasisPortReachable,
			wantValue:     0.8,
			wantReachable: true,
		},
		{
			name:      "a finding on an unscanned port only inherits its asset",
			finding:   graph.Finding{AssetValue: "a.example.com", Port: 9999, Template: "t"},
			services:  []graph.ServiceRecord{portService("a.example.com", 22)},
			wantBasis: BasisAssetHasPorts,
			wantValue: 0.5,
		},
		{
			name:      "nothing observed stays low",
			finding:   graph.Finding{AssetValue: "a.example.com", Port: 9999, Template: "t"},
			wantBasis: BasisNoObservation,
			wantValue: 0.2,
		},
		{
			name:          "a portless finding resolves against a sole service",
			finding:       graph.Finding{AssetValue: "a.example.com", Template: "t"},
			services:      []graph.ServiceRecord{webService("a.example.com", 443)},
			wantBasis:     BasisWebReachable,
			wantValue:     1.0,
			wantReachable: true,
		},
		{
			name:    "a portless finding does not guess between services",
			finding: graph.Finding{AssetValue: "a.example.com", Template: "t"},
			services: []graph.ServiceRecord{
				portService("a.example.com", 22),
				portService("a.example.com", 25),
			},
			wantBasis: BasisAssetHasPorts,
			wantValue: 0.5,
		},
	}

	engine := New(Config{Feeds: loadedFeeds(t)})
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			ranked := engine.Rank(Input{
				Findings: []graph.FindingRecord{findingRecord(testCase.finding)},
				Services: testCase.services,
			})
			factor, _ := ranked[0].Risk.Factor(FactorExposure)
			if factor.Basis != testCase.wantBasis {
				t.Errorf("basis = %q, want %q", factor.Basis, testCase.wantBasis)
			}
			if factor.Value != testCase.wantValue {
				t.Errorf("value = %v, want %v", factor.Value, testCase.wantValue)
			}
			if ranked[0].Risk.Reachable != testCase.wantReachable {
				t.Errorf("reachable = %t, want %t",
					ranked[0].Risk.Reachable, testCase.wantReachable)
			}
		})
	}
}

func TestShadowAssetRaisesExposure(t *testing.T) {
	finding := graph.Finding{AssetValue: "forgotten.example.com", Port: 22, Template: "t"}
	engine := New(Config{Feeds: loadedFeeds(t)})

	ranked := engine.Rank(Input{
		Findings:        []graph.FindingRecord{findingRecord(finding)},
		Services:        []graph.ServiceRecord{portService("forgotten.example.com", 22)},
		RequestedAssets: []string{"example.com"},
	})

	if !ranked[0].Risk.Shadow {
		t.Fatal("a discovered asset was not marked as shadow inventory")
	}
	factor, _ := ranked[0].Risk.Factor(FactorExposure)
	if factor.Value != 0.9 {
		t.Errorf("exposure = %v, want the shadow bump applied to 0.8", factor.Value)
	}

	// The same finding on a requested asset carries no bump.
	ranked = engine.Rank(Input{
		Findings:        []graph.FindingRecord{findingRecord(finding)},
		Services:        []graph.ServiceRecord{portService("forgotten.example.com", 22)},
		RequestedAssets: []string{"forgotten.example.com"},
	})
	if ranked[0].Risk.Shadow {
		t.Error("a requested asset was treated as shadow inventory")
	}
}

func TestFactorsArePreservedAndReproducible(t *testing.T) {
	finding := graph.Finding{
		AssetValue: "www.example.com",
		Kind:       graph.FindingKindCVE,
		CVE:        "CVE-2021-44228",
		Port:       443,
		Severity:   "critical",
		Template:   "CVE-2021-44228",
	}
	engine := New(Config{Feeds: loadedFeeds(t)})
	input := Input{
		Findings: []graph.FindingRecord{findingRecord(finding)},
		Services: []graph.ServiceRecord{webService("www.example.com", 443)},
	}

	first := engine.Rank(input)[0].Risk
	second := engine.Rank(input)[0].Risk

	if first.Score != second.Score || first.Tier != second.Tier {
		t.Fatalf("scoring is not reproducible: %+v vs %+v", first, second)
	}

	names := make([]string, 0, len(first.Factors))
	total := 0.0
	for _, factor := range first.Factors {
		names = append(names, factor.Name)
		total += factor.Contribution
	}
	wantOrder := []string{
		FactorExploitability, FactorExposure,
		FactorBusinessCriticality, FactorAttackPath,
	}
	if strings.Join(names, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("factor order = %v, want %v", names, wantOrder)
	}
	if diff := total - first.Score; diff > 0.05 || diff < -0.05 {
		t.Errorf("contributions sum to %v, want the score %v", total, first.Score)
	}

	// The raw evidence behind the score is preserved, not just the verdict.
	exploitability, _ := first.Factor(FactorExploitability)
	details := map[string]string{}
	for _, detail := range exploitability.Details {
		details[detail.Key] = detail.Value
	}
	if details["cve"] != "CVE-2021-44228" {
		t.Errorf("details = %v, want the CVE preserved", details)
	}
	if details["kev_known_ransomware"] != "true" {
		t.Errorf("details = %v, want the ransomware flag preserved", details)
	}
	if details["kev_date_added"] != "2021-12-10" {
		t.Errorf("details = %v, want the KEV date preserved", details)
	}

	business, _ := first.Factor(FactorBusinessCriticality)
	if business.Available {
		t.Error("business criticality claims to be available without any context")
	}
	if business.Basis != BasisNoBusinessContext {
		t.Errorf("business basis = %q, want %q", business.Basis, BasisNoBusinessContext)
	}
	attackPath, _ := first.Factor(FactorAttackPath)
	if attackPath.Available || attackPath.Value != 0 {
		t.Errorf("attack path factor = %+v, want an unavailable zero", attackPath)
	}
}

func TestRankDegradesWithoutFeeds(t *testing.T) {
	exploited := findingRecord(graph.Finding{
		AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
		CVE: "CVE-2021-44228", Port: 443, Severity: "critical",
	})
	engine := New(Config{}) // no feeds at all

	ranked := engine.Rank(Input{
		Findings: []graph.FindingRecord{exploited},
		Services: []graph.ServiceRecord{webService("www.example.com", 443)},
	})

	if len(ranked) != 1 {
		t.Fatalf("ranked = %d, want 1", len(ranked))
	}
	risk := ranked[0].Risk
	if risk.KEV || risk.HasEPSS {
		t.Error("feed hits were reported without any feed loaded")
	}
	// Ranking still works from what the scan itself observed.
	if !risk.Reachable {
		t.Error("exposure was not scored without feeds")
	}
	if risk.Tier != TierP2 {
		t.Errorf("tier = %s, want P2 from severity and reachability alone", risk.Tier)
	}
	factor, _ := risk.Factor(FactorExploitability)
	if factor.Basis != BasisSeverity {
		t.Errorf("basis = %q, want the severity fallback", factor.Basis)
	}
}

func TestWeightsConfiguration(t *testing.T) {
	testCases := []struct {
		name    string
		weights Weights
		want    Weights
	}{
		{
			name:    "unset uses the defaults",
			weights: Weights{},
			want:    DefaultWeights(),
		},
		{
			name:    "negative weights fall back to the defaults",
			weights: Weights{Exploitability: -1, Exposure: 2},
			want:    DefaultWeights(),
		},
		{
			name:    "any scale is normalized",
			weights: Weights{Exploitability: 50, Exposure: 30, BusinessCriticality: 15, AttackPath: 5},
			want:    DefaultWeights(),
		},
		{
			name:    "exposure can be made to dominate",
			weights: Weights{Exploitability: 1, Exposure: 3},
			want:    Weights{Exploitability: 0.25, Exposure: 0.75},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := New(Config{Weights: testCase.weights}).Weights()
			if !weightsEqual(got, testCase.want) {
				t.Errorf("weights = %+v, want %+v", got, testCase.want)
			}
		})
	}
}

func TestScoreStaysInRangeUnderCustomWeights(t *testing.T) {
	finding := graph.Finding{
		AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
		CVE: "CVE-2021-44228", Port: 443, Severity: "critical",
	}
	engine := New(Config{
		Feeds:   loadedFeeds(t),
		Weights: Weights{Exploitability: 900, Exposure: 90, BusinessCriticality: 9, AttackPath: 1},
	})

	risk := engine.Rank(Input{
		Findings: []graph.FindingRecord{findingRecord(finding)},
		Services: []graph.ServiceRecord{webService("www.example.com", 443)},
	})[0].Risk

	if risk.Score < 0 || risk.Score > 100 {
		t.Errorf("score = %v, want it inside 0..100", risk.Score)
	}
	if risk.Score < 95 {
		t.Errorf("score = %v, want exploitability-dominant weights to push it high", risk.Score)
	}
}

func TestRankOrdersTiesReproducibly(t *testing.T) {
	first := findingRecord(graph.Finding{
		AssetValue: "a.example.com", Kind: graph.FindingKindMisconfig,
		Template: "panel-a", Port: 443, Severity: "high",
	})
	second := findingRecord(graph.Finding{
		AssetValue: "a.example.com", Kind: graph.FindingKindMisconfig,
		Template: "panel-b", Port: 443, Severity: "high",
	})

	engine := New(Config{Feeds: loadedFeeds(t)})
	services := []graph.ServiceRecord{webService("a.example.com", 443)}

	forward := engine.Rank(Input{
		Findings: []graph.FindingRecord{first, second},
		Services: services,
	})
	reversed := engine.Rank(Input{
		Findings: []graph.FindingRecord{second, first},
		Services: services,
	})

	if forward[0].Record.DedupKey != reversed[0].Record.DedupKey {
		t.Error("equal findings ranked differently depending on input order")
	}
	if forward[0].Record.DedupKey > forward[1].Record.DedupKey {
		t.Error("ties are not broken by dedup_key")
	}
}

func TestRankHandlesNoFindings(t *testing.T) {
	if ranked := New(Config{}).Rank(Input{}); len(ranked) != 0 {
		t.Errorf("ranked = %v, want an empty result", ranked)
	}
}

func TestTierString(t *testing.T) {
	for tier, want := range map[Tier]string{
		TierP0: "P0", TierP1: "P1", TierP2: "P2", TierP3: "P3", Tier(9): "P3",
	} {
		if got := tier.String(); got != want {
			t.Errorf("Tier(%d) = %q, want %q", tier, got, want)
		}
	}
}

func weightsEqual(got, want Weights) bool {
	const tolerance = 0.0001
	differences := []float64{
		got.Exploitability - want.Exploitability,
		got.Exposure - want.Exposure,
		got.BusinessCriticality - want.BusinessCriticality,
		got.AttackPath - want.AttackPath,
	}
	for _, difference := range differences {
		if difference > tolerance || difference < -tolerance {
			return false
		}
	}

	return true
}
