// SPDX-License-Identifier: Apache-2.0

package prioritize

import (
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

// explainFirst ranks one finding and returns its rationale.
func explainFirst(
	t *testing.T,
	engine *Engine,
	finding graph.Finding,
	services []graph.ServiceRecord,
	requested ...string,
) (RiskScore, Explanation) {
	t.Helper()

	ranked := engine.Rank(Input{
		Findings:        []graph.FindingRecord{findingRecord(finding)},
		Services:        services,
		RequestedAssets: requested,
	})
	if len(ranked) != 1 {
		t.Fatalf("ranked = %d, want 1", len(ranked))
	}

	return ranked[0].Risk, ranked[0].Explanation
}

func reasonCodes(explanation Explanation) []string {
	codes := make([]string, 0, len(explanation.Reasons))
	for _, reason := range explanation.Reasons {
		codes = append(codes, reason.Code)
	}

	return codes
}

func reasonByCode(explanation Explanation, code string) (Reason, bool) {
	for _, reason := range explanation.Reasons {
		if reason.Code == code {
			return reason, true
		}
	}

	return Reason{}, false
}

func TestExplainNamesTheEvidenceBehindEveryFactor(t *testing.T) {
	engine := New(Config{Feeds: loadedFeeds(t)})
	risk, explanation := explainFirst(t, engine, graph.Finding{
		AssetValue:   "www.example.com",
		Kind:         graph.FindingKindCVE,
		CVE:          "CVE-2021-44228",
		Port:         443,
		Title:        "Apache Log4j2 RCE",
		Severity:     "critical",
		SourceEngine: "nuclei",
	}, []graph.ServiceRecord{webService("www.example.com", 443)})

	if risk.Tier != TierP0 {
		t.Fatalf("tier = %s, want P0 for the rationale under test", risk.Tier)
	}
	if !strings.HasPrefix(explanation.Headline, "P0 · 87.5") {
		t.Errorf("headline = %q, want it to open with the tier and score", explanation.Headline)
	}
	if !strings.Contains(explanation.Headline, "known exploited") ||
		!strings.Contains(explanation.Headline, "reachable") {
		t.Errorf("headline = %q, want it to state the rule that placed it", explanation.Headline)
	}

	// Every factor is explained, and the raw evidence reaches the words.
	wantCodes := map[string]string{
		ReasonKEVListed:         "2021-12-10",
		ReasonWebReachable:      "HTTP 200",
		ReasonNoBusinessContext: "0.50",
		ReasonNoAttackPathData:  "attack-path",
	}
	for code, evidence := range wantCodes {
		reason, ok := reasonByCode(explanation, code)
		if !ok {
			t.Errorf("no reason with code %q: %v", code, reasonCodes(explanation))

			continue
		}
		if !strings.Contains(reason.Text, evidence) {
			t.Errorf("reason %q = %q, want it to cite %q", code, reason.Text, evidence)
		}
	}
	if reason, _ := reasonByCode(explanation, ReasonKEVListed); !strings.Contains(
		reason.Text, "ransomware",
	) {
		t.Error("the KEV rationale drops the known ransomware use")
	}

	// The line that moved the score most comes first.
	if explanation.Reasons[0].Factor != FactorExploitability {
		t.Errorf("first reason = %q, want the biggest contributor first",
			explanation.Reasons[0].Factor)
	}
	for index := 1; index < len(explanation.Reasons); index++ {
		if explanation.Reasons[index].Contribution > explanation.Reasons[index-1].Contribution {
			t.Errorf("reasons are not ordered by contribution: %+v", explanation.Reasons)

			break
		}
	}
}

func TestExplainCoversEveryBasis(t *testing.T) {
	testCases := []struct {
		name      string
		finding   graph.Finding
		services  []graph.ServiceRecord
		wantCode  string
		wantWords []string
	}{
		{
			name:      "exploitation probability",
			finding:   graph.Finding{AssetValue: "a.example.com", CVE: "CVE-2024-0700", Severity: "high"},
			wantCode:  ReasonEPSSScored,
			wantWords: []string{"61.2%", "30 days", "98.1%"},
		},
		{
			name:      "matched template",
			finding:   graph.Finding{AssetValue: "a.example.com", Template: "exposed-panel", SourceEngine: "nuclei", Severity: "high"},
			wantCode:  ReasonTemplateMatched,
			wantWords: []string{"working check", "exposed-panel", "nuclei"},
		},
		{
			name:      "severity only",
			finding:   graph.Finding{AssetValue: "a.example.com", Severity: "medium"},
			wantCode:  ReasonSeverityOnly,
			wantWords: []string{"medium", "no exploitation data"},
		},
		{
			name:      "no evidence at all",
			finding:   graph.Finding{AssetValue: "a.example.com"},
			wantCode:  ReasonNoExploitData,
			wantWords: []string{"no catalog entry", "no matched check"},
		},
		{
			name:      "open port",
			finding:   graph.Finding{AssetValue: "a.example.com", Port: 22, Template: "t"},
			services:  []graph.ServiceRecord{portService("a.example.com", 22)},
			wantCode:  ReasonPortReachable,
			wantWords: []string{"open port", "a.example.com:22/tcp"},
		},
		{
			name:      "reachable elsewhere",
			finding:   graph.Finding{AssetValue: "a.example.com", Port: 9999, Template: "t"},
			services:  []graph.ServiceRecord{portService("a.example.com", 22)},
			wantCode:  ReasonAssetReachable,
			wantWords: []string{"other services", "nothing was observed on this one"},
		},
		{
			name:      "nothing observed",
			finding:   graph.Finding{AssetValue: "a.example.com", Port: 9999, Template: "t"},
			wantCode:  ReasonNotObserved,
			wantWords: []string{"no reachable service"},
		},
	}

	engine := New(Config{Feeds: loadedFeeds(t)})
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, explanation := explainFirst(t, engine, testCase.finding, testCase.services)
			reason, ok := reasonByCode(explanation, testCase.wantCode)
			if !ok {
				t.Fatalf("no reason with code %q: %v", testCase.wantCode, reasonCodes(explanation))
			}
			for _, word := range testCase.wantWords {
				if !strings.Contains(reason.Text, word) {
					t.Errorf("reason %q = %q, want it to mention %q",
						testCase.wantCode, reason.Text, word)
				}
			}
		})
	}
}

func TestExplainMarksShadowInventoryAsANote(t *testing.T) {
	engine := New(Config{Feeds: loadedFeeds(t)})
	_, explanation := explainFirst(t,
		engine,
		graph.Finding{AssetValue: "forgotten.example.com", Port: 22, Template: "t"},
		[]graph.ServiceRecord{portService("forgotten.example.com", 22)},
		"example.com",
	)

	reason, ok := reasonByCode(explanation, ReasonShadowAsset)
	if !ok {
		t.Fatalf("no shadow reason: %v", reasonCodes(explanation))
	}
	if reason.Scored {
		// The bump is already inside the exposure value; counting it twice
		// would misrepresent the arithmetic to anyone reading the breakdown.
		t.Error("the shadow note claims its own contribution")
	}
	if !strings.Contains(reason.Text, "forgotten.example.com") {
		t.Errorf("shadow reason = %q, want it to name the asset", reason.Text)
	}
	if explanation.Reasons[len(explanation.Reasons)-1].Code != ReasonShadowAsset {
		t.Error("the note is not listed after the scored factors")
	}
}

func TestExplainWorksWithoutFeeds(t *testing.T) {
	// Degrading the data must not degrade the explanation: the operator still
	// gets a full rationale, including what was missing.
	engine := New(Config{})
	risk, explanation := explainFirst(t, engine, graph.Finding{
		AssetValue: "www.example.com",
		Kind:       graph.FindingKindCVE,
		CVE:        "CVE-2021-44228",
		Port:       443,
		Severity:   "critical",
	}, []graph.ServiceRecord{webService("www.example.com", 443)})

	if explanation.Headline == "" {
		t.Fatal("no headline was produced without feeds")
	}
	if !strings.Contains(explanation.Headline, risk.Tier.String()) {
		t.Errorf("headline = %q, want the tier in it", explanation.Headline)
	}
	if len(explanation.Reasons) != len(risk.Factors) {
		t.Errorf("reasons = %d, want one per factor", len(explanation.Reasons))
	}
	reason, ok := reasonByCode(explanation, ReasonSeverityOnly)
	if !ok {
		t.Fatalf("no severity rationale: %v", reasonCodes(explanation))
	}
	if !strings.Contains(reason.Text, "no exploitation data") {
		t.Errorf("reason = %q, want it to say the exploitation data was missing", reason.Text)
	}
}

func TestExplainIsDeterministic(t *testing.T) {
	engine := New(Config{Feeds: loadedFeeds(t)})
	finding := graph.Finding{
		AssetValue: "www.example.com",
		CVE:        "CVE-2024-0700",
		Port:       443,
		Severity:   "high",
	}
	services := []graph.ServiceRecord{webService("www.example.com", 443)}

	_, first := explainFirst(t, engine, finding, services)
	_, second := explainFirst(t, engine, finding, services)

	if first.Headline != second.Headline {
		t.Errorf("headline changed between runs: %q vs %q", first.Headline, second.Headline)
	}
	if strings.Join(reasonCodes(first), ",") != strings.Join(reasonCodes(second), ",") {
		t.Errorf("reason order changed between runs: %v vs %v",
			reasonCodes(first), reasonCodes(second))
	}
	for index := range first.Reasons {
		if first.Reasons[index].Text != second.Reasons[index].Text {
			t.Errorf("reason text changed between runs: %q vs %q",
				first.Reasons[index].Text, second.Reasons[index].Text)
		}
	}
}

func TestHeadlineStatesTheTierRule(t *testing.T) {
	testCases := []struct {
		name     string
		finding  graph.Finding
		services []graph.ServiceRecord
		wantTier Tier
		wantText string
	}{
		{
			name:     "P1 known exploited but unreachable",
			finding:  graph.Finding{AssetValue: "a.example.com", CVE: "CVE-2021-44228", Port: 9999, Severity: "critical"},
			wantTier: TierP1,
			wantText: "nothing reachable was observed",
		},
		{
			name:     "P1 high probability and reachable",
			finding:  graph.Finding{AssetValue: "a.example.com", CVE: "CVE-2024-0700", Port: 443, Severity: "high"},
			services: []graph.ServiceRecord{webService("a.example.com", 443)},
			wantTier: TierP1,
			wantText: "61.2% chance of exploitation",
		},
		{
			name:     "P2 notable probability",
			finding:  graph.Finding{AssetValue: "a.example.com", CVE: "CVE-2024-0300", Port: 9999, Severity: "medium"},
			wantTier: TierP2,
			wantText: "13.5% chance of exploitation",
		},
		{
			name:     "P2 reachable severe exposure",
			finding:  graph.Finding{AssetValue: "a.example.com", Template: "panel", Port: 443, Severity: "high"},
			services: []graph.ServiceRecord{webService("a.example.com", 443)},
			wantTier: TierP2,
			wantText: "reachable exposure rated high",
		},
		{
			name:     "P3 reachable but unremarkable",
			finding:  graph.Finding{AssetValue: "a.example.com", Template: "tech-detect", Port: 443, Severity: "info"},
			services: []graph.ServiceRecord{webService("a.example.com", 443)},
			wantTier: TierP3,
			wantText: "reachable, but nothing indicates it is exploitable",
		},
		{
			name:     "P3 nothing at all",
			finding:  graph.Finding{AssetValue: "a.example.com", Severity: "low"},
			wantTier: TierP3,
			wantText: "no exploitation evidence",
		},
	}

	engine := New(Config{Feeds: loadedFeeds(t)})
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			risk, explanation := explainFirst(t, engine, testCase.finding, testCase.services)
			if risk.Tier != testCase.wantTier {
				t.Fatalf("tier = %s, want %s", risk.Tier, testCase.wantTier)
			}
			if !strings.Contains(explanation.Headline, testCase.wantText) {
				t.Errorf("headline = %q, want it to contain %q",
					explanation.Headline, testCase.wantText)
			}
		})
	}
}

func TestFormatProbability(t *testing.T) {
	for value, want := range map[float64]string{
		0:       "0.0%",
		0.00045: "<1%",
		0.135:   "13.5%",
		0.9995:  "100.0%",
	} {
		if got := formatProbability(value); got != want {
			t.Errorf("formatProbability(%v) = %q, want %q", value, got, want)
		}
	}
}
