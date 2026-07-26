// SPDX-License-Identifier: Apache-2.0

package prioritize

import (
	"strings"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

// verified builds a verdict with the provenance a real one carries.
func verified(state string) Verification {
	return Verification{
		State:      state,
		VerifiedBy: "adversarymatrix",
		ReplayID:   "rpl_7f3c",
		VerifiedAt: time.Date(2026, 7, 26, 9, 0, 0, 0, time.UTC),
	}
}

// TestVerificationDecidesTheTier is the point of consuming verification at
// all: a verdict from somebody who tried it outranks every prediction about
// whether it could be tried, in both directions.
func TestVerificationDecidesTheTier(t *testing.T) {
	reachable := []graph.ServiceRecord{webService("www.example.com", 443)}

	kevFinding := graph.Finding{
		AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
		CVE: "CVE-2021-44228", Port: 443, Severity: "critical",
	}
	unreachableKEV := graph.Finding{
		AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
		CVE: "CVE-2021-44228", Port: 9999, Severity: "critical",
	}
	epssFinding := graph.Finding{
		AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
		CVE: "CVE-2024-0700", Port: 443, Severity: "high",
	}
	quietFinding := graph.Finding{
		AssetValue: "www.example.com", Kind: graph.FindingKindInfo,
		Template: "tech-detect", Port: 443, Severity: "info",
	}

	testCases := []struct {
		name     string
		finding  graph.Finding
		services []graph.ServiceRecord
		state    string
		wantTier Tier
	}{
		{
			name:    "unverified KEV on a reachable service keeps the heuristic P0",
			finding: kevFinding, services: reachable,
			state: VerificationUnverified, wantTier: TierP0,
		},
		{
			name:    "unverified high EPSS keeps the heuristic P1",
			finding: epssFinding, services: reachable,
			state: VerificationUnverified, wantTier: TierP1,
		},
		{
			name:    "unverified informational finding keeps the heuristic P3",
			finding: quietFinding, services: reachable,
			state: VerificationUnverified, wantTier: TierP3,
		},
		{
			// The strongest form of the claim: no catalogue entry, no
			// exploitation probability, nothing an engine could infer — and
			// still P0, because somebody exploited it here.
			name:    "an informational finding verified exploitable is P0",
			finding: quietFinding, services: reachable,
			state: VerificationExploitable, wantTier: TierP0,
		},
		{
			name:    "an unreachable finding verified exploitable is P0",
			finding: unreachableKEV,
			state:   VerificationExploitable, wantTier: TierP0,
		},
		{
			name:    "KEV verified exploitable stays P0",
			finding: kevFinding, services: reachable,
			state: VerificationExploitable, wantTier: TierP0,
		},
		{
			// The other direction, and the one that saves an operator time:
			// KEV-listed, reachable, critical — and demonstrably not
			// exploitable in this environment.
			name:    "KEV verified not exploitable is demoted to P3",
			finding: kevFinding, services: reachable,
			state: VerificationNotExploitable, wantTier: TierP3,
		},
		{
			name:    "high EPSS verified not exploitable is demoted to P3",
			finding: epssFinding, services: reachable,
			state: VerificationNotExploitable, wantTier: TierP3,
		},
	}

	engine := New(Config{Feeds: loadedFeeds(t)})
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			record := findingRecord(testCase.finding)
			input := Input{
				Findings: []graph.FindingRecord{record},
				Services: testCase.services,
			}
			if testCase.state != VerificationUnverified {
				input.Verifications = map[string]Verification{
					record.DedupKey: verified(testCase.state),
				}
			}

			ranked := engine.Rank(input)

			if got := ranked[0].Risk.Tier; got != testCase.wantTier {
				t.Errorf("tier = %s, want %s (score %.1f)",
					got, testCase.wantTier, ranked[0].Risk.Score)
			}
		})
	}
}

// TestVerifiedFindingOutranksUnverifiedKEV checks the override where it
// matters: in the order an operator reads, not just in a tier label.
func TestVerifiedFindingOutranksUnverifiedKEV(t *testing.T) {
	kev := findingRecord(graph.Finding{
		AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
		CVE: "CVE-2021-44228", Port: 443, Severity: "critical",
	})
	verifiedMisconfig := findingRecord(graph.Finding{
		AssetValue: "api.example.com", Kind: graph.FindingKindMisconfig,
		Template: "exposed-panel", Port: 8443, Severity: "low",
	})

	engine := New(Config{Feeds: loadedFeeds(t)})
	ranked := engine.Rank(Input{
		Findings: []graph.FindingRecord{kev, verifiedMisconfig},
		Services: []graph.ServiceRecord{webService("www.example.com", 443)},
		Verifications: map[string]Verification{
			kev.DedupKey:               verified(VerificationNotExploitable),
			verifiedMisconfig.DedupKey: verified(VerificationExploitable),
		},
	})

	if ranked[0].Record.DedupKey != verifiedMisconfig.DedupKey {
		t.Fatalf("first = %q, want the verified-exploitable low-severity finding",
			ranked[0].Record.Finding.Title)
	}
	if ranked[0].Risk.Tier != TierP0 || ranked[1].Risk.Tier != TierP3 {
		t.Errorf("tiers = %s then %s, want P0 then P3", ranked[0].Risk.Tier, ranked[1].Risk.Tier)
	}
}

// TestVerificationSettlesTheExploitabilityFactor keeps the score from
// contradicting the tier: a finding demoted for being unexploitable must not
// still be scoring full marks for exploitability.
func TestVerificationSettlesTheExploitabilityFactor(t *testing.T) {
	record := findingRecord(graph.Finding{
		AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
		CVE: "CVE-2021-44228", Port: 443, Severity: "critical",
	})

	engine := New(Config{Feeds: loadedFeeds(t)})
	for _, testCase := range []struct {
		state     string
		wantValue float64
		wantBasis string
	}{
		{VerificationExploitable, 1.0, BasisVerifiedExploitable},
		{VerificationNotExploitable, 0.0, BasisVerifiedNotExploitable},
	} {
		t.Run(testCase.state, func(t *testing.T) {
			ranked := engine.Rank(Input{
				Findings: []graph.FindingRecord{record},
				Services: []graph.ServiceRecord{webService("www.example.com", 443)},
				Verifications: map[string]Verification{
					record.DedupKey: verified(testCase.state),
				},
			})

			factor, ok := ranked[0].Risk.Factor(FactorExploitability)
			if !ok {
				t.Fatal("no exploitability factor")
			}
			if factor.Value != testCase.wantValue || factor.Basis != testCase.wantBasis {
				t.Errorf("factor = %.2f on %q, want %.2f on %q",
					factor.Value, factor.Basis, testCase.wantValue, testCase.wantBasis)
			}
			if !factor.Available {
				t.Error("a verified factor reports itself as unavailable data")
			}

			// The KEV listing is still reported: the verdict overrides what
			// it implies, it does not erase that the CVE is catalogued.
			if !ranked[0].Risk.KEV {
				t.Error("the KEV listing disappeared from the score")
			}
		})
	}
}

// TestVerificationExplainsItself covers the DoD's other half: a ranking an
// operator did not expect has to carry its reason, with the provenance that
// makes it checkable.
func TestVerificationExplainsItself(t *testing.T) {
	record := findingRecord(graph.Finding{
		AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
		CVE: "CVE-2021-44228", Port: 443, Severity: "critical",
	})
	engine := New(Config{Feeds: loadedFeeds(t)})

	t.Run("verified exploitable", func(t *testing.T) {
		ranked := engine.Rank(Input{
			Findings: []graph.FindingRecord{record},
			Services: []graph.ServiceRecord{webService("www.example.com", 443)},
			Verifications: map[string]Verification{
				record.DedupKey: verified(VerificationExploitable),
			},
		})

		headline := ranked[0].Explanation.Headline
		if !strings.Contains(headline, "verified exploitable") ||
			!strings.Contains(headline, "adversarymatrix") ||
			!strings.Contains(headline, "rpl_7f3c") {
			t.Errorf("headline = %q, want the verdict, the verifier and the replay handle",
				headline)
		}
		requireReason(t, ranked[0].Explanation, ReasonVerifiedExploitable, "rpl_7f3c")
	})

	t.Run("verified not exploitable names what it overrode", func(t *testing.T) {
		ranked := engine.Rank(Input{
			Findings: []graph.FindingRecord{record},
			Services: []graph.ServiceRecord{webService("www.example.com", 443)},
			Verifications: map[string]Verification{
				record.DedupKey: verified(VerificationNotExploitable),
			},
		})

		if !strings.Contains(ranked[0].Explanation.Headline, "verified not exploitable") {
			t.Errorf("headline = %q, want the negative verdict stated",
				ranked[0].Explanation.Headline)
		}
		requireReason(t, ranked[0].Explanation, ReasonVerifiedNotExploitable, "adversarymatrix")
		// An operator who knows this CVE is in KEV and sees P3 is owed the
		// reason in the same place as the ranking.
		requireReason(t, ranked[0].Explanation, ReasonHeuristicsOverridden, "KEV")
	})

	t.Run("an unverified finding says nothing about verification", func(t *testing.T) {
		ranked := engine.Rank(Input{
			Findings: []graph.FindingRecord{record},
			Services: []graph.ServiceRecord{webService("www.example.com", 443)},
		})

		for _, reason := range ranked[0].Explanation.Reasons {
			if strings.Contains(reason.Code, "verified") {
				t.Errorf("unverified finding claims %q", reason.Code)
			}
		}
	})
}

// TestUnverifiedStateIsTreatedAsNoEvidence: an explicit "nobody tried" must
// not read as a verdict, or every finding would look reviewed.
func TestUnverifiedStateIsTreatedAsNoEvidence(t *testing.T) {
	record := findingRecord(graph.Finding{
		AssetValue: "www.example.com", Kind: graph.FindingKindCVE,
		CVE: "CVE-2021-44228", Port: 443, Severity: "critical",
	})

	engine := New(Config{Feeds: loadedFeeds(t)})
	ranked := engine.Rank(Input{
		Findings: []graph.FindingRecord{record},
		Services: []graph.ServiceRecord{webService("www.example.com", 443)},
		Verifications: map[string]Verification{
			record.DedupKey: {State: VerificationUnverified, VerifiedBy: "adversarymatrix"},
		},
	})

	if ranked[0].Risk.Verification.Verified() {
		t.Error("an unverified state is being reported as evidence")
	}
	if factor, _ := ranked[0].Risk.Factor(FactorExploitability); factor.Basis != BasisKEV {
		t.Errorf("exploitability basis = %q, want the KEV heuristic untouched", factor.Basis)
	}
}

func requireReason(t *testing.T, explanation Explanation, code, contains string) {
	t.Helper()

	for _, reason := range explanation.Reasons {
		if reason.Code != code {
			continue
		}
		if !strings.Contains(reason.Text, contains) {
			t.Errorf("reason %q = %q, want it to mention %q", code, reason.Text, contains)
		}

		return
	}
	t.Errorf("no reason with code %q in %+v", code, explanation.Reasons)
}
