// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// verifiedStore is a backend where somebody has verified an exposure.
//
// SurfaceMatrix never writes a verification: the contract's write path is
// signed and belongs to whoever did the verifying. This stands in for that
// other tool having written one, which is the only way this data ever
// arrives.
type verifiedStore struct {
	store.Store
	verdicts map[string]*store.Verification
}

func (backend verifiedStore) ListFindings(
	ctx context.Context,
	filter store.FindingFilter,
) (store.FindingPage, error) {
	page, err := backend.Store.ListFindings(ctx, filter)
	if err != nil {
		return page, err
	}

	for index, finding := range page.Items {
		if verdict, ok := backend.verdicts[finding.DedupKey]; ok {
			page.Items[index].Verification = verdict
		}
	}

	return page, nil
}

func verdict(state, replayID string) *store.Verification {
	return &store.Verification{
		State:      state,
		VerifiedBy: "adversarymatrix",
		ReplayID:   replayID,
		VerifiedAt: time.Date(2026, time.July, 5, 12, 0, 0, 0, time.UTC),
	}
}

// TestRescanConsumesVerificationFromTheStore is the CTEM loop closing: one
// tool verifies an exposure, writes the verdict where both can see it, and
// the next scan ranks on evidence instead of on a catalogue.
func TestRescanConsumesVerificationFromTheStore(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)

	first := scanInto(t, backend, clock, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
		findingFixture{template: "open-redirect", port: 443, title: "Open redirect"},
	)
	panelKey := dedupKeyFor(t, first, "exposed-panel")
	redirectKey := dedupKeyFor(t, first, "open-redirect")

	verified := verifiedStore{
		Store: backend,
		verdicts: map[string]*store.Verification{
			panelKey:    verdict(store.VerificationExploitable, "rpl_panel"),
			redirectKey: verdict(store.VerificationNotExploitable, "rpl_redirect"),
		},
	}

	second := scanInto(t, verified, clock, scanTwo,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
		findingFixture{template: "open-redirect", port: 443, title: "Open redirect"},
	)

	panel := findingFor(t, second, "exposed-panel")
	redirect := findingFor(t, second, "open-redirect")

	if panel.Risk.Tier != prioritize.TierP0 {
		t.Errorf("verified-exploitable finding is %s, want P0", panel.Risk.Tier)
	}
	if redirect.Risk.Tier != prioritize.TierP3 {
		t.Errorf("verified-not-exploitable finding is %s, want P3", redirect.Risk.Tier)
	}
	if second.Findings[0].Record.Finding.Template != "exposed-panel" {
		t.Errorf("first finding = %q, want the verified-exploitable one",
			second.Findings[0].Record.Finding.Template)
	}
	if panel.Risk.Verification.ReplayID != "rpl_panel" {
		t.Errorf("replay id = %q, want the verifier's handle carried through",
			panel.Risk.Verification.ReplayID)
	}

	// The first scan had no verdict to read, so the same exposures ranked on
	// heuristics alone. Without this the test would pass on a build that
	// ignored verification entirely.
	if before := findingFor(t, first, "exposed-panel"); before.Risk.Tier == prioritize.TierP0 {
		t.Error("the finding was already P0 before it was verified: the test proves nothing")
	}
}

// TestUnauditableVerificationIsIgnored: a verdict with no replay handle
// claims somebody verified this and offers no way to check. It is the input
// that overrides KEV, so it is refused rather than trusted — the same rule
// the AI layer applies to a model verdict.
func TestUnauditableVerificationIsIgnored(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)

	first := scanInto(t, backend, clock, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)
	key := dedupKeyFor(t, first, "exposed-panel")

	for _, testCase := range []struct {
		name    string
		verdict *store.Verification
	}{
		{
			name:    "no replay handle",
			verdict: &store.Verification{State: store.VerificationExploitable, VerifiedBy: "someone"},
		},
		{
			name:    "no verifier",
			verdict: &store.Verification{State: store.VerificationExploitable, ReplayID: "rpl_x"},
		},
		{
			name:    "a state nobody defined",
			verdict: verdict("probably_exploitable", "rpl_x"),
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			verified := verifiedStore{
				Store:    backend,
				verdicts: map[string]*store.Verification{key: testCase.verdict},
			}

			result := scanInto(t, verified, clock, scanTwo,
				findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
			)

			finding := findingFor(t, result, "exposed-panel")
			if finding.Risk.Verification.Verified() {
				t.Errorf("tier %s was decided by an unauditable verdict", finding.Risk.Tier)
			}
			if finding.Risk.Tier == prioritize.TierP0 {
				t.Error("an unauditable verdict promoted a finding to P0")
			}
		})
	}
}

// TestJSONReportsVerification: the evidence that decided a ranking has to
// reach a consumer, or the ranking looks arbitrary to everything downstream.
func TestJSONReportsVerification(t *testing.T) {
	clock := &scanClock{}
	backend := sharedStore(clock)

	first := scanInto(t, backend, clock, scanOne,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)
	key := dedupKeyFor(t, first, "exposed-panel")

	verified := verifiedStore{
		Store:    backend,
		verdicts: map[string]*store.Verification{key: verdict(store.VerificationExploitable, "rpl_panel")},
	}
	result := scanInto(t, verified, clock, scanTwo,
		findingFixture{template: "exposed-panel", port: 443, title: "Exposed admin panel"},
	)

	var document bytes.Buffer
	if err := WriteJSON(&document, result); err != nil {
		t.Fatalf("write JSON: %v", err)
	}

	var decoded struct {
		Findings []struct {
			Risk struct {
				Tier         string `json:"tier"`
				Verification *struct {
					State      string `json:"state"`
					VerifiedBy string `json:"verified_by"`
					ReplayID   string `json:"replay_id"`
					VerifiedAt string `json:"verified_at"`
				} `json:"verification"`
			} `json:"risk"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(document.Bytes(), &decoded); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if len(decoded.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(decoded.Findings))
	}

	reported := decoded.Findings[0].Risk.Verification
	if reported == nil {
		t.Fatal("the verdict that decided this ranking is missing from the document")
	}
	if reported.State != store.VerificationExploitable ||
		reported.VerifiedBy != "adversarymatrix" ||
		reported.ReplayID != "rpl_panel" ||
		reported.VerifiedAt != "2026-07-05T12:00:00Z" {
		t.Errorf("verification = %+v, want the verdict with its provenance", *reported)
	}

	// The table is what an operator actually reads, and a P0 with no visible
	// reason is the same problem in a different medium.
	var table bytes.Buffer
	if err := WriteTable(&table, result); err != nil {
		t.Fatalf("write table: %v", err)
	}
	rendered := table.String()
	if !strings.Contains(rendered, "P0 verified") {
		t.Error("the table does not mark the tier as verifier-decided")
	}
	if !strings.Contains(rendered, "rpl_panel") {
		t.Error("the table does not show the replay handle behind the ranking")
	}
}

func dedupKeyFor(t *testing.T, result Result, template string) string {
	t.Helper()

	return findingFor(t, result, template).Record.DedupKey
}

func findingFor(t *testing.T, result Result, template string) ScannedFinding {
	t.Helper()

	for _, finding := range result.Findings {
		if finding.Record.Finding.Template == template {
			return finding
		}
	}
	t.Fatalf("no finding for template %q", template)

	return ScannedFinding{}
}
