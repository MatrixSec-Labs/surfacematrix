// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scope"
)

// The invariant these tests exist for: an asset outside the authorisation
// boundary is never probed. Not "usually", not "unless it arrives by an
// unusual route" — never. Everything else in this file is a way of trying to
// break that.

// activeStages are the stages that send packets to the asset itself. They are
// the ones scope governs, and the ones every assertion here checks.
var activeStages = []string{"naabu", "httpx", "nuclei"}

// spreadingRunner is discovery behaving normally: passive enumeration returns
// a name belonging to somebody else, resolution turns up an address on shared
// infrastructure, and the web probe reports a URL for each.
func spreadingRunner() *fixtureRunner {
	runner := newFixtureRunner()
	runner.summaries[fakeSubfinder.Name()] = okSummary(fakeSubfinder, discovery.Output{
		Assets: []graph.Asset{
			{Value: "api.acme.test"},
			// Not ours. A certificate, a shared host, a typo in somebody's
			// DNS — it does not matter how it got here.
			{Value: "api.partner.example"},
			{Value: "acme.test.evil.co"},
		},
	})
	runner.summaries[fakeDNSEnum.Name()] = okSummary(fakeDNSEnum, discovery.Output{
		Assets: []graph.Asset{{Value: "staging.acme.test"}},
	})
	runner.summaries[fakeDNSX.Name()] = okSummary(fakeDNSX, discovery.Output{
		Assets: []graph.Asset{{Value: "203.0.113.10"}, {Value: "198.51.100.9"}},
		Relationships: []graph.AssetRelationship{{
			SourceAssetValue: "api.acme.test",
			TargetAssetValue: "203.0.113.10",
			RelType:          graph.RelTypeResolvesTo,
		}},
	})
	runner.summaries[fakeNaabu.Name()] = okSummary(fakeNaabu, discovery.Output{
		Services: []graph.Service{{AssetValue: "api.acme.test", Protocol: "tcp", Port: 443}},
	})
	runner.summaries[fakeHTTPX.Name()] = okSummary(fakeHTTPX, discovery.Output{
		Services: []graph.Service{{
			AssetValue: "api.acme.test", Protocol: "tcp", Port: 443,
			HTTP: &graph.HTTPInfo{Scheme: "https", URL: "https://api.acme.test", StatusCode: 200},
		}},
	})
	runner.summaries[fakeNuclei.Name()] = okSummary(fakeNuclei, discovery.Output{})

	return runner
}

func scopedPipeline(t *testing.T, runner *fixtureRunner, entries ...string) *Pipeline {
	t.Helper()

	authorised, err := scope.Parse(entries)
	if err != nil {
		t.Fatalf("parse scope: %v", err)
	}

	return New(Options{
		Engines: fakeEngineSet(),
		Runner:  runner,
		Scope:   authorised,
		Now:     steppingClock(),
	})
}

// TestOutOfScopeAssetsAreNeverProbed is the security gate. If this test ever
// fails, the tool has scanned somebody who did not authorise it.
func TestOutOfScopeAssetsAreNeverProbed(t *testing.T) {
	runner := spreadingRunner()
	pipeline := scopedPipeline(t, runner, "*.acme.test")

	result, err := pipeline.Run(context.Background(), []string{"acme.test"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	forbidden := []string{"api.partner.example", "acme.test.evil.co", "198.51.100.9"}
	for _, engine := range activeStages {
		for _, input := range runner.inputs[engine] {
			for _, outsider := range forbidden {
				if strings.Contains(input, outsider) {
					t.Errorf("%s was handed %q, which is outside the scope", engine, input)
				}
			}
		}
	}

	// And the stronger form: every single thing an active stage was given is
	// covered by the scope. Listing forbidden values only catches the ones a
	// test author thought of.
	authorised, err := scope.Parse([]string{"*.acme.test"})
	if err != nil {
		t.Fatalf("parse scope: %v", err)
	}
	for _, engine := range activeStages {
		for _, input := range runner.inputs[engine] {
			if decision := authorised.Allows(input); !decision.InScope {
				t.Errorf("%s was handed %q: %s", engine, input, decision.Reason)
			}
		}
	}

	// Found, reported, untouched.
	reported := map[string]bool{}
	for _, asset := range result.OutOfScope {
		reported[asset.Value] = true
		if asset.Reason == "" {
			t.Errorf("%q is out of scope with no reason given", asset.Value)
		}
	}
	for _, outsider := range forbidden {
		if !reported[outsider] {
			t.Errorf("%q was withheld but not reported: an operator cannot audit "+
				"a boundary they cannot see", outsider)
		}
	}
}

// TestInScopeOnlyGateFiltersAndRecordsRefusals exercises the active-stage
// gate directly, independent of the discovery admission paths that normally
// filter these values first.
func TestInScopeOnlyGateFiltersAndRecordsRefusals(t *testing.T) {
	pipeline := scopedPipeline(t, newFixtureRunner(), "*.acme.test")
	result := Result{}
	stageName := "nuclei"
	inputs := []string{
		"api.acme.test",
		"api.partner.example",
		"https://web.acme.test",
		"198.51.100.9",
		"api.partner.example",
	}

	got := pipeline.inScopeOnly(&result, newRunState(), stageName, inputs)
	want := []string{"api.acme.test", "https://web.acme.test"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("inScopeOnly() = %v, want %v", got, want)
	}

	if len(result.OutOfScope) != 2 {
		t.Fatalf("out of scope = %+v, want the two refused values once each",
			result.OutOfScope)
	}
	recorded := map[string]int{}
	for _, refused := range result.OutOfScope {
		recorded[refused.Value]++
		if refused.Reason == "" {
			t.Errorf("%q was refused without a reason", refused.Value)
		}
		if refused.WithheldFrom != stageName {
			t.Errorf("%q was withheld from %q, want %q",
				refused.Value, refused.WithheldFrom, stageName)
		}
	}
	for _, value := range []string{"api.partner.example", "198.51.100.9"} {
		if recorded[value] != 1 {
			t.Errorf("%q was recorded %d times, want once", value, recorded[value])
		}
	}
}

// TestPassiveDiscoveryStillReportsWhatItFinds: the boundary is on probing,
// not on knowing. An inventory that hides the neighbour is less useful and no
// safer.
func TestPassiveDiscoveryStillReportsWhatItFinds(t *testing.T) {
	pipeline := scopedPipeline(t, spreadingRunner(), "*.acme.test")

	result, err := pipeline.Run(context.Background(), []string{"acme.test"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	found := map[string]bool{}
	for _, asset := range result.Assets {
		found[asset.Asset.Value] = true
	}
	if !found["api.partner.example"] {
		t.Error("the out-of-scope name is missing from the inventory: discovery is " +
			"allowed to find things it may not touch")
	}
	if result.Summary().OutOfScope == 0 {
		t.Error("the summary does not count what was withheld")
	}
}

// TestLateArrivingValuesAreStillFiltered proves values that arrive through a
// service, a live host or a probed URL are filtered before a later active
// stage can touch them.
func TestLateArrivingValuesAreStillFiltered(t *testing.T) {
	runner := newFixtureRunner()
	runner.summaries[fakeSubfinder.Name()] = okSummary(fakeSubfinder, discovery.Output{})
	runner.summaries[fakeDNSEnum.Name()] = okSummary(fakeDNSEnum, discovery.Output{})
	runner.summaries[fakeDNSX.Name()] = okSummary(fakeDNSX, discovery.Output{
		// Resolution lands on an address that is not ours.
		Assets: []graph.Asset{{Value: "198.51.100.9"}},
	})
	runner.summaries[fakeNaabu.Name()] = okSummary(fakeNaabu, discovery.Output{
		// The port scan reports a service on somebody else's host.
		Services: []graph.Service{{AssetValue: "198.51.100.9", Protocol: "tcp", Port: 443}},
	})
	runner.summaries[fakeHTTPX.Name()] = okSummary(fakeHTTPX, discovery.Output{
		// And the web probe hands nuclei a URL for it.
		Services: []graph.Service{{
			AssetValue: "198.51.100.9", Protocol: "tcp", Port: 443,
			HTTP: &graph.HTTPInfo{Scheme: "https", URL: "https://198.51.100.9", StatusCode: 200},
		}},
	})
	runner.summaries[fakeNuclei.Name()] = okSummary(fakeNuclei, discovery.Output{})

	pipeline := scopedPipeline(t, runner, "*.acme.test")
	if _, err := pipeline.Run(context.Background(), []string{"acme.test"}); err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	for _, engine := range activeStages {
		for _, input := range runner.inputs[engine] {
			if strings.Contains(input, "198.51.100.9") {
				t.Errorf("%s was handed %q, which reached the input set through "+
					"a later stage", engine, input)
			}
		}
	}
}

// TestExclusionsInsideScopeAreHonoured: a scope that says "all of ours except
// this one" has to mean it, including for a host that is otherwise covered.
func TestExclusionsInsideScopeAreHonoured(t *testing.T) {
	runner := spreadingRunner()
	pipeline := scopedPipeline(t, runner, "*.acme.test", "!staging.acme.test")

	if _, err := pipeline.Run(context.Background(), []string{"acme.test"}); err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	for _, engine := range activeStages {
		for _, input := range runner.inputs[engine] {
			if strings.Contains(input, "staging.acme.test") {
				t.Errorf("%s was handed the excluded host %q", engine, input)
			}
		}
	}
}

// TestRequestedTargetOutsideScopeIsRefused: asking to scan something the
// scope does not cover is a mistake worth stopping, not something to trim
// silently into a narrower scan.
func TestRequestedTargetOutsideScopeIsRefused(t *testing.T) {
	runner := spreadingRunner()
	pipeline := scopedPipeline(t, runner, "*.acme.test")

	result, err := pipeline.Run(context.Background(), []string{"partner.example"})
	if err == nil {
		t.Fatal("the scan ran, want it refused")
	}

	for _, engine := range activeStages {
		if len(runner.inputs[engine]) != 0 {
			t.Errorf("%s ran with %v despite the target being out of scope",
				engine, runner.inputs[engine])
		}
	}

	var named bool
	for _, excluded := range result.Targets.Excluded {
		if excluded.Target.Value == "partner.example" &&
			strings.Contains(excluded.Reason, "out of scope") {
			named = true
		}
	}
	if !named {
		t.Errorf("excluded targets = %+v, want the requested target refused as out "+
			"of scope", result.Targets.Excluded)
	}
}

// TestDerivedScopeStillGates: a scan with no --scope is not a scan with no
// boundary. Discovery that wanders off the requested domain is still stopped.
func TestDerivedScopeStillGates(t *testing.T) {
	runner := spreadingRunner()
	pipeline := New(Options{
		Engines: fakeEngineSet(),
		Runner:  runner,
		Now:     steppingClock(),
	})

	result, err := pipeline.Run(context.Background(), []string{"acme.test"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	if !result.ScopeDerived {
		t.Error("the result does not say the scope was derived")
	}
	for _, engine := range activeStages {
		for _, input := range runner.inputs[engine] {
			if strings.Contains(input, "partner.example") ||
				strings.Contains(input, "evil.co") {
				t.Errorf("%s was handed %q under a derived scope", engine, input)
			}
		}
	}
	// Subdomains of what was asked for are still scanned: a derived scope has
	// to keep discovery useful, or operators will stop using it.
	var scannedSubdomain bool
	for _, input := range runner.inputs["httpx"] {
		if input == "api.acme.test" {
			scannedSubdomain = true
		}
	}
	if !scannedSubdomain {
		t.Errorf("httpx inputs = %v, want the discovered subdomain scanned",
			runner.inputs["httpx"])
	}
}

// TestScopeIsReported: an operator reviewing a scan has to be able to see the
// boundary it ran under, not take it on trust.
func TestScopeIsReported(t *testing.T) {
	pipeline := scopedPipeline(t, spreadingRunner(), "*.acme.test", "!staging.acme.test")

	result, err := pipeline.Run(context.Background(), []string{"acme.test"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	joined := strings.Join(result.Scope, " ")
	if !strings.Contains(joined, "*.acme.test") || !strings.Contains(joined, "!staging.acme.test") {
		t.Errorf("reported scope = %v, want both the inclusion and the exclusion", result.Scope)
	}
	if result.ScopeDerived {
		t.Error("an explicit scope is reported as derived")
	}
}
