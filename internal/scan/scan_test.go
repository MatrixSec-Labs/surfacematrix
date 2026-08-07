// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/target"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

// fakeEngine names a stage without ever executing a binary: the fixture runner
// answers on its behalf, so tests never touch the network or the filesystem.
type fakeEngine struct {
	name   string
	binary string
}

func (engine fakeEngine) Name() string {
	return engine.name
}

func (engine fakeEngine) BinaryName() string {
	return engine.binary
}

func (engine fakeEngine) Run(
	context.Context,
	[]string,
	discovery.EngineConfig,
) (discovery.EngineResult, error) {
	return discovery.EngineResult{}, errors.New("fake engine must not be executed")
}

// fixtureRunner replays a canned RunSummary per engine and records the inputs
// each engine was given, which is how the chaining assertions are made.
type fixtureRunner struct {
	summaries map[string]discovery.RunSummary
	errs      map[string]error
	inputs    map[string][]string
	order     []string
}

func newFixtureRunner() *fixtureRunner {
	return &fixtureRunner{
		summaries: make(map[string]discovery.RunSummary),
		errs:      make(map[string]error),
		inputs:    make(map[string][]string),
	}
}

func (runner *fixtureRunner) Run(
	ctx context.Context,
	targets []string,
	engines []discovery.Engine,
	_ map[string]discovery.EngineConfig,
) (discovery.RunSummary, error) {
	if len(engines) != 1 {
		return discovery.RunSummary{}, errors.New("pipeline must run one engine per stage")
	}

	name := engines[0].Name()
	runner.inputs[name] = append([]string(nil), targets...)
	runner.order = append(runner.order, name)

	if err := ctx.Err(); err != nil {
		return discovery.RunSummary{}, err
	}

	summary, ok := runner.summaries[name]
	if !ok {
		summary = okSummary(engines[0], discovery.Output{})
	}

	return summary, runner.errs[name]
}

func okSummary(engine discovery.Engine, output discovery.Output) discovery.RunSummary {
	return discovery.RunSummary{
		Output: output,
		Engines: []discovery.EngineReport{{
			Name:     engine.Name(),
			Binary:   engine.BinaryName(),
			Status:   discovery.EngineStatusOK,
			Duration: time.Millisecond,
		}},
	}
}

func statusSummary(
	engine discovery.Engine,
	status discovery.EngineStatus,
	reason string,
) discovery.RunSummary {
	return discovery.RunSummary{
		Engines: []discovery.EngineReport{{
			Name:   engine.Name(),
			Binary: engine.BinaryName(),
			Status: status,
			Reason: reason,
		}},
	}
}

var (
	fakeSubfinder = fakeEngine{name: "subfinder", binary: "subfinder"}
	fakeDNSEnum   = fakeEngine{name: "dnsenum", binary: "dnsx"}
	fakeDNSX      = fakeEngine{name: "dnsx", binary: "dnsx"}
	fakeNaabu     = fakeEngine{name: "naabu", binary: "naabu"}
	fakeHTTPX     = fakeEngine{name: "httpx", binary: "httpx"}
	fakeNuclei    = fakeEngine{name: "nuclei", binary: "nuclei"}
)

func fakeEngineSet() EngineSet {
	return EngineSet{
		Subfinder: fakeSubfinder,
		DNSEnum:   fakeDNSEnum,
		DNSX:      fakeDNSX,
		Naabu:     fakeNaabu,
		HTTPX:     fakeHTTPX,
		Nuclei:    fakeNuclei,
	}
}

// steppingClock advances one second per call so durations are deterministic.
func steppingClock() func() time.Time {
	base := time.Date(2026, time.July, 24, 10, 0, 0, 0, time.UTC)
	calls := 0

	return func() time.Time {
		now := base.Add(time.Duration(calls) * time.Second)
		calls++

		return now
	}
}

// goldenPathRunner wires a complete example.com scan across every stage.
func goldenPathRunner() *fixtureRunner {
	runner := newFixtureRunner()
	runner.summaries[fakeSubfinder.Name()] = okSummary(fakeSubfinder, discovery.Output{
		Assets: []graph.Asset{
			{Value: "api.example.com"},
			{Value: "www.example.com"},
		},
	})
	// Active enumeration finds the name nobody published, which is the whole
	// reason the stage exists.
	runner.summaries[fakeDNSEnum.Name()] = okSummary(fakeDNSEnum, discovery.Output{
		Assets: []graph.Asset{{Value: "staging.example.com"}},
	})
	runner.summaries[fakeDNSX.Name()] = okSummary(fakeDNSX, discovery.Output{
		Assets: []graph.Asset{{Value: "93.184.216.34"}},
		Relationships: []graph.AssetRelationship{{
			SourceAssetValue: "api.example.com",
			TargetAssetValue: "93.184.216.34",
			RelType:          graph.RelTypeResolvesTo,
		}},
	})
	runner.summaries[fakeNaabu.Name()] = okSummary(fakeNaabu, discovery.Output{
		Services: []graph.Service{{
			AssetValue: "api.example.com",
			Protocol:   "tcp",
			Port:       8080,
		}},
	})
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
				Technologies: []string{"nginx"},
			},
		}},
	})
	runner.summaries[fakeNuclei.Name()] = okSummary(fakeNuclei, discovery.Output{
		Findings: []graph.Finding{{
			AssetValue:   "api.example.com",
			Kind:         graph.FindingKindMisconfig,
			Template:     "exposed-panel",
			Port:         443,
			Title:        "Exposed admin panel",
			Severity:     "high",
			SourceEngine: "nuclei",
			MatchedAt:    "https://api.example.com/admin",
		}},
	})

	return runner
}

func TestRunGoldenPathChainsStages(t *testing.T) {
	runner := goldenPathRunner()
	pipeline := New(Options{
		Engines: fakeEngineSet(),
		Runner:  runner,
		Now:     steppingClock(),
	})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	discovered := []string{
		"example.com", "api.example.com", "www.example.com", "staging.example.com",
	}
	wantInputs := map[string][]string{
		"subfinder": {"example.com"},
		// Active enumeration asks only about the zone the operator named,
		// never about what the passive pass turned up.
		"dnsenum": {"example.com"},
		"dnsx":    discovered,
		"naabu":   discovered,
		"httpx":   discovered,
		"nuclei":  {"https://api.example.com"},
	}
	for engine, want := range wantInputs {
		if got := runner.inputs[engine]; !equalStrings(got, want) {
			t.Errorf("%s inputs = %v, want %v", engine, got, want)
		}
	}

	wantOrder := []string{"subfinder", "dnsenum", "dnsx", "naabu", "httpx", "nuclei"}
	if !equalStrings(runner.order, wantOrder) {
		t.Errorf("stage order = %v, want %v", runner.order, wantOrder)
	}

	wantAssets := []string{
		"example.com",
		"api.example.com",
		"www.example.com",
		"staging.example.com",
		"93.184.216.34",
	}
	if got := assetValues(result.Assets); !equalStrings(got, wantAssets) {
		t.Errorf("assets = %v, want %v", got, wantAssets)
	}
	if len(result.Services) != 2 {
		t.Errorf("services = %d, want 2", len(result.Services))
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(result.Findings))
	}
	if result.Findings[0].Record.Finding.Title != "Exposed admin panel" {
		t.Errorf("finding title = %q, want %q",
			result.Findings[0].Record.Finding.Title, "Exposed admin panel")
	}
	// One engine-reported edge plus the structural edges the graph derives.
	if got := relTypesFor(result, "resolves_to"); got != 1 {
		t.Errorf("resolves_to edges = %d, want the dnsx edge kept", got)
	}
	for _, relType := range []string{"subdomain_of", "runs_service", "exposes"} {
		if relTypesFor(result, relType) == 0 {
			t.Errorf("no %s edge was derived from the scan result", relType)
		}
	}
	if result.Graph.DerivedRelationships == 0 {
		t.Error("graph stats report no derived relationships")
	}

	summary := result.Summary()
	if summary.Degraded {
		t.Errorf("summary reports degraded, want complete: %v", summary.Notes)
	}
	if summary.StagesOK != 6 {
		t.Errorf("stages ok = %d, want 5", summary.StagesOK)
	}
	if !result.ProducedResults() {
		t.Error("ProducedResults = false, want true")
	}
	if result.Duration <= 0 {
		t.Errorf("duration = %s, want a positive duration", result.Duration)
	}
}

// TestPassiveOnlyRunsOnlySubfinder is the safety invariant: every engine the
// runner sees is capable of executing, so the complete invocation set must be
// the one public-source engine and nothing else.
func TestPassiveOnlyRunsOnlySubfinder(t *testing.T) {
	runner := goldenPathRunner()
	pipeline := New(Options{
		Engines:     fakeEngineSet(),
		Runner:      runner,
		Now:         steppingClock(),
		PassiveOnly: true,
	})

	if _, err := pipeline.Run(context.Background(), []string{"example.com"}); err != nil {
		t.Fatalf("run passive pipeline: %v", err)
	}

	called := make(map[string]struct{}, len(runner.order))
	for _, engine := range runner.order {
		called[engine] = struct{}{}
	}
	if len(runner.order) != 1 || len(called) != 1 {
		t.Fatalf("engine invocations = %v, want the set exactly {subfinder}", runner.order)
	}
	if _, ok := called[fakeSubfinder.Name()]; !ok {
		t.Errorf("engine invocations = %v, want the set exactly {subfinder}", runner.order)
	}
}

func TestPassiveOnlyReportsOmittedStages(t *testing.T) {
	runner := goldenPathRunner()
	pipeline := New(Options{
		Engines:     fakeEngineSet(),
		Runner:      runner,
		Now:         steppingClock(),
		PassiveOnly: true,
	})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run passive pipeline: %v", err)
	}

	reports := make(map[string]StageReport, len(result.Stages))
	for _, report := range result.Stages {
		reports[report.Stage] = report
	}
	for _, name := range []string{
		StageActiveEnumeration,
		StageDNSResolution,
		StagePortScan,
		StageWebProbe,
		StageExposureDetection,
	} {
		report, ok := reports[name]
		if !ok {
			t.Errorf("stage %s is absent, want it reported as skipped", name)
			continue
		}
		if report.Status != StageStatusSkippedNotConfigured {
			t.Errorf("stage %s status = %q, want %q",
				name, report.Status, StageStatusSkippedNotConfigured)
		}
		if !strings.Contains(strings.ToLower(report.Reason), "passive mode") {
			t.Errorf("stage %s reason = %q, want it to name passive mode", name, report.Reason)
		}
	}
}

func TestPassiveOnlyProducesNamesWithoutServicesOrFindings(t *testing.T) {
	runner := goldenPathRunner()
	pipeline := New(Options{
		Engines:     fakeEngineSet(),
		Runner:      runner,
		Now:         steppingClock(),
		PassiveOnly: true,
	})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run passive pipeline: %v", err)
	}

	wantAssets := []string{"example.com", "api.example.com", "www.example.com"}
	if got := assetValues(result.Assets); !equalStrings(got, wantAssets) {
		t.Errorf("assets = %v, want passive discoveries %v", got, wantAssets)
	}
	if len(result.Services) != 0 {
		t.Errorf("services = %d, want none in passive mode", len(result.Services))
	}
	if len(result.Findings) != 0 {
		t.Errorf("findings = %d, want none in passive mode", len(result.Findings))
	}
	if !result.ProducedResults() {
		t.Error("ProducedResults = false after subfinder ran")
	}
}

func TestPassiveOnlyWithoutSubfinderProducesNoEngineResults(t *testing.T) {
	runner := goldenPathRunner()
	runner.summaries[fakeSubfinder.Name()] = statusSummary(
		fakeSubfinder,
		discovery.EngineStatusSkippedMissingBinary,
		`required binary "subfinder" is unavailable`,
	)
	pipeline := New(Options{
		Engines:     fakeEngineSet(),
		Runner:      runner,
		Now:         steppingClock(),
		PassiveOnly: true,
	})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run passive pipeline: %v", err)
	}

	if result.ProducedResults() {
		t.Error("ProducedResults = true, want false when subfinder could not run")
	}
	if !containsSubstring(result.Summary().Notes, "no discovery engine ran") {
		t.Errorf("summary notes = %v, want the existing no-engine report", result.Summary().Notes)
	}
}

func TestRunMergesCrossEngineDuplicates(t *testing.T) {
	runner := goldenPathRunner()
	// The port scanner and the web probe both report 443 on the same host...
	runner.summaries[fakeNaabu.Name()] = okSummary(fakeNaabu, discovery.Output{
		Services: []graph.Service{
			{AssetValue: "api.example.com", Protocol: "tcp", Port: 443},
			{AssetValue: "API.example.com", Protocol: "TCP", Port: 443},
		},
	})
	// ...and two stages report the same exposure with different detail.
	duplicate := graph.Finding{
		AssetValue: "api.example.com",
		Kind:       graph.FindingKindMisconfig,
		Template:   "exposed-panel",
		Port:       443,
		Severity:   "high",
	}
	runner.summaries[fakeHTTPX.Name()] = okSummary(fakeHTTPX, discovery.Output{
		Services: []graph.Service{{
			AssetValue: "api.example.com",
			Protocol:   "tcp",
			Port:       443,
			HTTP: &graph.HTTPInfo{
				Scheme: "https",
				URL:    "https://api.example.com",
			},
		}},
		Findings: []graph.Finding{duplicate},
	})

	pipeline := New(Options{Engines: fakeEngineSet(), Runner: runner, Now: steppingClock()})
	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	// Three service reports of one asset/protocol/port become one service that
	// carries the web metadata.
	if len(result.Services) != 1 {
		t.Fatalf("services = %d, want the duplicate reports merged into 1: %+v",
			len(result.Services), result.Services)
	}
	service := result.Services[0]
	if service.Service.HTTP == nil || service.Service.HTTP.URL != "https://api.example.com" {
		t.Errorf("merged service lost the web metadata: %+v", service.Service)
	}
	if got := strings.Join(service.Sources, ","); got != "naabu,httpx" {
		t.Errorf("service sources = %q, want both engines", got)
	}

	// The same exposure reported by two engines is one finding with both
	// sources on it.
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %d, want the cross-engine duplicate merged into 1",
			len(result.Findings))
	}
	finding := result.Findings[0].Record
	if finding.Occurrences != 2 {
		t.Errorf("finding occurrences = %d, want 2", finding.Occurrences)
	}
	if got := strings.Join(finding.Sources, ","); got != "httpx,nuclei" {
		t.Errorf("finding sources = %q, want both reporting engines", got)
	}
	if finding.Finding.Title != "Exposed admin panel" {
		t.Errorf("merged finding lost the title contributed by nuclei: %+v", finding.Finding)
	}

	if result.Summary().DuplicatesCollapsed == 0 {
		t.Error("summary does not report the collapsed duplicates")
	}
}

func TestRunDegradesWhenEngineBinaryIsMissing(t *testing.T) {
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

	if got := runner.inputs["dnsx"]; !equalStrings(got, []string{"example.com", "staging.example.com"}) {
		t.Errorf("dnsx inputs = %v, want the seed target plus what active enumeration found", got)
	}
	if len(runner.order) != 6 {
		t.Errorf("stages executed = %v, want every stage attempted", runner.order)
	}

	summary := result.Summary()
	if !summary.Degraded {
		t.Error("summary degraded = false, want true")
	}
	if summary.StagesSkipped != 1 || summary.StagesOK != 5 {
		t.Errorf("stages skipped/ok = %d/%d, want 1/5", summary.StagesSkipped, summary.StagesOK)
	}
	if !containsSubstring(summary.Notes, "subdomain-enumeration") {
		t.Errorf("summary notes = %v, want a note naming the skipped stage", summary.Notes)
	}
	if len(result.Findings) != 1 {
		t.Errorf("findings = %d, want the pipeline to keep producing results", len(result.Findings))
	}
}

func TestRunDegradesWhenNoEngineRuns(t *testing.T) {
	runner := newFixtureRunner()
	for _, engine := range []fakeEngine{
		fakeSubfinder, fakeDNSEnum, fakeDNSX, fakeNaabu, fakeHTTPX, fakeNuclei,
	} {
		runner.summaries[engine.Name()] = statusSummary(
			engine,
			discovery.EngineStatusSkippedMissingBinary,
			"binary is unavailable",
		)
	}
	pipeline := New(Options{Engines: fakeEngineSet(), Runner: runner, Now: steppingClock()})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	if result.ProducedResults() {
		t.Error("ProducedResults = true, want false when every engine is unavailable")
	}
	if got := assetValues(result.Assets); !equalStrings(got, []string{"example.com"}) {
		t.Errorf("assets = %v, want the requested target only", got)
	}
	if !containsSubstring(result.Summary().Notes, "no discovery engine ran") {
		t.Errorf("summary notes = %v, want a no-engine note", result.Summary().Notes)
	}
}

func TestRunSkipsStageWithoutEngine(t *testing.T) {
	runner := newFixtureRunner()
	pipeline := New(Options{
		Engines: EngineSet{Subfinder: fakeSubfinder},
		Runner:  runner,
		Now:     steppingClock(),
	})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	statuses := map[string]StageStatus{}
	for _, stage := range result.Stages {
		statuses[stage.Stage] = stage.Status
	}
	if statuses[StageSubdomainEnumeration] != StageStatusOK {
		t.Errorf("subdomain stage = %q, want ok", statuses[StageSubdomainEnumeration])
	}
	for _, name := range []string{
		StageDNSResolution,
		StagePortScan,
		StageWebProbe,
		StageExposureDetection,
	} {
		if statuses[name] != StageStatusSkippedNotConfigured {
			t.Errorf("stage %s = %q, want %q", name, statuses[name], StageStatusSkippedNotConfigured)
		}
	}
}

func TestRunSkipsStageWithoutInput(t *testing.T) {
	runner := newFixtureRunner()
	pipeline := New(Options{Engines: fakeEngineSet(), Runner: runner, Now: steppingClock()})

	// A CIDR seeds the port-scan scope but gives the subdomain enumerator and
	// the DNS resolver nothing to work with.
	result, err := pipeline.Run(context.Background(), []string{"198.51.100.0/24"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	statuses := map[string]StageStatus{}
	for _, stage := range result.Stages {
		statuses[stage.Stage] = stage.Status
	}
	if statuses[StageSubdomainEnumeration] != StageStatusSkippedNoInput {
		t.Errorf("subdomain stage = %q, want %q",
			statuses[StageSubdomainEnumeration], StageStatusSkippedNoInput)
	}
	if statuses[StageDNSResolution] != StageStatusSkippedNoInput {
		t.Errorf("dns stage = %q, want %q", statuses[StageDNSResolution], StageStatusSkippedNoInput)
	}
	if statuses[StagePortScan] != StageStatusOK {
		t.Errorf("port-scan stage = %q, want ok", statuses[StagePortScan])
	}
	if got := runner.inputs["naabu"]; !equalStrings(got, []string{"198.51.100.0/24"}) {
		t.Errorf("naabu inputs = %v, want the CIDR scope", got)
	}
	if got, ok := runner.inputs["httpx"]; ok {
		t.Errorf("httpx inputs = %v, want the web probe skipped for a bare CIDR", got)
	}
}

func TestRunRecordsEngineFailure(t *testing.T) {
	runner := goldenPathRunner()
	runner.summaries[fakeNaabu.Name()] = statusSummary(
		fakeNaabu,
		discovery.EngineStatusTimeout,
		"context deadline exceeded",
	)
	pipeline := New(Options{Engines: fakeEngineSet(), Runner: runner, Now: steppingClock()})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	summary := result.Summary()
	if summary.StagesFailed != 1 {
		t.Errorf("stages failed = %d, want 1", summary.StagesFailed)
	}
	if !containsSubstring(summary.Notes, "context deadline exceeded") {
		t.Errorf("summary notes = %v, want the timeout reason", summary.Notes)
	}
	if len(result.Findings) != 1 {
		t.Errorf("findings = %d, want the remaining stages to keep running", len(result.Findings))
	}
}

func TestRunNeverScansExcludedDiscoveries(t *testing.T) {
	runner := goldenPathRunner()
	runner.summaries[fakeSubfinder.Name()] = okSummary(fakeSubfinder, discovery.Output{
		Assets: []graph.Asset{
			{Value: "api.example.com"},
			{Value: "vpn.example.com"},
		},
	})

	exclusions, err := target.LoadExclusions(strings.NewReader("vpn.example.com\n"))
	if err != nil {
		t.Fatalf("load exclusions: %v", err)
	}
	pipeline := New(Options{
		Engines:    fakeEngineSet(),
		Runner:     runner,
		Exclusions: exclusions,
		Now:        steppingClock(),
	})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	for _, engine := range []string{"dnsx", "naabu", "httpx"} {
		for _, input := range runner.inputs[engine] {
			if input == "vpn.example.com" {
				t.Errorf("%s received excluded target %q", engine, input)
			}
		}
	}
	if len(result.Targets.ExcludedDiscovered) != 1 {
		t.Fatalf("excluded discoveries = %d, want 1", len(result.Targets.ExcludedDiscovered))
	}
	if got := result.Targets.ExcludedDiscovered[0].Target.Value; got != "vpn.example.com" {
		t.Errorf("excluded discovery = %q, want %q", got, "vpn.example.com")
	}
	// The discovery itself is still reported: the operator needs to know the
	// asset exists even though it was not scanned.
	if !containsString(assetValues(result.Assets), "vpn.example.com") {
		t.Errorf("assets = %v, want the excluded discovery kept in the inventory",
			assetValues(result.Assets))
	}
	if !containsSubstring(result.Summary().Notes, "vpn.example.com") {
		t.Errorf("summary notes = %v, want a note about the unscanned discovery",
			result.Summary().Notes)
	}
}

func TestRunRecordsUnparsableDiscoveries(t *testing.T) {
	runner := goldenPathRunner()
	runner.summaries[fakeSubfinder.Name()] = okSummary(fakeSubfinder, discovery.Output{
		Assets: []graph.Asset{{Value: "not a hostname"}},
	})
	pipeline := New(Options{Engines: fakeEngineSet(), Runner: runner, Now: steppingClock()})

	result, err := pipeline.Run(context.Background(), []string{"example.com"})
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}

	if len(result.Targets.InvalidDiscovered) != 1 {
		t.Fatalf("invalid discoveries = %d, want 1", len(result.Targets.InvalidDiscovered))
	}
	for _, input := range runner.inputs["dnsx"] {
		if input == "not a hostname" {
			t.Error("dnsx received an unparsable discovery")
		}
	}
}

func TestRunRejectsUnscannableTargets(t *testing.T) {
	exclusions, err := target.LoadExclusions(strings.NewReader("example.com\n"))
	if err != nil {
		t.Fatalf("load exclusions: %v", err)
	}

	testCases := []struct {
		name        string
		raw         []string
		exclusions  *target.ExclusionSet
		wantInvalid int
	}{
		{
			name:        "invalid target",
			raw:         []string{"not a target"},
			wantInvalid: 1,
		},
		{
			name:       "excluded target",
			raw:        []string{"example.com"},
			exclusions: exclusions,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			runner := newFixtureRunner()
			pipeline := New(Options{
				Engines:    fakeEngineSet(),
				Runner:     runner,
				Exclusions: testCase.exclusions,
				Now:        steppingClock(),
			})

			result, err := pipeline.Run(context.Background(), testCase.raw)
			if !errors.Is(err, ErrNoTargets) {
				t.Fatalf("run error = %v, want ErrNoTargets", err)
			}
			if len(runner.order) != 0 {
				t.Errorf("engines run = %v, want none", runner.order)
			}
			if len(result.Targets.Invalid) != testCase.wantInvalid {
				t.Errorf("invalid targets = %d, want %d",
					len(result.Targets.Invalid), testCase.wantInvalid)
			}
			if result.FinishedAt.IsZero() {
				t.Error("finished timestamp is zero, want the partial result populated")
			}
		})
	}
}

func TestRunStopsOnCanceledContext(t *testing.T) {
	runner := goldenPathRunner()
	pipeline := New(Options{Engines: fakeEngineSet(), Runner: runner, Now: steppingClock()})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, err := pipeline.Run(ctx, []string{"example.com"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("run error = %v, want context.Canceled", err)
	}
	if len(runner.order) != 0 {
		t.Errorf("engines run = %v, want none after cancellation", runner.order)
	}
	if len(result.Stages) != 0 {
		t.Errorf("stages = %d, want none after cancellation", len(result.Stages))
	}
}

func TestNewUsesDefaultEngines(t *testing.T) {
	pipeline := New(Options{})
	if pipeline.engines.Subfinder == nil || pipeline.engines.Nuclei == nil {
		t.Fatal("default engine set is incomplete")
	}
	if pipeline.engines.Naabu.BinaryName() != "naabu" {
		t.Errorf("naabu binary = %q, want %q", pipeline.engines.Naabu.BinaryName(), "naabu")
	}
	if pipeline.runner == nil || pipeline.now == nil {
		t.Fatal("default runner or clock is missing")
	}
}

func relTypesFor(result Result, relType string) int {
	count := 0
	for _, record := range result.Relationships {
		if string(record.Relationship.RelType) == relType {
			count++
		}
	}

	return count
}

func assetValues(assets []graph.AssetRecord) []string {
	values := make([]string, 0, len(assets))
	for _, record := range assets {
		values = append(values, record.Asset.Value)
	}

	return values
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range got {
		if got[index] != want[index] {
			return false
		}
	}

	return true
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}

	return false
}

func containsSubstring(values []string, want string) bool {
	for _, value := range values {
		if strings.Contains(value, want) {
			return true
		}
	}

	return false
}
