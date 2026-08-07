// SPDX-License-Identifier: Apache-2.0

// Package scan runs the end-to-end SurfaceMatrix scan pipeline: it validates
// and exclusion-gates the requested targets, drives the discovery engines
// stage by stage, feeds each stage's output into the next, and collects
// everything into an in-memory Result that renders as JSON or as a table.
//
// The pipeline is deliberately in-memory and dependency-free: no persistence
// (M3), no deduplication or ranking (M2), no cross-repository calls.
package scan

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/cvematch"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/dnsenum"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/dnsx"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/httpx"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/naabu"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/nuclei"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/subfinder"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/target"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/lifecycle"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize/feeds"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scope"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

// ErrNoTargets reports that nothing scannable remains after target validation
// and exclusion filtering. The returned Result still carries the target report
// so the caller can explain the decision.
var ErrNoTargets = errors.New("no scannable target remains after validation and exclusion filtering")

// ErrStoreUnavailable reports that the store could not be read before the
// scan started. It is distinct from a failure to write results: nothing was
// scanned, so nothing was lost.
var ErrStoreUnavailable = errors.New("the store could not be read")

// Provenance labels for graph records that did not come from a named engine.
const (
	// SourceTarget marks the assets the operator asked to scan.
	SourceTarget = "target"
	// SourceUnknownEngine marks output from a stage with no engine name.
	SourceUnknownEngine = "engine"
)

// EngineSet holds the engine implementation used by each pipeline stage. A nil
// engine skips its stage as skipped-not-configured; a set with no engine at
// all falls back to DefaultEngines.
type EngineSet struct {
	Subfinder discovery.Engine
	DNSEnum   discovery.Engine
	DNSX      discovery.Engine
	Naabu     discovery.Engine
	HTTPX     discovery.Engine
	Nuclei    discovery.Engine
}

// DefaultEngines returns the ProjectDiscovery engine plugins wired to the
// golden path.
func DefaultEngines() EngineSet {
	return EngineSet{
		Subfinder: subfinder.Engine{},
		DNSEnum:   dnsenum.Engine{},
		DNSX:      dnsx.Engine{},
		Naabu:     naabu.Engine{},
		HTTPX:     httpx.Engine{},
		Nuclei:    nuclei.Engine{},
	}
}

func (set EngineSet) isEmpty() bool {
	return set.Subfinder == nil &&
		set.DNSEnum == nil &&
		set.DNSX == nil &&
		set.Naabu == nil &&
		set.HTTPX == nil &&
		set.Nuclei == nil
}

// EngineRunner probes and executes discovery engines. *discovery.Runner is the
// production implementation; tests substitute a fixture runner so the pipeline
// is exercised without touching the network or any external binary.
type EngineRunner interface {
	Run(
		ctx context.Context,
		targets []string,
		engines []discovery.Engine,
		configs map[string]discovery.EngineConfig,
	) (discovery.RunSummary, error)
}

// Options configures a Pipeline. The zero value is usable and selects the
// default engines, a default runner, and the wall clock.
type Options struct {
	// Scope is the authorisation boundary: what this scan may probe. Nil
	// derives one from the requested targets, which is the narrowest reading
	// of what the operator asked for.
	Scope *scope.Scope
	// PassiveOnly runs public-source subdomain discovery and nothing that can
	// send a packet to the target's infrastructure. DNS resolution is excluded
	// too: a recursive resolver may query the target's own authoritative name
	// servers, so passive mode yields names rather than addresses.
	PassiveOnly bool
	// Matcher turns service fingerprints into known vulnerabilities. Nil
	// disables version matching, which is what a scan that only trusts
	// working checks wants.
	Matcher       *cvematch.Matcher
	Engines       EngineSet
	Configs       map[string]discovery.EngineConfig
	Runner        EngineRunner
	Exclusions    *target.ExclusionSet
	EngineTimeout time.Duration
	Now           func() time.Time
	// Feeds supplies the exploitability data used to rank findings. A nil
	// value ranks on severity and observed exposure alone.
	Feeds *feeds.Feeds
	// Weights overrides the ranking weights; the zero value uses the
	// defaults.
	Weights prioritize.Weights
	// Store is the persistence backend. A nil store selects a fresh
	// in-memory one, which keeps a single scan working with no setup.
	Store store.Store
	// Triage is the AI layer. A nil value means no model is configured, so
	// findings pass through un-triaged and the summary says so.
	Triage triage.Triage
	// SuppressAbove moves findings the model is at least this confident are
	// false positives into Result.Suppressed. Zero leaves every finding in
	// place: hiding an exposure is the operator's decision, never a default.
	SuppressAbove float64
}

// Pipeline executes the scan golden path.
type Pipeline struct {
	engines       EngineSet
	passiveOnly   bool
	configs       map[string]discovery.EngineConfig
	runner        EngineRunner
	exclusions    *target.ExclusionSet
	now           func() time.Time
	feeds         *feeds.Feeds
	ranker        *prioritize.Engine
	store         store.Store
	triage        triage.Triage
	suppressAbove float64
	matcher       *cvematch.Matcher
	scope         *scope.Scope
}

// New builds a Pipeline from options, filling in production defaults.
func New(options Options) *Pipeline {
	engines := options.Engines
	if engines.isEmpty() {
		engines = DefaultEngines()
	}

	runner := options.Runner
	if runner == nil {
		// Stages are sequential because each one consumes the previous stage's
		// output, so a single engine slot is all the runner needs.
		runner = discovery.NewRunner(discovery.RunnerConfig{
			MaxConcurrency: 1,
			EngineTimeout:  options.EngineTimeout,
		})
	}

	now := options.Now
	if now == nil {
		now = time.Now
	}

	backend := options.Store
	if backend == nil {
		backend = store.NewMemory(store.MemoryConfig{Now: now})
	}

	return &Pipeline{
		engines:     engines,
		passiveOnly: options.PassiveOnly,
		configs:     options.Configs,
		runner:      runner,
		exclusions:  options.Exclusions,
		now:         now,
		feeds:       options.Feeds,
		ranker: prioritize.New(prioritize.Config{
			Feeds:   options.Feeds,
			Weights: options.Weights,
		}),
		store:         backend,
		triage:        options.Triage,
		suppressAbove: options.SuppressAbove,
		matcher:       options.Matcher,
		scope:         options.Scope,
	}
}

// runState carries the per-stage input sets across the pipeline.
type runState struct {
	hostnames *valueSet // seed domains/subdomains plus discovered hostnames
	// requestedHostnames are only the names the operator asked for. Active
	// enumeration is scoped to these: asking a zone for its contents is a
	// question about somebody's domain, and the only domains this scan may
	// ask about are the ones it was pointed at.
	requestedHostnames *valueSet
	scopes             *valueSet // seed IPs, CIDRs and ASNs
	liveHosts          *valueSet // hosts with an observed open port
	urls               *valueSet // web endpoints observed by the web probe
	excluded           map[string]struct{}
	invalid            map[string]struct{}
}

func newRunState() *runState {
	return &runState{
		hostnames:          newValueSet(),
		requestedHostnames: newValueSet(),
		scopes:             newValueSet(),
		liveHosts:          newValueSet(),
		urls:               newValueSet(),
		excluded:           make(map[string]struct{}),
		invalid:            make(map[string]struct{}),
	}
}

// stage is one engine step of the golden path.
type stage struct {
	name   string
	engine discovery.Engine
	inputs func(*runState) []string
	absorb func(*Pipeline, *Result, *runState, discovery.Output)
	// skipReason makes a report-only stage: it is visible to the operator but
	// has no engine or input path to execute.
	skipReason string
	// active marks a stage that sends packets to the asset itself rather than
	// asking somebody about it. Those are the stages scope governs: reading a
	// public dataset about a host is not touching it, and a port scan is.
	active bool
}

const passiveModeSkipReason = "skipped: passive mode sends no packets at the target"

func goldenPath(engines EngineSet, passiveOnly bool) []stage {
	stages := []stage{{
		name:   StageSubdomainEnumeration,
		engine: engines.Subfinder,
		inputs: subfinderInputs,
		absorb: absorbSubfinder,
	}}
	if passiveOnly {
		// Resolving a discovered name can make a recursive resolver query the
		// target's own authoritative name servers. That is traffic to the
		// target's infrastructure, so passive mode returns names, not addresses,
		// and none of the active engines are assembled into the path.
		for _, name := range []string{
			StageActiveEnumeration,
			StageDNSResolution,
			StagePortScan,
			StageWebProbe,
			StageExposureDetection,
		} {
			stages = append(stages, stage{name: name, skipReason: passiveModeSkipReason})
		}

		return stages
	}

	return append(stages,
		// Active enumeration runs after the passive pass and before
		// resolution: it asks the zone about names nobody published, and
		// whatever it finds is resolved, scanned and probed like any other
		// discovered host.
		stage{name: StageActiveEnumeration, engine: engines.DNSEnum, inputs: dnsenumInputs, absorb: absorbDNSEnum},
		stage{name: StageDNSResolution, engine: engines.DNSX, inputs: dnsxInputs, absorb: absorbDNSX},
		stage{name: StagePortScan, engine: engines.Naabu, inputs: naabuInputs, absorb: absorbNaabu, active: true},
		stage{name: StageWebProbe, engine: engines.HTTPX, inputs: httpxInputs, absorb: absorbHTTPX, active: true},
		stage{name: StageExposureDetection, engine: engines.Nuclei, inputs: nucleiInputs, absorb: absorbNuclei, active: true},
	)
}

// Run executes the full pipeline for the requested raw targets.
//
// Engine failures never fail the run: they are recorded as stage reports and
// the remaining stages continue with whatever input is available. Run returns
// ErrNoTargets when nothing is scannable, and the context error when the scan
// is canceled or times out; in both cases the partial Result is still returned.
// history is what previous scans and other tools left behind: the lifecycle
// baseline, and any verdicts a verifier recorded against a finding.
//
// The two are kept apart because they answer different questions. The
// baseline says what state an exposure was in last time; a verification says
// whether anybody has actually tried to exploit it. An exposure can be open
// and verified, or fixed and never verified.
type history struct {
	baseline      *lifecycle.Baseline
	verifications map[string]prioritize.Verification
}

func (pipeline *Pipeline) Run(ctx context.Context, rawTargets []string) (Result, error) {
	result := Result{StartedAt: pipeline.now()}
	result.Targets.Requested = append([]string(nil), rawTargets...)
	unified := graph.New()

	// The rescan baseline comes from the store, so a rescan works against
	// whatever backend is wired in rather than against a file this process
	// happens to hold.
	previous, err := pipeline.historyFromStore(ctx)
	if err != nil {
		return pipeline.finishWithoutStore(ctx, result, unified, history{}),
			fmt.Errorf("%w: %w", ErrStoreUnavailable, err)
	}

	valid, invalid := target.ParseTargets(rawTargets)
	filtered := target.Filter(valid, pipeline.exclusions)
	result.Targets.Excluded = filtered.Excluded
	result.Targets.Invalid = append(invalid, filtered.Invalid...)

	// A scan always runs under a scope. Without one from the operator it is
	// derived from what they asked for, which authorises no more than the
	// request itself did.
	if pipeline.scope == nil {
		pipeline.scope = scope.FromTargets(filtered.Accepted)
	}
	result.Scope = pipeline.scope.Entries()
	result.ScopeDerived = pipeline.scope.Derived()

	// A requested target outside the scope is refused rather than trimmed:
	// an operator who asked to scan something they have no authorisation for
	// needs to be told, not quietly given a narrower scan.
	accepted := make([]target.Target, 0, len(filtered.Accepted))
	for _, candidate := range filtered.Accepted {
		if decision := pipeline.scope.AllowsTarget(candidate); !decision.InScope {
			result.Targets.Excluded = append(result.Targets.Excluded, target.ExcludedTarget{
				Target: candidate,
				Reason: "out of scope: " + decision.Reason,
			})

			continue
		}
		accepted = append(accepted, candidate)
	}
	result.Targets.Accepted = accepted

	if len(accepted) == 0 {
		finished, storeErr := pipeline.finish(ctx, result, unified, previous)

		return finished, errors.Join(ErrNoTargets, storeErr)
	}

	state := newRunState()
	pipeline.seed(&result, state, unified)

	for _, current := range goldenPath(pipeline.engines, pipeline.passiveOnly) {
		if err := ctx.Err(); err != nil {
			return pipeline.finishWithoutStore(ctx, result, unified, previous), err
		}

		var inputs []string
		if current.skipReason == "" {
			inputs = current.inputs(state)
		}
		if current.active {
			// The gate. Everything an active stage is about to touch is
			// checked against the scope here, whatever route it took to get
			// into the input set: a value that arrived through a service, a
			// URL or a redirect is still a packet aimed at somebody.
			inputs = pipeline.inScopeOnly(&result, state, current.name, inputs)
		}

		output, report := pipeline.runStage(ctx, current, inputs)
		mergeOutput(unified, report.Engine, output)
		result.Stages = append(result.Stages, report)
		if report.Status == StageStatusOK {
			current.absorb(pipeline, &result, state, output)
		}
	}

	if err := ctx.Err(); err != nil {
		return pipeline.finishWithoutStore(ctx, result, unified, previous), err
	}

	return pipeline.finish(ctx, result, unified, previous)
}

// seed turns the accepted targets into the initial engine inputs and into the
// first asset inventory entries. CIDR and ASN targets are scan scopes rather
// than assets, so they seed the scope set only.
func (pipeline *Pipeline) seed(result *Result, state *runState, unified *graph.Graph) {
	for _, accepted := range result.Targets.Accepted {
		switch accepted.Kind {
		case target.KindDomain, target.KindSubdomain:
			state.requestedHostnames.add(accepted.Value)
			if state.hostnames.add(accepted.Value) {
				unified.AddAsset(SourceTarget, graph.Asset{Value: accepted.Value})
			}
		case target.KindIP:
			if state.scopes.add(accepted.Value) {
				unified.AddAsset(SourceTarget, graph.Asset{Value: accepted.Value})
			}
		case target.KindCIDR, target.KindASN:
			state.scopes.add(accepted.Value)
		}
	}
}

// admit validates an engine-discovered value and checks it against the
// exclusion list before it may become input for a downstream engine. It is
// fail-closed: an unparsable value is never scanned further.
func (pipeline *Pipeline) admit(result *Result, state *runState, value string) (string, bool) {
	parsed, err := target.ParseTarget(value)
	if err != nil {
		if _, seen := state.invalid[value]; !seen {
			state.invalid[value] = struct{}{}
			result.Targets.InvalidDiscovered = append(
				result.Targets.InvalidDiscovered,
				target.InvalidTarget{Raw: value, Err: err},
			)
		}

		return "", false
	}

	if decision := pipeline.scope.AllowsTarget(parsed); !decision.InScope {
		// Found, recorded, and never handed to an engine. Discovery spreads
		// past the boundary by design; probing must not follow it.
		pipeline.recordOutOfScope(result, parsed.Value, decision.Reason, "discovery")

		return "", false
	}

	blocked, reason := pipeline.exclusions.Match(parsed)
	if blocked {
		if _, seen := state.excluded[parsed.Value]; !seen {
			state.excluded[parsed.Value] = struct{}{}
			result.Targets.ExcludedDiscovered = append(
				result.Targets.ExcludedDiscovered,
				target.ExcludedTarget{Target: parsed, Reason: reason},
			)
		}

		return "", false
	}

	return parsed.Value, true
}

// runStage executes one engine through the runner and reports the outcome.
func (pipeline *Pipeline) runStage(
	ctx context.Context,
	current stage,
	inputs []string,
) (discovery.Output, StageReport) {
	report := StageReport{Stage: current.name, Inputs: len(inputs)}
	if current.skipReason != "" {
		report.Status = StageStatusSkippedNotConfigured
		report.Reason = current.skipReason

		return discovery.Output{}, report
	}
	if current.engine == nil {
		report.Status = StageStatusSkippedNotConfigured
		report.Reason = "no engine is configured for this stage"

		return discovery.Output{}, report
	}

	report.Engine = current.engine.Name()
	report.Binary = current.engine.BinaryName()
	if len(inputs) == 0 {
		report.Status = StageStatusSkippedNoInput
		report.Reason = "no input was produced by the preceding stages"

		return discovery.Output{}, report
	}

	summary, err := pipeline.runner.Run(
		ctx,
		inputs,
		[]discovery.Engine{current.engine},
		pipeline.configs,
	)
	if len(summary.Engines) == 0 {
		report.Status = StageStatusError
		report.Reason = "runner returned no engine report"
		if err != nil {
			report.Reason = err.Error()
		}

		return discovery.Output{}, report
	}

	engineReport := summary.Engines[0]
	report.Status = stageStatusFrom(engineReport.Status)
	report.Reason = engineReport.Reason
	report.Duration = engineReport.Duration
	if report.Status != StageStatusOK {
		return discovery.Output{}, report
	}

	report.Assets = len(summary.Output.Assets)
	report.Services = len(summary.Output.Services)
	report.Findings = len(summary.Output.Findings)
	report.Relationships = len(summary.Output.Relationships)

	return summary.Output, report
}

// finish completes the result and writes it through the store.
//
// A store failure does not discard the scan: the result is returned so the
// operator still sees what was found, with the error alongside it.
func (pipeline *Pipeline) finish(
	ctx context.Context,
	result Result,
	unified *graph.Graph,
	previous history,
) (Result, error) {
	finished := pipeline.finishWithoutStore(ctx, result, unified, previous)
	if err := pipeline.persist(ctx, &finished); err != nil {
		return finished, err
	}

	return finished, nil
}

// finishWithoutStore derives the structural edges and reads the merged graph
// into the result. Deriving here rather than per stage keeps the edges
// consistent with everything the scan actually collected, including a partial
// one. A canceled scan takes this path: a half-finished scan is not written.
func (pipeline *Pipeline) finishWithoutStore(
	ctx context.Context,
	result Result,
	unified *graph.Graph,
	previous history,
) Result {
	// Everything discovered is classified against the boundary, not only what
	// a stage was about to probe. An address that turned up in a resolution
	// chain and was never queued for anything is still a neighbour the
	// operator has no authorisation for, and the report is where they see
	// that the boundary held.
	pipeline.recordOutOfScopeInventory(&result, unified)

	// Version matching runs on what the probes observed, after every engine
	// and before the graph is read: its findings are findings like any other,
	// so they dedupe, rank, persist and carry a lifecycle the same way.
	pipeline.matchVersions(&result, unified)

	unified.Derive()
	result.Assets = unified.AssetRecords()
	result.Services = unified.ServiceRecords()
	result.Relationships = unified.RelationshipRecords()
	result.Graph = unified.Stats()

	requested := make([]string, 0, len(result.Targets.Accepted))
	for _, accepted := range result.Targets.Accepted {
		requested = append(requested, accepted.Value)
	}
	exposures, diagnostics := splitInformational(unified.FindingRecords())
	result.Diagnostics = diagnostics

	scored := pipeline.ranker.Rank(prioritize.Input{
		Findings:        exposures,
		Services:        result.Services,
		RequestedAssets: requested,
		// Verification evidence comes from whoever did the verifying, read
		// back through the store. A scan finds exposures; it does not try
		// them.
		Verifications: previous.verifications,
	})

	// The lifecycle is computed against the scan's own start time, so a
	// rerun of the same fixtures produces identical timestamps.
	changes := lifecycle.Diff(previous.baseline, lifecycleRecords(scored), result.StartedAt)
	result.Findings = make([]ScannedFinding, 0, len(scored))
	for index, finding := range scored {
		result.Findings = append(result.Findings, ScannedFinding{
			Record:      finding.Record,
			Risk:        finding.Risk,
			Explanation: finding.Explanation,
			Lifecycle:   changes.Current[index],
		})
	}
	result.Fixed = changes.Fixed
	result.Changes = changes.Summary
	result.RankingNotes = pipeline.feeds.Notes()
	pipeline.applyTriage(ctx, &result)
	result.FinishedAt = pipeline.now()
	result.Duration = result.FinishedAt.Sub(result.StartedAt)

	return result
}

// Stage input selection. Each function reads only the sets its engine can act
// on, so a missing upstream engine degrades that stage instead of the scan.

func subfinderInputs(state *runState) []string {
	return state.hostnames.values()
}

// dnsenumInputs enumerates the zones the operator asked for, not everything
// discovered: a zone transfer against a host that merely turned up in a
// resolution chain is scanning somebody else's domain.
func dnsenumInputs(state *runState) []string {
	return state.requestedHostnames.values()
}

func dnsxInputs(state *runState) []string {
	return state.hostnames.values()
}

// naabuInputs deliberately omits DNS-resolved addresses: those hosts are
// already reached through the hostname that resolved to them, and scanning
// both would double the traffic sent to one host.
func naabuInputs(state *runState) []string {
	return union(state.hostnames.values(), state.scopes.values())
}

func httpxInputs(state *runState) []string {
	return union(state.hostnames.values(), state.liveHosts.values(), state.ipScopes())
}

// nucleiInputs prefers the concrete URLs confirmed by the web probe and falls
// back to bare hosts when the probe produced none, for example when httpx is
// unavailable.
func nucleiInputs(state *runState) []string {
	if urls := state.urls.values(); len(urls) > 0 {
		return urls
	}

	return union(state.hostnames.values(), state.liveHosts.values(), state.ipScopes())
}

// ipScopes returns the seed scopes that are single addresses. CIDR and ASN
// scopes are expanded by the port scanner, not by the web probe.
func (state *runState) ipScopes() []string {
	addresses := make([]string, 0, len(state.scopes.ordered))
	for _, value := range state.scopes.ordered {
		if _, err := netip.ParseAddr(value); err == nil {
			addresses = append(addresses, value)
		}
	}

	return addresses
}

// Stage output absorption: engine output becomes input for a later stage only
// after passing the authorization gate.

func absorbSubfinder(pipeline *Pipeline, result *Result, state *runState, output discovery.Output) {
	for _, asset := range output.Assets {
		if value, ok := pipeline.admit(result, state, asset.Value); ok {
			state.hostnames.add(value)
		}
	}
}

// absorbDNSEnum feeds discovered names back into the scan. A shadow subdomain
// that is found and then not scanned is a shadow subdomain nobody looked at.
func absorbDNSEnum(pipeline *Pipeline, result *Result, state *runState, output discovery.Output) {
	for _, asset := range output.Assets {
		if value, ok := pipeline.admit(result, state, asset.Value); ok {
			state.hostnames.add(value)
		}
	}
}

func absorbDNSX(*Pipeline, *Result, *runState, discovery.Output) {
	// Resolved addresses enrich the graph but are not rescanned: the hostname
	// that resolved to them already carries them into the later stages.
}

func absorbNaabu(pipeline *Pipeline, result *Result, state *runState, output discovery.Output) {
	for _, service := range output.Services {
		if value, ok := pipeline.admit(result, state, service.AssetValue); ok {
			state.liveHosts.add(value)
		}
	}
}

func absorbHTTPX(pipeline *Pipeline, result *Result, state *runState, output discovery.Output) {
	for _, service := range output.Services {
		if service.HTTP == nil || service.HTTP.URL == "" {
			continue
		}
		if _, ok := pipeline.admit(result, state, service.AssetValue); !ok {
			continue
		}

		state.urls.add(service.HTTP.URL)
	}
}

func absorbNuclei(*Pipeline, *Result, *runState, discovery.Output) {
	// Exposure detection is the last stage; nothing consumes its output.
}

// lifecycleRecords projects ranked findings onto the identity and display
// detail the lifecycle needs, so a fixed exposure stays describable after it
// has vanished from the scan.
func lifecycleRecords(scored []prioritize.ScoredFinding) []lifecycle.Record {
	records := make([]lifecycle.Record, 0, len(scored))
	for _, finding := range scored {
		records = append(records, lifecycle.Record{
			DedupKey:   finding.Record.DedupKey,
			AssetValue: finding.Record.Finding.AssetValue,
			Kind:       string(finding.Record.Finding.Kind),
			Title:      finding.Record.Finding.Title,
			Severity:   finding.Record.Finding.Severity,
			Template:   finding.Record.Finding.Template,
			CVE:        finding.Record.Finding.CVE,
			Port:       finding.Record.Finding.Port,
			Tier:       finding.Risk.Tier.String(),
			Score:      finding.Risk.Score,
		})
	}

	return records
}

// mergeOutput folds one stage's output into the unified graph, attributing
// every record to the engine that produced it so the merge can report which
// engines saw the same asset, service or exposure.
// matchVersions turns the services' own fingerprints into known
// vulnerabilities.
//
// Reported as a stage even though no binary runs: an operator comparing two
// scans needs to see whether this ran and against how many services, and a
// step that silently contributes findings is a step nobody can audit.
func (pipeline *Pipeline) matchVersions(result *Result, unified *graph.Graph) {
	if pipeline.matcher == nil {
		return
	}

	started := pipeline.now()
	services := unified.ServiceRecords()
	findings := pipeline.matcher.Findings(services)

	for _, finding := range findings {
		unified.AddFinding(cvematch.SourceEngine, finding)
	}

	fingerprinted := 0
	for _, record := range services {
		if len(cvematch.FingerprintsOf(record.Service)) > 0 {
			fingerprinted++
		}
	}

	report := StageReport{
		Stage:    StageVersionMatch,
		Engine:   cvematch.SourceEngine,
		Status:   StageStatusOK,
		Inputs:   fingerprinted,
		Findings: len(findings),
		Duration: pipeline.now().Sub(started),
		Reason: fmt.Sprintf("%d rules from %s",
			pipeline.matcher.Rules(), pipeline.matcher.Source()),
	}
	if fingerprinted == 0 {
		// Nothing announced a version, so nothing could be concluded. That is
		// not the same as a clean result.
		report.Status = StageStatusSkippedNoInput
		report.Reason = "no service announced a product version"
	}

	result.Stages = append(result.Stages, report)
}

// inScopeOnly is the gate every active stage passes through.
//
// Discovery is allowed to find anything; probing is not allowed to touch
// anything. Whatever an active stage was about to be handed is checked here
// against the scope, and what fails is recorded as discovered, out of scope
// and not scanned — visible in the inventory, never in a packet.
//
// Every current path into an input set is already filtered by admit when the
// value is discovered, so this gate changes no outcome today. It remains so a
// future stage or absorb function that forgets the first gate still cannot
// reach a target.
func (pipeline *Pipeline) inScopeOnly(
	result *Result,
	state *runState,
	stageName string,
	inputs []string,
) []string {
	allowed := make([]string, 0, len(inputs))
	for _, value := range inputs {
		decision := pipeline.scope.Allows(value)
		if decision.InScope {
			allowed = append(allowed, value)

			continue
		}
		pipeline.recordOutOfScope(result, value, decision.Reason, stageName)
	}

	return allowed
}

// recordOutOfScopeInventory classifies everything discovery found.
//
// The per-stage gate records what it withheld; this records the rest, so the
// answer to "what did this scan find that it had no authorisation for" is
// complete rather than a list of near misses.
func (pipeline *Pipeline) recordOutOfScopeInventory(result *Result, unified *graph.Graph) {
	for _, record := range unified.AssetRecords() {
		value := record.Asset.Value
		decision := pipeline.scope.Allows(value)
		if decision.InScope {
			continue
		}
		pipeline.recordOutOfScope(result, value, decision.Reason, "")
	}
}

// recordOutOfScope reports an asset that was found and will not be touched.
//
// Once per value: a host that three stages would have probed is one thing an
// operator needs to know about, not three.
func (pipeline *Pipeline) recordOutOfScope(result *Result, value, reason, stageName string) {
	for _, existing := range result.OutOfScope {
		if existing.Value == value {
			return
		}
	}
	withheld := stageName
	if withheld == "" {
		withheld = "never queued for a probe"
	}
	result.OutOfScope = append(result.OutOfScope, OutOfScopeAsset{
		Value:        value,
		Reason:       reason,
		WithheldFrom: withheld,
	})
}

// splitInformational separates observations from exposures.
//
// An informational match reports what something is — a technology, a header
// that is absent, a version past its support date. It is not a thing to fix,
// and filing it as one is how a findings list becomes a pile nobody works
// through. Findings are what an operator is asked to act on; everything else
// is reported as a diagnostic and stops there: no rank, no store, no
// lifecycle.
func splitInformational(records []graph.FindingRecord) ([]graph.FindingRecord, []graph.FindingRecord) {
	exposures := make([]graph.FindingRecord, 0, len(records))
	diagnostics := make([]graph.FindingRecord, 0)

	for _, record := range records {
		if isInformational(record.Finding) {
			diagnostics = append(diagnostics, record)

			continue
		}
		exposures = append(exposures, record)
	}

	return exposures, diagnostics
}

// isInformational reports whether a match is an observation rather than an
// exposure. Either the engine filed it as informational, or it rated it that
// way; both mean the same thing to a reader.
func isInformational(finding graph.Finding) bool {
	return finding.Kind == graph.FindingKindInfo ||
		strings.EqualFold(strings.TrimSpace(finding.Severity), "info") ||
		strings.EqualFold(strings.TrimSpace(finding.Severity), "informational")
}

func mergeOutput(unified *graph.Graph, engine string, output discovery.Output) {
	source := engine
	if source == "" {
		source = SourceUnknownEngine
	}

	for _, asset := range output.Assets {
		unified.AddAsset(source, asset)
	}
	for _, service := range output.Services {
		unified.AddService(source, service)
	}
	for _, finding := range output.Findings {
		unified.AddFinding(source, finding)
	}
	for _, relationship := range output.Relationships {
		unified.AddRelationship(source, relationship)
	}
}
