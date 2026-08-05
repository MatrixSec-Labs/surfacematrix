// SPDX-License-Identifier: Apache-2.0

package serve_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scan"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scope"
	"github.com/MatrixSec-Labs/surfacematrix/internal/serve"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// fakeQueue is a runtime's job queue with the one rule that matters: the
// contract's transition table, so a claim behaves the way a real claim does.
type fakeQueue struct {
	mutex sync.Mutex
	jobs  map[string]*store.ScanJob
	order []string
	// patches records every lifecycle move, so a test can see the sequence
	// rather than just the end state.
	patches   []string
	listErr   error
	patchErrs map[string]error
}

func newQueue(targets ...string) *fakeQueue {
	queue := &fakeQueue{jobs: map[string]*store.ScanJob{}, patchErrs: map[string]error{}}
	for index, target := range targets {
		id := string(rune('a' + index))
		queue.jobs[id] = &store.ScanJob{
			ID:     id,
			Target: target,
			Status: store.ScanJobPending,
		}
		queue.order = append(queue.order, id)
	}

	return queue
}

func (queue *fakeQueue) ListScanJobs(
	_ context.Context,
	filter store.ScanJobFilter,
) (store.ScanJobPage, error) {
	if queue.listErr != nil {
		return store.ScanJobPage{}, queue.listErr
	}

	queue.mutex.Lock()
	defer queue.mutex.Unlock()

	page := store.ScanJobPage{}
	for _, id := range queue.order {
		job := queue.jobs[id]
		if filter.Status == "" || job.Status == filter.Status {
			page.Items = append(page.Items, *job)
		}
	}

	return page, nil
}

func (queue *fakeQueue) PatchScanJob(
	_ context.Context,
	id, status string,
	stats map[string]any,
) (store.ScanJob, error) {
	queue.mutex.Lock()
	defer queue.mutex.Unlock()

	if err, planned := queue.patchErrs[id+":"+status]; planned {
		return store.ScanJob{}, err
	}

	job, known := queue.jobs[id]
	if !known {
		return store.ScanJob{}, store.Errorf(store.CodeNotFound, "no job %q", id)
	}

	// The contract's table: pending may go anywhere, running may only
	// finish, and a finished job may not move. Claiming twice is therefore a
	// conflict, which is what makes it a claim.
	allowed := map[string]map[string]bool{
		store.ScanJobPending: {
			store.ScanJobRunning: true, store.ScanJobCompleted: true, store.ScanJobFailed: true,
		},
		store.ScanJobRunning: {store.ScanJobCompleted: true, store.ScanJobFailed: true},
	}
	if !allowed[job.Status][status] {
		return store.ScanJob{}, store.Errorf(store.CodeConflict,
			"invalid transition %s -> %s", job.Status, status)
	}

	job.Status = status
	if stats != nil {
		job.Stats = stats
	}
	queue.patches = append(queue.patches, id+":"+status)

	return *job, nil
}

func (queue *fakeQueue) status(id string) string {
	queue.mutex.Lock()
	defer queue.mutex.Unlock()

	return queue.jobs[id].Status
}

func (queue *fakeQueue) stats(id string) map[string]any {
	queue.mutex.Lock()
	defer queue.mutex.Unlock()

	return queue.jobs[id].Stats
}

// recordingScanner stands in for the pipeline where a test is about the
// worker rather than about scanning.
type recordingScanner struct {
	targets []string
	scopes  []*scope.Scope
	result  scan.Result
	err     error
}

func (scanner *recordingScanner) Scan(
	_ context.Context,
	target string,
	authorised *scope.Scope,
) (scan.Result, error) {
	scanner.targets = append(scanner.targets, target)
	scanner.scopes = append(scanner.scopes, authorised)

	return scanner.result, scanner.err
}

func newWorker(t *testing.T, options serve.Options) *serve.Worker {
	t.Helper()

	if options.Log == nil {
		options.Log = &bytes.Buffer{}
	}
	worker, err := serve.New(options)
	if err != nil {
		t.Fatalf("build worker: %v", err)
	}

	return worker
}

func assertRefusedWithoutClaim(
	t *testing.T,
	queue *fakeQueue,
	scanner *recordingScanner,
) {
	t.Helper()

	if len(scanner.targets) != 0 {
		t.Errorf("scanned %v despite refusing the job", scanner.targets)
	}
	if queue.status("a") != store.ScanJobFailed {
		t.Errorf("job status = %q, want failed", queue.status("a"))
	}
	for _, patch := range queue.patches {
		if strings.HasSuffix(patch, store.ScanJobRunning) {
			t.Errorf("the refused job was claimed: %v", queue.patches)
		}
	}
	if stats := queue.stats("a"); stats["error"] == nil {
		t.Errorf("stats = %v, want the refusal recorded", stats)
	}
}

// TestJobIsClaimedScannedAndCompleted is the loop the mode exists for.
func TestJobIsClaimedScannedAndCompleted(t *testing.T) {
	queue := newQueue("acme.test")
	scanner := &recordingScanner{}
	worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner})

	worked, err := worker.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("run once: %v", err)
	}
	if worked != 1 {
		t.Fatalf("jobs worked = %d, want 1", worked)
	}

	if len(scanner.targets) != 1 || scanner.targets[0] != "acme.test" {
		t.Errorf("scanned %v, want the job's target", scanner.targets)
	}
	// Claimed before scanning and completed after: a job that went straight
	// from pending to completed was never visibly being worked on, and one
	// left running was never finished.
	want := []string{"a:" + store.ScanJobRunning, "a:" + store.ScanJobCompleted}
	if strings.Join(queue.patches, ",") != strings.Join(want, ",") {
		t.Errorf("lifecycle = %v, want %v", queue.patches, want)
	}
}

// TestScanIsScopedToTheJobsTarget: a job is an instruction to send packets at
// somebody, and it authorises no more than the target it names.
func TestScanIsScopedToTheJobsTarget(t *testing.T) {
	queue := newQueue("acme.test")
	scanner := &recordingScanner{}
	log := &bytes.Buffer{}
	worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner, Log: log})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if len(scanner.scopes) != 1 {
		t.Fatalf("scopes = %d, want one per job", len(scanner.scopes))
	}

	authorised := scanner.scopes[0]
	for candidate, want := range map[string]bool{
		"acme.test":         true,
		"api.acme.test":     true,
		"partner.example":   false,
		"acme.test.evil.co": false,
	} {
		if got := authorised.Allows(candidate).InScope; got != want {
			t.Errorf("the job's scope Allows(%q) = %v, want %v", candidate, got, want)
		}
	}
	if !strings.Contains(log.String(), "scope derived from target") {
		t.Errorf("log = %q, want it to identify the derived scope", log.String())
	}
}

// TestScanUsesTheJobsOwnScope: the requester's boundary may be narrower than
// what its target alone would imply, and silently deriving would erase that
// restriction.
func TestScanUsesTheJobsOwnScope(t *testing.T) {
	queue := newQueue("acme.test")
	queue.jobs["a"].Scope = []string{"*.acme.test", "!admin.acme.test"}
	scanner := &recordingScanner{}
	log := &bytes.Buffer{}
	worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner, Log: log})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if len(scanner.scopes) != 1 {
		t.Fatalf("scopes = %d, want one per job", len(scanner.scopes))
	}

	authorised := scanner.scopes[0]
	for candidate, want := range map[string]bool{
		"api.acme.test":   true,
		"acme.test":       true,
		"admin.acme.test": false,
		"partner.example": false,
	} {
		if got := authorised.Allows(candidate).InScope; got != want {
			t.Errorf("the job's scope Allows(%q) = %v, want %v", candidate, got, want)
		}
	}
	if !strings.Contains(log.String(), "scope provided by job") {
		t.Errorf("log = %q, want it to identify the job-provided scope", log.String())
	}
}

// TestServerExclusionsNarrowTheJobsScope: a deployment's standing refusal
// must survive a wider programme scope without making every such job
// impossible to run on that deployment.
func TestServerExclusionsNarrowTheJobsScope(t *testing.T) {
	queue := newQueue("acme.test")
	queue.jobs["a"].Scope = []string{"*.acme.test"}
	scanner := &recordingScanner{}
	admissible, err := scope.Parse([]string{"*.acme.test", "!admin.acme.test"})
	if err != nil {
		t.Fatalf("parse scope: %v", err)
	}
	worker := newWorker(t, serve.Options{
		Queue: queue, Scanner: scanner, Admissible: admissible,
	})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if len(scanner.scopes) != 1 {
		t.Fatalf("scopes = %d, want the claimed job to run", len(scanner.scopes))
	}
	wantLifecycle := []string{"a:" + store.ScanJobRunning, "a:" + store.ScanJobCompleted}
	if strings.Join(queue.patches, ",") != strings.Join(wantLifecycle, ",") {
		t.Errorf("lifecycle = %v, want %v", queue.patches, wantLifecycle)
	}

	authorised := scanner.scopes[0]
	for candidate, want := range map[string]bool{
		"api.acme.test":   true,
		"admin.acme.test": false,
	} {
		if got := authorised.Allows(candidate).InScope; got != want {
			t.Errorf("effective scope Allows(%q) = %v, want %v", candidate, got, want)
		}
	}
}

// TestServerExclusionCoveringTheTargetIsRefused: narrowing must happen
// before the target check or a job can be claimed for a target this
// deployment has explicitly refused to touch.
func TestServerExclusionCoveringTheTargetIsRefused(t *testing.T) {
	queue := newQueue("api.acme.test")
	queue.jobs["a"].Scope = []string{"*.acme.test"}
	scanner := &recordingScanner{}
	admissible, err := scope.Parse([]string{"*.acme.test", "!api.acme.test"})
	if err != nil {
		t.Fatalf("parse scope: %v", err)
	}
	log := &bytes.Buffer{}
	worker := newWorker(t, serve.Options{
		Queue: queue, Scanner: scanner, Admissible: admissible, Log: log,
	})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	assertRefusedWithoutClaim(t, queue, scanner)
	if !strings.Contains(log.String(), "does not cover its own target") {
		t.Errorf("log = %q, want the narrowed-scope refusal explained", log.String())
	}
}

// TestJobOutsideTheServersScopeIsRefused: the server's own scope says what
// this deployment may be pointed at. A job naming anything else is failed,
// not run.
func TestJobOutsideTheServersScopeIsRefused(t *testing.T) {
	queue := newQueue("partner.example")
	scanner := &recordingScanner{}
	admissible, err := scope.Parse([]string{"*.acme.test"})
	if err != nil {
		t.Fatalf("parse scope: %v", err)
	}

	log := &bytes.Buffer{}
	worker := newWorker(t, serve.Options{
		Queue: queue, Scanner: scanner, Admissible: admissible, Log: log,
	})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}

	if len(scanner.targets) != 0 {
		t.Errorf("scanned %v despite the target being outside the server's scope",
			scanner.targets)
	}
	if queue.status("a") != store.ScanJobFailed {
		t.Errorf("job status = %q, want it failed rather than left waiting", queue.status("a"))
	}
	// Never claimed: a job this server was never going to run must not be
	// left looking like somebody's work in progress.
	for _, patch := range queue.patches {
		if strings.HasSuffix(patch, store.ScanJobRunning) {
			t.Errorf("the refused job was claimed: %v", queue.patches)
		}
	}
	if stats := queue.stats("a"); stats["error"] == nil {
		t.Errorf("stats = %v, want the refusal recorded where the requester sees it", stats)
	}
	if !strings.Contains(log.String(), "outside what this server is authorised") {
		t.Errorf("log = %q, want the refusal explained", log.String())
	}
}

// TestJobScopeOutsideTheServersScopeIsRefused: checking only the target would
// let a job grant itself a wider boundary after passing admission.
func TestJobScopeOutsideTheServersScopeIsRefused(t *testing.T) {
	queue := newQueue("acme.test")
	queue.jobs["a"].Scope = []string{"*.partner.example"}
	scanner := &recordingScanner{}
	admissible, err := scope.Parse([]string{"*.acme.test"})
	if err != nil {
		t.Fatalf("parse scope: %v", err)
	}

	log := &bytes.Buffer{}
	worker := newWorker(t, serve.Options{
		Queue: queue, Scanner: scanner, Admissible: admissible, Log: log,
	})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	assertRefusedWithoutClaim(t, queue, scanner)
	if !strings.Contains(log.String(), "*.partner.example") {
		t.Errorf("log = %q, want the offending scope entry named", log.String())
	}
}

func TestInvalidJobScopesAreRefused(t *testing.T) {
	testCases := []struct {
		name      string
		target    string
		entries   []string
		wantInLog string
	}{
		{
			name:      "scope does not cover its own target",
			target:    "acme.test",
			entries:   []string{"*.other.example"},
			wantInLog: "does not cover its own target",
		},
		{
			name:      "scope has an unparsable entry",
			target:    "acme.test",
			entries:   []string{"not a scope entry"},
			wantInLog: "cannot be parsed",
		},
		{
			name:      "scope only excludes",
			target:    "acme.test",
			entries:   []string{"!x.acme.test"},
			wantInLog: "authorises nothing",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			queue := newQueue(testCase.target)
			queue.jobs["a"].Scope = testCase.entries
			scanner := &recordingScanner{}
			log := &bytes.Buffer{}
			worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner, Log: log})

			if _, err := worker.RunOnce(context.Background()); err != nil {
				t.Fatalf("run once: %v", err)
			}
			assertRefusedWithoutClaim(t, queue, scanner)
			if !strings.Contains(log.String(), testCase.wantInLog) {
				t.Errorf("log = %q, want it to contain %q", log.String(), testCase.wantInLog)
			}
		})
	}
}

// TestUnscannableTargetFailsTheJob: a job nobody can act on is finished as
// failed rather than retried forever.
func TestUnscannableTargetFailsTheJob(t *testing.T) {
	queue := newQueue("not a target")
	scanner := &recordingScanner{}
	worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if len(scanner.targets) != 0 {
		t.Errorf("scanned %v, want nothing", scanner.targets)
	}
	if queue.status("a") != store.ScanJobFailed {
		t.Errorf("job status = %q, want failed", queue.status("a"))
	}
}

// TestClaimConflictIsSomebodyElsesJob: two servers sharing a queue is the
// point of claiming through the lifecycle, and losing the race is not an
// error.
func TestClaimConflictIsSomebodyElsesJob(t *testing.T) {
	queue := newQueue("acme.test")
	queue.patchErrs["a:"+store.ScanJobRunning] = store.Errorf(
		store.CodeConflict, "invalid transition running -> running")

	scanner := &recordingScanner{}
	log := &bytes.Buffer{}
	worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner, Log: log})

	worked, err := worker.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("run once: %v", err)
	}
	if worked != 0 {
		t.Errorf("jobs worked = %d, want none: the job was somebody else's", worked)
	}
	if len(scanner.targets) != 0 {
		t.Errorf("scanned %v after losing the claim", scanner.targets)
	}
	if !strings.Contains(log.String(), "claimed by another worker") {
		t.Errorf("log = %q, want the conflict read as a lost race", log.String())
	}
}

// TestFailedScanIsReportedWithItsStats: a scan that broke halfway still found
// things, and the requester needs to know both.
func TestFailedScanIsReportedWithItsStats(t *testing.T) {
	queue := newQueue("acme.test")
	scanner := &recordingScanner{err: errors.New("no discovery engine ran")}
	worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}

	if queue.status("a") != store.ScanJobFailed {
		t.Errorf("job status = %q, want failed", queue.status("a"))
	}
	stats := queue.stats("a")
	if stats["error"] == nil {
		t.Errorf("stats = %v, want the failure recorded", stats)
	}
	if _, counted := stats["findings"]; !counted {
		t.Errorf("stats = %v, want the counters kept even on failure", stats)
	}
}

// TestStatsDescribeTheScan gives a requester the numbers without making them
// re-read the whole result.
func TestStatsDescribeTheScan(t *testing.T) {
	queue := newQueue("acme.test")
	scanner := &recordingScanner{result: scan.Result{
		Assets: []graph.AssetRecord{
			{Asset: graph.Asset{Value: "acme.test"}},
			{Asset: graph.Asset{Value: "api.acme.test"}},
		},
		OutOfScope: []scan.OutOfScopeAsset{{Value: "partner.example", Reason: "not covered"}},
	}}
	worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}

	stats := queue.stats("a")
	if stats["assets"] != 2 {
		t.Errorf("assets = %v, want 2", stats["assets"])
	}
	if stats["out_of_scope"] != 1 {
		t.Errorf("out_of_scope = %v, want 1: the requester should see the boundary held",
			stats["out_of_scope"])
	}
}

// TestRunStopsWhenTheContextIsCanceled keeps a shutdown from hanging on the
// idle wait.
func TestRunStopsWhenTheContextIsCanceled(t *testing.T) {
	queue := newQueue()
	worker := newWorker(t, serve.Options{
		Queue:    queue,
		Scanner:  &recordingScanner{},
		Interval: time.Hour,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- worker.Run(ctx) }()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run() = %v, want a clean stop", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the context was canceled")
	}
}

func TestWorkerNeedsAQueueAndAScanner(t *testing.T) {
	if _, err := serve.New(serve.Options{Scanner: &recordingScanner{}}); err == nil {
		t.Error("a worker was built with no queue")
	}
	if _, err := serve.New(serve.Options{Queue: newQueue()}); err == nil {
		t.Error("a worker was built with no scanner")
	}
}

// spreadingRunner is discovery finding a name that belongs to somebody else,
// which is the normal case rather than an unusual one.
type spreadingRunner struct {
	inputs map[string][]string
}

func (runner *spreadingRunner) Run(
	_ context.Context,
	targets []string,
	engines []discovery.Engine,
	_ map[string]discovery.EngineConfig,
) (discovery.RunSummary, error) {
	summary := discovery.RunSummary{}
	for _, engine := range engines {
		if engine == nil {
			continue
		}
		name := engine.Name()
		runner.inputs[name] = append(runner.inputs[name], targets...)

		report := discovery.EngineReport{
			Name:   name,
			Binary: engine.BinaryName(),
			Status: discovery.EngineStatusOK,
		}
		if name == "subfinder" {
			summary.Output.Assets = append(summary.Output.Assets,
				graph.Asset{Value: "api.acme.test"},
				graph.Asset{Value: "admin.acme.test"},
				graph.Asset{Value: "api.partner.example"},
			)
		}
		summary.Engines = append(summary.Engines, report)
	}

	return summary, nil
}

type fakeEngine struct{ name string }

func (engine fakeEngine) Name() string       { return engine.name }
func (engine fakeEngine) BinaryName() string { return engine.name }
func (engine fakeEngine) Run(
	context.Context, []string, discovery.EngineConfig,
) (discovery.EngineResult, error) {
	return discovery.EngineResult{}, nil
}

// pipelineScanner is the real pipeline behind the worker's interface, so the
// assertion below is about the product rather than about a stand-in.
type pipelineScanner struct {
	runner *spreadingRunner
}

func (scanner *pipelineScanner) Scan(
	ctx context.Context,
	target string,
	authorised *scope.Scope,
) (scan.Result, error) {
	pipeline := scan.New(scan.Options{
		Engines: scan.EngineSet{
			Subfinder: fakeEngine{name: "subfinder"},
			DNSEnum:   fakeEngine{name: "dnsenum"},
			DNSX:      fakeEngine{name: "dnsx"},
			Naabu:     fakeEngine{name: "naabu"},
			HTTPX:     fakeEngine{name: "httpx"},
			Nuclei:    fakeEngine{name: "nuclei"},
		},
		Runner: scanner.runner,
		Scope:  authorised,
	})

	return pipeline.Run(ctx, []string{target})
}

// TestOutOfScopeAssetsAreNeverProbedInServeMode is the same security gate the
// command line has, asserted through the path a served job takes.
//
// A job arriving over an API is still an instruction to send packets at
// somebody. If this fails, the server scanned a host nobody authorised it to
// touch.
func TestOutOfScopeAssetsAreNeverProbedInServeMode(t *testing.T) {
	queue := newQueue("acme.test")
	queue.jobs["a"].Scope = []string{"*.acme.test", "!admin.acme.test"}
	runner := &spreadingRunner{inputs: map[string][]string{}}
	worker := newWorker(t, serve.Options{
		Queue:   queue,
		Scanner: &pipelineScanner{runner: runner},
	})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if queue.status("a") != store.ScanJobCompleted {
		t.Fatalf("job status = %q, want completed", queue.status("a"))
	}

	authorised, err := scope.Parse(queue.jobs["a"].Scope)
	if err != nil {
		t.Fatalf("parse scope: %v", err)
	}

	// Every input every active stage received has to be covered by the
	// scope. Listing forbidden values would only catch the ones this test
	// thought of.
	for _, engine := range []string{"naabu", "httpx", "nuclei"} {
		for _, input := range runner.inputs[engine] {
			if decision := authorised.Allows(input); !decision.InScope {
				t.Errorf("%s was handed %q in serve mode: %s", engine, input, decision.Reason)
			}
		}
	}

	// Both the excluded host and the neighbour are still reported, because
	// the boundary is on probing rather than on knowing.
	outOfScope, ok := queue.stats("a")["out_of_scope"].(int)
	if !ok || outOfScope < 2 {
		t.Errorf("out_of_scope = %v, want the exclusion and neighbour reported",
			queue.stats("a")["out_of_scope"])
	}
}
