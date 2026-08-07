// SPDX-License-Identifier: Apache-2.0

package serve_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/lifecycle"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize"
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
	creates   []store.ScanJobCreate
	listErr   error
	createErr error
	patchErrs map[string]error
	now       func() time.Time
}

func newQueue(targets ...string) *fakeQueue {
	queue := &fakeQueue{
		jobs:      map[string]*store.ScanJob{},
		patchErrs: map[string]error{},
		now:       time.Now,
	}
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

func (queue *fakeQueue) CreateScanJob(
	_ context.Context,
	create store.ScanJobCreate,
) (store.ScanJob, error) {
	queue.mutex.Lock()
	defer queue.mutex.Unlock()

	if queue.createErr != nil {
		return store.ScanJob{}, queue.createErr
	}

	id := fmt.Sprintf("created-%d", len(queue.creates)+1)
	job := &store.ScanJob{
		ID:        id,
		Target:    create.Target,
		Engines:   append([]string(nil), create.Engines...),
		Schedule:  create.Schedule,
		Scope:     append([]string(nil), create.Scope...),
		Status:    store.ScanJobPending,
		CreatedAt: queue.now(),
	}
	queue.jobs[id] = job
	queue.order = append(queue.order, id)
	queue.creates = append(queue.creates, create)

	return *job, nil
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
	now := queue.now()
	if status == store.ScanJobRunning {
		job.StartedAt = &now
		job.ClaimedAt = &now
	}
	if status == store.ScanJobCompleted || status == store.ScanJobFailed {
		job.FinishedAt = &now
	}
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
	started := time.Date(2026, time.July, 11, 12, 0, 0, 0, time.UTC)
	queue := newQueue("acme.test")
	scanner := &recordingScanner{result: scan.Result{
		Assets: []graph.AssetRecord{
			{Asset: graph.Asset{Value: "acme.test"}},
			{Asset: graph.Asset{Value: "api.acme.test"}},
		},
		Findings: []scan.ScannedFinding{
			{Risk: prioritize.RiskScore{Tier: prioritize.TierP1}},
			{Risk: prioritize.RiskScore{Tier: prioritize.TierP2}},
			{Risk: prioritize.RiskScore{Tier: prioritize.TierP2}},
		},
		OutOfScope: []scan.OutOfScopeAsset{{Value: "partner.example", Reason: "not covered"}},
		Changes: lifecycle.Summary{
			New: 2, Changed: 3, Fixed: 2, Regression: 1, Unchanged: 4,
		},
		Fixed: []lifecycle.Entry{
			{FirstSeen: started.Add(-10 * 24 * time.Hour), FixedAt: started},
			{FirstSeen: started.Add(-9 * 24 * time.Hour), FixedAt: started},
			// Remembered fixed entries remain in Result.Fixed but must not
			// distort the age of exposures resolved by this run.
			{FirstSeen: started.Add(-100 * 24 * time.Hour), FixedAt: started.Add(-24 * time.Hour)},
		},
		StartedAt: started,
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
	byTier, ok := stats["findings_by_tier"].(map[string]int)
	if !ok || byTier["P1"] != 1 || byTier["P2"] != 2 {
		t.Errorf("findings_by_tier = %v, want P1=1 and P2=2", stats["findings_by_tier"])
	}
	for name, want := range map[string]int{
		"new": 2, "changed": 3, "resolved": 2, "regression": 1, "unchanged": 4,
	} {
		if stats[name] != want {
			t.Errorf("%s = %v, want %d", name, stats[name], want)
		}
	}
	if stats["resolved_age_days_mean"] != 9.5 {
		t.Errorf("resolved_age_days_mean = %v, want 9.5", stats["resolved_age_days_mean"])
	}
}

func TestStatsOmitResolvedAgeWhenNothingWasResolved(t *testing.T) {
	queue := newQueue("acme.test")
	worker := newWorker(t, serve.Options{
		Queue: queue,
		Scanner: &recordingScanner{result: scan.Result{
			Changes: lifecycle.Summary{Unchanged: 1},
		}},
	})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if _, present := queue.stats("a")["resolved_age_days_mean"]; present {
		t.Errorf("stats = %v, want resolved age omitted", queue.stats("a"))
	}
}

func TestRecurringJobsAcceptOnlyOwnedScheduleForms(t *testing.T) {
	testCases := []struct {
		name     string
		schedule string
		failure  error
		status   string
	}{
		{name: "Go duration after completion", schedule: "24h", status: store.ScanJobCompleted},
		{
			name: "at every after failure", schedule: "@every 30m",
			failure: errors.New("engine stopped"), status: store.ScanJobFailed,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			now := time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC)
			queue := newQueue("acme.test")
			queue.now = func() time.Time { return now }
			queue.jobs["a"].Engines = []string{"nuclei"}
			queue.jobs["a"].Scope = []string{"*.acme.test", "!admin.acme.test"}
			queue.jobs["a"].Schedule = &testCase.schedule
			scanner := &recordingScanner{err: testCase.failure}
			worker := newWorker(t, serve.Options{
				Queue: queue, Scanner: scanner, Now: func() time.Time { return now },
			})

			worked, err := worker.RunOnce(context.Background())
			if err != nil {
				t.Fatalf("run once: %v", err)
			}
			if worked != 1 || queue.status("a") != testCase.status {
				t.Fatalf("worked/status = %d/%s, want 1/%s",
					worked, queue.status("a"), testCase.status)
			}
			if len(queue.creates) != 1 {
				t.Fatalf("created jobs = %d, want one", len(queue.creates))
			}
			created := queue.creates[0]
			if created.Target != "acme.test" || strings.Join(created.Engines, ",") != "nuclei" ||
				created.Schedule == nil || *created.Schedule != testCase.schedule ||
				strings.Join(created.Scope, ",") != "*.acme.test,!admin.acme.test" {
				t.Errorf("created job = %+v, want the source request copied", created)
			}
		})
	}
}

func TestInvalidSchedulesAreLoggedAndScannedNormally(t *testing.T) {
	for _, schedule := range []string{"0 * * * *", "@daily", "59s", "@every 30s", "@every  24h"} {
		t.Run(schedule, func(t *testing.T) {
			queue := newQueue("acme.test")
			queue.jobs["a"].Schedule = &schedule
			log := &bytes.Buffer{}
			scanner := &recordingScanner{}
			worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner, Log: log})

			worked, err := worker.RunOnce(context.Background())
			if err != nil {
				t.Fatalf("run once: %v", err)
			}
			if worked != 1 || len(scanner.targets) != 1 {
				t.Errorf("worked/scans = %d/%d, want 1/1", worked, len(scanner.targets))
			}
			if len(queue.creates) != 0 {
				t.Errorf("created jobs = %d, want no recurrence for an invalid schedule",
					len(queue.creates))
			}
			if count := strings.Count(log.String(), "schedule ignored"); count != 1 {
				t.Errorf("log = %q, want one ignored-schedule message", log.String())
			}
		})
	}
}

func TestScheduledJobIsLeftPendingUntilDue(t *testing.T) {
	testCases := []struct {
		name       string
		finishedAt time.Time
		wantWorked int
	}{
		{
			name:       "not due",
			finishedAt: time.Date(2026, time.August, 6, 11, 30, 0, 0, time.UTC),
		},
		{
			name:       "due at the interval",
			finishedAt: time.Date(2026, time.August, 6, 11, 0, 0, 0, time.UTC),
			wantWorked: 1,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			now := time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC)
			schedule := "1h"
			queue := newQueue("acme.test")
			queue.now = func() time.Time { return now }
			queue.jobs["a"].Schedule = &schedule
			queue.jobs["history"] = &store.ScanJob{
				ID: "history", Target: "acme.test", Schedule: &schedule,
				Status: store.ScanJobCompleted, FinishedAt: &testCase.finishedAt,
			}
			queue.order = append(queue.order, "history")
			scanner := &recordingScanner{}
			worker := newWorker(t, serve.Options{
				Queue: queue, Scanner: scanner, Now: func() time.Time { return now },
			})

			worked, err := worker.RunOnce(context.Background())
			if err != nil {
				t.Fatalf("run once: %v", err)
			}
			if worked != testCase.wantWorked {
				t.Errorf("worked = %d, want %d", worked, testCase.wantWorked)
			}
			if testCase.wantWorked == 0 {
				if queue.status("a") != store.ScanJobPending || len(queue.patches) != 0 {
					t.Errorf("pending job was touched: status %s, patches %v",
						queue.status("a"), queue.patches)
				}
			}
		})
	}
}

func TestRecurringJobDoesNotPileUpBehindExistingWork(t *testing.T) {
	now := time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC)
	schedule := "1h"
	queue := newQueue("acme.test", "acme.test")
	queue.now = func() time.Time { return now }
	queue.jobs["a"].Schedule = &schedule
	queue.jobs["b"].Schedule = &schedule
	scanner := &recordingScanner{}
	worker := newWorker(t, serve.Options{
		Queue: queue, Scanner: scanner, Now: func() time.Time { return now },
	})

	worked, err := worker.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("run once: %v", err)
	}
	if worked != 1 || len(scanner.targets) != 1 {
		t.Errorf("worked/scans = %d/%d, want one run", worked, len(scanner.targets))
	}
	if len(queue.creates) != 0 {
		t.Errorf("created jobs = %d, want the existing pending job to be the next run",
			len(queue.creates))
	}
	if queue.status("b") != store.ScanJobPending {
		t.Errorf("next job status = %s, want it left pending until due", queue.status("b"))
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
	runner      *spreadingRunner
	passiveOnly bool
}

func (scanner *pipelineScanner) Scan(
	ctx context.Context,
	target string,
	authorised *scope.Scope,
) (scan.Result, error) {
	pipeline := scan.New(scan.Options{
		PassiveOnly: scanner.passiveOnly,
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

// persistentFindingRunner drives one deterministic finding through the real
// pipeline, without binaries or network access.
type persistentFindingRunner struct {
	severity string
}

func (runner persistentFindingRunner) Run(
	_ context.Context,
	_ []string,
	engines []discovery.Engine,
	_ map[string]discovery.EngineConfig,
) (discovery.RunSummary, error) {
	severity := runner.severity
	if severity == "" {
		severity = "high"
	}
	engine := engines[0]
	output := discovery.Output{}
	switch engine.Name() {
	case "subfinder":
		output.Assets = []graph.Asset{{Value: "api.acme.test"}}
	case "naabu":
		output.Services = []graph.Service{{
			AssetValue: "api.acme.test", Protocol: "tcp", Port: 443,
		}}
	case "httpx":
		output.Services = []graph.Service{{
			AssetValue: "api.acme.test", Protocol: "tcp", Port: 443,
			HTTP: &graph.HTTPInfo{Scheme: "https", URL: "https://api.acme.test"},
		}}
	case "nuclei":
		output.Findings = []graph.Finding{{
			AssetValue: "api.acme.test", Kind: graph.FindingKindMisconfig,
			Template: "exposed-panel", Port: 443, Title: "Exposed admin panel",
			Severity: severity, SourceEngine: "nuclei",
		}}
	}

	return discovery.RunSummary{
		Output: output,
		Engines: []discovery.EngineReport{{
			Name: engine.Name(), Binary: engine.BinaryName(), Status: discovery.EngineStatusOK,
		}},
	}, nil
}

type persistentScanner struct {
	backend    *store.Memory
	clock      *scanClock
	firstAt    time.Time
	severities []string
	results    []scan.Result
}

type scanClock struct {
	at time.Time
}

func (clock *scanClock) now() time.Time {
	return clock.at
}

func (scanner *persistentScanner) Scan(
	ctx context.Context,
	target string,
	authorised *scope.Scope,
) (scan.Result, error) {
	scanner.clock.at = scanner.firstAt.Add(time.Duration(len(scanner.results)) * 24 * time.Hour)
	severity := "high"
	if len(scanner.results) < len(scanner.severities) {
		severity = scanner.severities[len(scanner.results)]
	}
	pipeline := scan.New(scan.Options{
		Engines: scan.EngineSet{
			Subfinder: fakeEngine{name: "subfinder"},
			DNSEnum:   fakeEngine{name: "dnsenum"},
			DNSX:      fakeEngine{name: "dnsx"},
			Naabu:     fakeEngine{name: "naabu"},
			HTTPX:     fakeEngine{name: "httpx"},
			Nuclei:    fakeEngine{name: "nuclei"},
		},
		Runner: persistentFindingRunner{severity: severity},
		Scope:  authorised,
		Store:  scanner.backend,
		Now:    scanner.clock.now,
	})

	result, err := pipeline.Run(ctx, []string{target})
	scanner.results = append(scanner.results, result)

	return result, err
}

func TestCompletedJobStatsCarryLifecycleChanges(t *testing.T) {
	firstAt := time.Date(2026, time.August, 6, 9, 0, 0, 0, time.UTC)
	clock := &scanClock{at: firstAt}
	backend := store.NewMemory(store.MemoryConfig{Now: clock.now})
	scanner := &persistentScanner{
		backend: backend, clock: clock, firstAt: firstAt,
		severities: []string{"low", "critical"},
	}
	queue := newQueue("acme.test", "acme.test")
	worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner})

	worked, err := worker.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("run jobs: %v", err)
	}
	if worked != 2 || queue.status("b") != store.ScanJobCompleted {
		t.Fatalf("worked/status = %d/%s, want 2/completed", worked, queue.status("b"))
	}

	stats := queue.stats("b")
	for name, want := range map[string]int{"new": 0, "changed": 1, "resolved": 0} {
		if stats[name] != want {
			t.Errorf("%s = %v, want %d; stats = %v", name, stats[name], want, stats)
		}
	}
}

// TestStaleLeaseReclaimRerunsSafely simulates a worker persisting a complete
// scan and then losing its terminal PATCH. Once the runtime expires the lease
// and offers the job again, work starts from the beginning and store upserts
// keep the result idempotent; there is deliberately no mid-scan resume.
func TestStaleLeaseReclaimRerunsSafely(t *testing.T) {
	firstAt := time.Date(2026, time.August, 6, 9, 0, 0, 0, time.UTC)
	clock := &scanClock{at: firstAt}
	backend := store.NewMemory(store.MemoryConfig{Now: clock.now})
	scanner := &persistentScanner{backend: backend, clock: clock, firstAt: firstAt}
	queue := newQueue("acme.test")
	queue.patchErrs["a:"+store.ScanJobCompleted] = errors.New("terminal PATCH lost")
	worker := newWorker(t, serve.Options{Queue: queue, Scanner: scanner})

	worked, err := worker.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if worked != 1 || queue.status("a") != store.ScanJobRunning {
		t.Fatalf("first worked/status = %d/%s, want 1/running", worked, queue.status("a"))
	}

	// The runtime's stale-lease recovery makes the same job claimable again.
	queue.mutex.Lock()
	queue.jobs["a"].Status = store.ScanJobPending
	delete(queue.patchErrs, "a:"+store.ScanJobCompleted)
	queue.mutex.Unlock()

	worked, err = worker.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("reclaimed run: %v", err)
	}
	if worked != 1 || queue.status("a") != store.ScanJobCompleted {
		t.Fatalf("second worked/status = %d/%s, want 1/completed", worked, queue.status("a"))
	}
	if len(scanner.results) != 2 {
		t.Fatalf("scan runs = %d, want the job rerun from the start", len(scanner.results))
	}
	second := scanner.results[1]
	if second.Changes.New != 0 || second.Changes.Unchanged != 1 ||
		second.Findings[0].Lifecycle.State != lifecycle.StateOpen {
		t.Errorf("second result = %+v, want the persisted exposure unchanged", second.Changes)
	}

	page, err := backend.ListFindings(context.Background(), store.FindingFilter{})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(page.Items) != 1 {
		t.Errorf("stored findings = %d, want no duplicate after reclaim", len(page.Items))
	}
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

func TestPassiveWorkerJobRunsOnlySubfinder(t *testing.T) {
	queue := newQueue("acme.test")
	runner := &spreadingRunner{inputs: map[string][]string{}}
	worker := newWorker(t, serve.Options{
		Queue: queue,
		Scanner: &pipelineScanner{
			runner:      runner,
			passiveOnly: true,
		},
	})

	if _, err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("run passive job: %v", err)
	}
	if queue.status("a") != store.ScanJobCompleted {
		t.Fatalf("job status = %q, want completed", queue.status("a"))
	}
	if len(runner.inputs) != 1 {
		t.Fatalf("engine invocation set = %v, want exactly {subfinder}", runner.inputs)
	}
	if _, ok := runner.inputs["subfinder"]; !ok {
		t.Errorf("engine invocation set = %v, want exactly {subfinder}", runner.inputs)
	}
}
