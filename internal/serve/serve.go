// SPDX-License-Identifier: Apache-2.0

// Package serve runs scans somebody else asked for.
//
// The command line is the base: one operator, one target, results on their
// terminal. Serving adds a second way in — a runtime holds a queue of scan
// jobs, this takes them, scans, and writes what it found back — without
// changing the first. A deployment that never runs a server keeps working
// exactly as it did, and one that does still points at a runtime of its own
// choosing rather than at somebody's central service.
//
// The scope rules do not soften here. A job arriving over an API is still an
// instruction to send packets at somebody, and the authorisation boundary is
// enforced the same way it is on the command line: the scan runs under a
// scope supplied by the job or, for older jobs, derived from its target. An
// operator can additionally declare the widest boundary this server may
// accept, and anything discovered outside the job's boundary is reported and
// never probed.
package serve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/target"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scan"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scope"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// Scanner runs one scan under an authorisation boundary.
//
// An interface rather than the pipeline itself so the worker can be tested
// without engines, and so the same worker can be given a pipeline built
// however the operator configured one.
type Scanner interface {
	Scan(ctx context.Context, target string, authorised *scope.Scope) (scan.Result, error)
}

// Options configures a worker.
type Options struct {
	// Queue is where jobs come from.
	Queue store.JobQueue
	// Scanner runs them.
	Scanner Scanner
	// Admissible declares the widest boundary this server may accept at all.
	// Nil accepts any job boundary.
	//
	// This is the deployment's own authorisation, distinct from the scan's:
	// whoever runs the server decides what it is allowed to be pointed at,
	// and a job naming anything else is refused rather than run.
	Admissible *scope.Scope
	// Interval is how long to wait when there was no work. Zero uses a
	// default.
	Interval time.Duration
	// Log receives one line per decision. Nil discards them.
	Log io.Writer
	// Now is the clock, injected for tests.
	Now func() time.Time
}

// Worker takes scan jobs from a runtime and runs them.
type Worker struct {
	queue      store.JobQueue
	scanner    Scanner
	admissible *scope.Scope
	interval   time.Duration
	log        io.Writer
	now        func() time.Time
}

// DefaultInterval is how long an idle worker waits before asking again.
const DefaultInterval = 15 * time.Second

// New builds a worker.
func New(options Options) (*Worker, error) {
	if options.Queue == nil {
		return nil, errors.New("serve: no job queue configured")
	}
	if options.Scanner == nil {
		return nil, errors.New("serve: no scanner configured")
	}

	interval := options.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	clock := options.Now
	if clock == nil {
		clock = time.Now
	}

	return &Worker{
		queue:      options.Queue,
		scanner:    options.Scanner,
		admissible: options.Admissible,
		interval:   interval,
		log:        options.Log,
		now:        clock,
	}, nil
}

// Run takes jobs until the context is canceled.
//
// A canceled context stops the loop between jobs rather than mid-scan: the
// job that is running finishes and is reported, because a job left in
// "running" by an abrupt exit is one nobody can tell apart from a job still
// being worked on.
func (worker *Worker) Run(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}

		worked, err := worker.RunOnce(ctx)
		if err != nil && !errors.Is(err, context.Canceled) {
			worker.logf("queue unavailable: %v", err)
		}
		if worked > 0 {
			continue
		}

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(worker.interval):
		}
	}
}

// RunOnce claims and runs whatever is waiting, and reports how many jobs it
// completed.
func (worker *Worker) RunOnce(ctx context.Context) (int, error) {
	page, err := worker.queue.ListScanJobs(ctx, store.ScanJobFilter{
		Status: store.ScanJobPending,
		Limit:  25,
	})
	if err != nil {
		return 0, fmt.Errorf("list pending scan jobs: %w", err)
	}

	worked := 0
	for _, job := range page.Items {
		if err := ctx.Err(); err != nil {
			return worked, nil
		}
		if worker.handle(ctx, job) {
			worked++
		}
	}

	return worked, nil
}

// handle runs one job, and reports whether this worker was the one that ran
// it.
func (worker *Worker) handle(ctx context.Context, job store.ScanJob) bool {
	authorised, refusal := worker.scopeFor(job)
	if refusal != "" {
		// Refused before the claim, so the job is not left running by a
		// worker that was never going to scan it.
		worker.logf("job %s refused: %s", job.ID, refusal)
		worker.fail(ctx, job, map[string]any{"error": refusal})

		return false
	}

	if _, err := worker.queue.PatchScanJob(ctx, job.ID, store.ScanJobRunning, nil); err != nil {
		// A conflict means somebody else claimed it first, which is the
		// mechanism working rather than a failure: the contract allows
		// pending to running exactly once.
		if store.CodeOf(err) == store.CodeConflict {
			worker.logf("job %s was claimed by another worker", job.ID)

			return false
		}
		worker.logf("job %s could not be claimed: %v", job.ID, err)

		return false
	}

	scopeOrigin := "scope provided by job"
	if authorised.Derived() {
		scopeOrigin = "scope derived from target"
	}
	worker.logf("job %s claimed: scanning %s under %s %v",
		job.ID, job.Target, scopeOrigin, authorised.Entries())

	result, err := worker.scanner.Scan(ctx, job.Target, authorised)
	if err != nil {
		// The result is reported even on failure: a scan that got partway
		// found things worth keeping, and the stats say what happened.
		worker.logf("job %s failed: %v", job.ID, err)
		worker.fail(ctx, job, statsOf(result, err))

		return true
	}

	if _, err := worker.queue.PatchScanJob(
		ctx, job.ID, store.ScanJobCompleted, statsOf(result, nil),
	); err != nil {
		worker.logf("job %s finished but could not be marked completed: %v", job.ID, err)

		return true
	}

	summary := result.Summary()
	worker.logf("job %s completed: %d assets, %d findings, %d out of scope",
		job.ID, summary.Assets, summary.Findings, summary.OutOfScope)

	return true
}

// scopeFor decides what a job is allowed to touch.
//
// A job's own scope is the requester's boundary and must fit wholly inside
// the server's: accepting an entry the deployment does not cover would let a
// job grant itself authority. Older jobs have no boundary, so they retain the
// narrow scope derived from their target.
func (worker *Worker) scopeFor(job store.ScanJob) (*scope.Scope, string) {
	parsed, err := target.ParseTarget(job.Target)
	if err != nil {
		return nil, fmt.Sprintf("target %q is not scannable: %v", job.Target, err)
	}

	if len(job.Scope) > 0 {
		if worker.admissible != nil {
			for _, entry := range job.Scope {
				if decision := worker.admissible.CoversEntry(entry); !decision.InScope {
					return nil, fmt.Sprintf(
						"job scope entry %q is outside what this server is authorised to scan: %s",
						entry, decision.Reason,
					)
				}
			}
		}

		entries := append([]string(nil), job.Scope...)
		if worker.admissible != nil {
			// A deployment's exclusion is a standing refusal a job cannot
			// widen. Merging it narrows the request while keeping wider
			// programme scopes runnable on a more restrictive server.
			entries = append(entries, worker.admissible.ExclusionEntries()...)
		}
		authorised, err := scope.Parse(entries)
		if err != nil {
			return nil, fmt.Sprintf("job scope cannot be parsed: %v", err)
		}
		if authorised.IsEmpty() {
			return nil, "job scope authorises nothing"
		}

		if decision := authorised.AllowsTarget(parsed); !decision.InScope {
			return nil, fmt.Sprintf(
				"job scope does not cover its own target %q: %s",
				job.Target, decision.Reason,
			)
		}

		return authorised, ""
	}

	if worker.admissible != nil {
		if decision := worker.admissible.AllowsTarget(parsed); !decision.InScope {
			return nil, fmt.Sprintf(
				"target %q is outside what this server is authorised to scan: %s",
				job.Target, decision.Reason,
			)
		}
	}

	return scope.FromTargets([]target.Target{parsed}), ""
}

func (worker *Worker) fail(ctx context.Context, job store.ScanJob, stats map[string]any) {
	if _, err := worker.queue.PatchScanJob(ctx, job.ID, store.ScanJobFailed, stats); err != nil {
		worker.logf("job %s could not be marked failed: %v", job.ID, err)
	}
}

// statsOf reports what the scan did, in the shape the contract's stats field
// takes.
func statsOf(result scan.Result, failure error) map[string]any {
	summary := result.Summary()
	stats := map[string]any{
		"assets":        summary.Assets,
		"services":      summary.Services,
		"findings":      summary.Findings,
		"diagnostics":   summary.Diagnostics,
		"out_of_scope":  summary.OutOfScope,
		"stages_ok":     summary.StagesOK,
		"stages_failed": summary.StagesFailed,
	}
	if failure != nil {
		stats["error"] = failure.Error()
	}

	return stats
}

func (worker *Worker) logf(format string, args ...any) {
	if worker.log == nil {
		return
	}
	fmt.Fprintf(worker.log, format+"\n", args...)
}
