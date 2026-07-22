// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"time"
)

const (
	defaultMaxConcurrency = 4
	defaultEngineTimeout  = 5 * time.Minute
)

// EngineStatus is the structured outcome of one Engine execution.
type EngineStatus string

const (
	EngineStatusOK                   EngineStatus = "ok"
	EngineStatusSkippedMissingBinary EngineStatus = "skipped-missing-binary"
	EngineStatusTimeout              EngineStatus = "timeout"
	EngineStatusError                EngineStatus = "error"
)

// RunnerConfig controls orchestration-wide resource limits. Zero values use
// safe defaults.
type RunnerConfig struct {
	MaxConcurrency int
	EngineTimeout  time.Duration
}

// EngineReport describes one Engine execution or skip decision.
type EngineReport struct {
	Name     string
	Binary   string
	Status   EngineStatus
	Reason   string
	Stderr   string
	Duration time.Duration
}

// RunSummary contains successful normalized output and a report for every
// requested Engine. Output is concatenated in input Engine order and is not
// deduplicated.
type RunSummary struct {
	Output  Output
	Engines []EngineReport
}

// Runner probes and concurrently executes discovery Engines.
type Runner struct {
	maxConcurrency int
	engineTimeout  time.Duration
}

// NewRunner returns a Runner using defaults for non-positive configuration
// values.
func NewRunner(config RunnerConfig) *Runner {
	maxConcurrency := config.MaxConcurrency
	if maxConcurrency <= 0 {
		maxConcurrency = defaultMaxConcurrency
	}

	engineTimeout := config.EngineTimeout
	if engineTimeout <= 0 {
		engineTimeout = defaultEngineTimeout
	}

	return &Runner{
		maxConcurrency: maxConcurrency,
		engineTimeout:  engineTimeout,
	}
}

type engineJob struct {
	index  int
	engine Engine
	config EngineConfig
}

type engineOutcome struct {
	index  int
	result EngineResult
	report EngineReport
}

// Run probes each Engine binary, executes available Engines with bounded
// concurrency, and aggregates successful output. Individual Engine failures
// are represented in RunSummary and do not become a Run error. A canceled
// orchestration context is returned after all workers have stopped.
func (runner *Runner) Run(
	ctx context.Context,
	targets []string,
	engines []Engine,
	configs map[string]EngineConfig,
) (RunSummary, error) {
	if len(engines) == 0 {
		if err := ctx.Err(); err != nil {
			return RunSummary{}, err
		}
		return RunSummary{}, nil
	}

	maxConcurrency := runner.maxConcurrency
	if maxConcurrency <= 0 {
		maxConcurrency = defaultMaxConcurrency
	}
	engineTimeout := runner.engineTimeout
	if engineTimeout <= 0 {
		engineTimeout = defaultEngineTimeout
	}

	workerCount := min(maxConcurrency, len(engines))
	jobs := make(chan engineJob, len(engines))
	outcomes := make(chan engineOutcome, len(engines))

	for index, engine := range engines {
		var config EngineConfig
		if engine != nil {
			config = configs[engine.Name()]
		}
		jobs <- engineJob{index: index, engine: engine, config: config}
	}
	close(jobs)

	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for job := range jobs {
				outcomes <- runner.runEngine(ctx, targets, engineTimeout, job)
			}
		}()
	}

	go func() {
		workers.Wait()
		close(outcomes)
	}()

	orderedOutcomes := make([]engineOutcome, len(engines))
	for outcome := range outcomes {
		orderedOutcomes[outcome.index] = outcome
	}

	summary := RunSummary{Engines: make([]EngineReport, 0, len(engines))}
	for _, outcome := range orderedOutcomes {
		summary.Engines = append(summary.Engines, outcome.report)
		if outcome.report.Status == EngineStatusOK {
			appendOutput(&summary.Output, outcome.result.Output)
		}
	}

	if err := ctx.Err(); err != nil {
		return summary, err
	}

	return summary, nil
}

func (runner *Runner) runEngine(
	ctx context.Context,
	targets []string,
	engineTimeout time.Duration,
	job engineJob,
) engineOutcome {
	started := time.Now()
	if job.engine == nil {
		return engineOutcome{
			index: job.index,
			report: EngineReport{
				Status:   EngineStatusError,
				Reason:   "engine is nil",
				Duration: time.Since(started),
			},
		}
	}

	name := job.engine.Name()
	binary := job.engine.BinaryName()
	report := EngineReport{Name: name, Binary: binary}
	finish := func(status EngineStatus, reason, stderr string) engineOutcome {
		report.Status = status
		report.Reason = reason
		report.Stderr = stderr
		report.Duration = time.Since(started)
		return engineOutcome{index: job.index, report: report}
	}

	if err := ctx.Err(); err != nil {
		return finish(EngineStatusError, err.Error(), "")
	}

	if _, err := exec.LookPath(binary); err != nil {
		return finish(
			EngineStatusSkippedMissingBinary,
			fmt.Sprintf("required binary %q is unavailable: %v", binary, err),
			"",
		)
	}

	engineCtx, cancel := context.WithTimeout(ctx, engineTimeout)
	result, err := job.engine.Run(engineCtx, append([]string(nil), targets...), job.config)
	contextErr := engineCtx.Err()
	cancel()

	stderr := result.Stderr
	var commandError *CommandError
	if stderr == "" && errors.As(err, &commandError) {
		stderr = commandError.Stderr
	}

	outcome := engineOutcome{index: job.index, result: result, report: report}
	switch {
	case errors.Is(contextErr, context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		outcome.report.Status = EngineStatusTimeout
		outcome.report.Reason = context.DeadlineExceeded.Error()
	case contextErr != nil:
		outcome.report.Status = EngineStatusError
		outcome.report.Reason = contextErr.Error()
	case err != nil:
		outcome.report.Status = EngineStatusError
		outcome.report.Reason = err.Error()
	default:
		outcome.report.Status = EngineStatusOK
	}
	outcome.report.Stderr = stderr
	outcome.report.Duration = time.Since(started)

	return outcome
}

func appendOutput(destination *Output, source Output) {
	destination.Assets = append(destination.Assets, source.Assets...)
	destination.Services = append(destination.Services, source.Services...)
	destination.Findings = append(destination.Findings, source.Findings...)
	destination.Relationships = append(destination.Relationships, source.Relationships...)
}
