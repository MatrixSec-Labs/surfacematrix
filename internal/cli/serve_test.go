// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/scan"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// queueBackend is a store that also holds jobs, which is what a
// runtime-backed store is and what an in-memory one is not.
type queueBackend struct {
	store.Store
	jobs    []store.ScanJob
	patches []string
}

func (backend *queueBackend) CreateScanJob(
	_ context.Context,
	create store.ScanJobCreate,
) (store.ScanJob, error) {
	job := store.ScanJob{
		ID:       "created-job",
		Target:   create.Target,
		Engines:  append([]string(nil), create.Engines...),
		Schedule: create.Schedule,
		Scope:    append([]string(nil), create.Scope...),
		Status:   store.ScanJobPending,
	}
	backend.jobs = append(backend.jobs, job)

	return job, nil
}

func (backend *queueBackend) ListScanJobs(
	_ context.Context,
	filter store.ScanJobFilter,
) (store.ScanJobPage, error) {
	page := store.ScanJobPage{}
	for _, job := range backend.jobs {
		if filter.Status == "" || job.Status == filter.Status {
			page.Items = append(page.Items, job)
		}
	}

	return page, nil
}

func (backend *queueBackend) PatchScanJob(
	_ context.Context,
	id, status string,
	_ map[string]any,
) (store.ScanJob, error) {
	backend.patches = append(backend.patches, id+":"+status)
	for index := range backend.jobs {
		if backend.jobs[index].ID == id {
			backend.jobs[index].Status = status

			return backend.jobs[index], nil
		}
	}

	return store.ScanJob{}, store.Errorf(store.CodeNotFound, "no job %q", id)
}

func executeServe(t *testing.T, pipeline *fakePipeline, args ...string) (string, error) {
	t.Helper()

	if !mentionsFeedFlag(args) {
		args = append(args, "--dir", t.TempDir())
	}

	var stdout, stderr bytes.Buffer
	command := newRootCommand(&stdout, &stderr, pipeline.dependencies())
	command.SetArgs(append([]string{"serve"}, args...))

	// Executed first: the return expressions are evaluated left to right, so
	// reading the buffers in the return statement would read them empty.
	err := command.Execute()

	return stdout.String() + stderr.String(), err
}

// TestServeNeedsARuntime: the queue lives in a runtime, and there is no
// central one to fall back to.
func TestServeNeedsARuntime(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}

	_, err := executeServe(t, pipeline)
	if err == nil {
		t.Fatal("serve started with no runtime")
	}
	if ExitCode(err) != ExitUsage {
		t.Errorf("exit code = %d, want %d", ExitCode(err), ExitUsage)
	}
	if !strings.Contains(err.Error(), "--runtime-url") {
		t.Errorf("error = %v, want it to name the flag", err)
	}
}

// TestServeRefusesAStoreWithoutAQueue: the in-memory backend keeps
// standalone scanning working and cannot hold somebody else's jobs. Saying so
// beats waiting forever for work that will never arrive.
func TestServeRefusesAStoreWithoutAQueue(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}
	pipeline.backend = store.NewMemory(store.MemoryConfig{})

	_, err := executeServe(t, pipeline, "--runtime-url", "http://127.0.0.1:8080", "--once")
	if err == nil {
		t.Fatal("serve started against a store that cannot hold a queue")
	}
	if !strings.Contains(err.Error(), "job queue") {
		t.Errorf("error = %v, want it to name the problem", err)
	}
}

// TestServeRunsAPendingJob is the wiring end to end: flags to worker to
// pipeline to lifecycle.
func TestServeRunsAPendingJob(t *testing.T) {
	backend := &queueBackend{
		Store: store.NewMemory(store.MemoryConfig{}),
		jobs: []store.ScanJob{
			{ID: "job-1", Target: "example.com", Status: store.ScanJobPending},
		},
	}
	pipeline := &fakePipeline{result: completedResult(), backend: backend}

	output, err := executeServe(t, pipeline,
		"--runtime-url", "http://127.0.0.1:8080", "--once")
	if err != nil {
		t.Fatalf("serve: %v", err)
	}

	if pipeline.calls != 1 {
		t.Fatalf("pipeline runs = %d, want 1", pipeline.calls)
	}
	if len(pipeline.targets) != 1 || pipeline.targets[0] != "example.com" {
		t.Errorf("scanned %v, want the job's target", pipeline.targets)
	}
	if pipeline.options.Scope == nil {
		t.Fatal("the scan ran with no scope")
	}
	if !pipeline.options.Scope.Allows("api.example.com").InScope ||
		pipeline.options.Scope.Allows("partner.example").InScope {
		t.Errorf("scope = %v, want it derived from the job's target",
			pipeline.options.Scope.Entries())
	}
	if strings.Join(backend.patches, ",") != "job-1:running,job-1:completed" {
		t.Errorf("lifecycle = %v, want claimed then completed", backend.patches)
	}
	if !strings.Contains(output, "job-1") {
		t.Errorf("output = %q, want the job reported", output)
	}
}

func TestServePassiveFlagReachesPipeline(t *testing.T) {
	backend := &queueBackend{
		Store: store.NewMemory(store.MemoryConfig{}),
		jobs: []store.ScanJob{
			{ID: "job-1", Target: "example.com", Status: store.ScanJobPending},
		},
	}
	pipeline := &fakePipeline{result: completedResult(), backend: backend}

	if _, err := executeServe(t, pipeline,
		"--runtime-url", "http://127.0.0.1:8080", "--once", "--passive",
	); err != nil {
		t.Fatalf("serve passive job: %v", err)
	}
	if !pipeline.options.PassiveOnly {
		t.Error("scan.Options.PassiveOnly = false for a served --passive job")
	}
}

// TestServeRefusesJobsOutsideItsScope: the server's own scope decides what
// this deployment may be pointed at, whoever queued the job.
func TestServeRefusesJobsOutsideItsScope(t *testing.T) {
	backend := &queueBackend{
		Store: store.NewMemory(store.MemoryConfig{}),
		jobs: []store.ScanJob{
			{ID: "job-1", Target: "partner.example", Status: store.ScanJobPending},
		},
	}
	pipeline := &fakePipeline{result: completedResult(), backend: backend}

	if _, err := executeServe(t, pipeline,
		"--runtime-url", "http://127.0.0.1:8080", "--once",
		"--scope", "*.example.com",
	); err != nil {
		t.Fatalf("serve: %v", err)
	}

	if pipeline.calls != 0 {
		t.Errorf("the pipeline ran %d times for a job outside the server's scope",
			pipeline.calls)
	}
	if strings.Join(backend.patches, ",") != "job-1:failed" {
		t.Errorf("lifecycle = %v, want the job failed without being claimed", backend.patches)
	}
}

// TestScanCommandIsUnchangedByServe: serving is an addition. The command
// line has to keep working exactly as it did, including with no runtime
// anywhere.
func TestScanCommandIsUnchangedByServe(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}

	stdout, _, err := executeScan(t, pipeline, "example.com")
	if err != nil {
		t.Fatalf("execute scan: %v", err)
	}
	if pipeline.calls != 1 {
		t.Errorf("pipeline runs = %d, want 1", pipeline.calls)
	}
	if pipeline.storeConfig.runtimeURL != "" {
		t.Errorf("runtime URL = %q, want none for a standalone scan",
			pipeline.storeConfig.runtimeURL)
	}
	if !strings.Contains(stdout, "FINDINGS (1)") {
		t.Errorf("scan output changed:\n%s", stdout)
	}

	var _ scan.Result = pipeline.result
}
