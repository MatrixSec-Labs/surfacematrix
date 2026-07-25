// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scan"
)

// fakePipeline records what the command asked for and replays a canned result,
// so the CLI is tested without engines, network access or a real scan.
type fakePipeline struct {
	result  scan.Result
	err     error
	options scan.Options
	targets []string
	calls   int
}

func (pipeline *fakePipeline) Run(
	_ context.Context,
	rawTargets []string,
) (scan.Result, error) {
	pipeline.calls++
	pipeline.targets = append([]string(nil), rawTargets...)

	return pipeline.result, pipeline.err
}

func (pipeline *fakePipeline) dependencies() dependencies {
	return dependencies{
		newPipeline: func(options scan.Options) scanRunner {
			pipeline.options = options

			return pipeline
		},
	}
}

func completedResult() scan.Result {
	finding := graph.Finding{
		AssetValue:   "example.com",
		Kind:         graph.FindingKindMisconfig,
		Template:     "exposed-panel",
		Port:         443,
		Title:        "Exposed admin panel",
		Severity:     "high",
		SourceEngine: "nuclei",
	}

	return scan.Result{
		Targets: scan.TargetReport{Requested: []string{"example.com"}},
		Assets: []graph.AssetRecord{{
			Asset:       graph.Asset{Value: "example.com"},
			Sources:     []string{"target"},
			Occurrences: 1,
		}},
		Services: []graph.ServiceRecord{{
			Service: graph.Service{
				AssetValue: "example.com",
				Protocol:   "tcp",
				Port:       443,
				HTTP: &graph.HTTPInfo{
					Scheme:     "https",
					URL:        "https://example.com",
					StatusCode: 200,
					Title:      "Example",
				},
			},
			Sources:     []string{"naabu", "httpx"},
			Occurrences: 2,
		}},
		Findings: []graph.FindingRecord{{
			Finding:     finding,
			DedupKey:    finding.DedupKey(),
			Sources:     []string{"nuclei"},
			Occurrences: 1,
		}},
		Stages: []scan.StageReport{{
			Stage:  scan.StageExposureDetection,
			Engine: "nuclei",
			Status: scan.StageStatusOK,
		}},
	}
}

func executeScan(t *testing.T, pipeline *fakePipeline, args ...string) (string, string, error) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	command := newRootCommand(&stdout, &stderr, pipeline.dependencies())
	command.SetArgs(append([]string{"scan"}, args...))
	err := command.Execute()

	return stdout.String(), stderr.String(), err
}

func TestScanWritesTableByDefault(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}

	stdout, _, err := executeScan(t, pipeline, "example.com")
	if err != nil {
		t.Fatalf("execute scan: %v", err)
	}

	if pipeline.calls != 1 {
		t.Fatalf("pipeline runs = %d, want 1", pipeline.calls)
	}
	if len(pipeline.targets) != 1 || pipeline.targets[0] != "example.com" {
		t.Errorf("pipeline targets = %v, want [example.com]", pipeline.targets)
	}
	if pipeline.options.Exclusions != nil {
		t.Error("exclusions are set without --exclude")
	}
	for _, want := range []string{"ASSETS (1)", "FINDINGS (1)", "Exposed admin panel"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("table output is missing %q:\n%s", want, stdout)
		}
	}
	if strings.HasPrefix(strings.TrimSpace(stdout), "{") {
		t.Errorf("default output is JSON, want the table:\n%s", stdout)
	}
}

func TestScanWritesJSONWithFlag(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}

	stdout, _, err := executeScan(t, pipeline, "example.com", "--json")
	if err != nil {
		t.Fatalf("execute scan: %v", err)
	}

	var document map[string]any
	if err := json.Unmarshal([]byte(stdout), &document); err != nil {
		t.Fatalf("decode JSON output: %v\n%s", err, stdout)
	}
	if document["schema_version"] != scan.SchemaVersion {
		t.Errorf("schema_version = %v, want %q", document["schema_version"], scan.SchemaVersion)
	}
	findings, _ := document["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
}

func TestScanLoadsExclusionFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exclusions.txt")
	if err := os.WriteFile(path, []byte("# forbidden\n10.0.0.0/8\nvpn.example.com\n"), 0o600); err != nil {
		t.Fatalf("write exclusion file: %v", err)
	}
	pipeline := &fakePipeline{result: completedResult()}

	if _, _, err := executeScan(t, pipeline, "example.com", "--exclude", path); err != nil {
		t.Fatalf("execute scan: %v", err)
	}
	if pipeline.options.Exclusions == nil {
		t.Fatal("exclusion set was not passed to the pipeline")
	}
}

func TestScanRejectsUnusableExclusionFile(t *testing.T) {
	directory := t.TempDir()
	malformed := filepath.Join(directory, "malformed.txt")
	if err := os.WriteFile(malformed, []byte("not a target\n"), 0o600); err != nil {
		t.Fatalf("write exclusion file: %v", err)
	}

	testCases := []struct {
		name string
		path string
	}{
		{name: "missing file", path: filepath.Join(directory, "absent.txt")},
		{name: "malformed file", path: malformed},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			pipeline := &fakePipeline{result: completedResult()}

			stdout, _, err := executeScan(t, pipeline, "example.com", "--exclude", testCase.path)
			if err == nil {
				t.Fatal("execute scan succeeded, want an error")
			}
			if code := ExitCode(err); code != ExitUsage {
				t.Errorf("exit code = %d, want %d", code, ExitUsage)
			}
			if pipeline.calls != 0 {
				t.Error("pipeline ran despite an unusable exclusion file")
			}
			if stdout != "" {
				t.Errorf("scan produced output despite an unusable exclusion file:\n%s", stdout)
			}
		})
	}
}

func TestScanExitCodes(t *testing.T) {
	degraded := completedResult()
	degraded.Stages = []scan.StageReport{{
		Stage:  scan.StageExposureDetection,
		Engine: "nuclei",
		Status: scan.StageStatusSkippedMissingBinary,
		Reason: `required binary "nuclei" is unavailable`,
	}}

	testCases := []struct {
		name       string
		result     scan.Result
		runErr     error
		wantCode   int
		wantOutput string
	}{
		{
			name:       "completed",
			result:     completedResult(),
			wantCode:   ExitOK,
			wantOutput: "ASSETS (1)",
		},
		{
			name:       "no scannable target",
			result:     scan.Result{},
			runErr:     scan.ErrNoTargets,
			wantCode:   ExitUsage,
			wantOutput: "TARGETS (0)",
		},
		{
			name:       "canceled",
			result:     scan.Result{},
			runErr:     context.Canceled,
			wantCode:   ExitAborted,
			wantOutput: "SCAN",
		},
		{
			name:       "no engine available",
			result:     degraded,
			wantCode:   ExitAborted,
			wantOutput: "skipped-missing-binary",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			pipeline := &fakePipeline{result: testCase.result, err: testCase.runErr}

			stdout, _, err := executeScan(t, pipeline, "example.com")
			if code := ExitCode(err); code != testCase.wantCode {
				t.Fatalf("exit code = %d (err %v), want %d", code, err, testCase.wantCode)
			}
			if !strings.Contains(stdout, testCase.wantOutput) {
				t.Errorf("output is missing %q:\n%s", testCase.wantOutput, stdout)
			}
		})
	}
}

func TestScanRequiresExactlyOneTarget(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}

	if _, _, err := executeScan(t, pipeline); err == nil {
		t.Error("scan without a target succeeded, want an error")
	}
	if _, _, err := executeScan(t, pipeline, "example.com", "example.org"); err == nil {
		t.Error("scan with two targets succeeded, want an error")
	}
	if pipeline.calls != 0 {
		t.Errorf("pipeline runs = %d, want 0", pipeline.calls)
	}
}

func TestExitCodeMapping(t *testing.T) {
	if code := ExitCode(nil); code != ExitOK {
		t.Errorf("ExitCode(nil) = %d, want %d", code, ExitOK)
	}
	if code := ExitCode(errors.New("boom")); code != ExitUsage {
		t.Errorf("ExitCode(plain error) = %d, want %d", code, ExitUsage)
	}

	wrapped := &ExitError{Code: ExitAborted, Err: context.Canceled}
	if code := ExitCode(wrapped); code != ExitAborted {
		t.Errorf("ExitCode(ExitError) = %d, want %d", code, ExitAborted)
	}
	if !errors.Is(wrapped, context.Canceled) {
		t.Error("ExitError does not unwrap to its cause")
	}
	if wrapped.Error() != context.Canceled.Error() {
		t.Errorf("ExitError message = %q, want the cause message", wrapped.Error())
	}
}
