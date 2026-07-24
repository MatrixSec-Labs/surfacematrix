// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

type fixtureEngine struct {
	name   string
	binary string
}

func (engine fixtureEngine) Name() string {
	return engine.name
}

func (engine fixtureEngine) BinaryName() string {
	return engine.binary
}

func (engine fixtureEngine) Run(
	ctx context.Context,
	targets []string,
	config EngineConfig,
) (EngineResult, error) {
	if len(targets) == 0 {
		return EngineResult{}, fmt.Errorf("fixture engine received no targets")
	}
	if config != "fixture-config" {
		return EngineResult{}, fmt.Errorf("fixture engine config = %v, want fixture-config", config)
	}

	commandResult, err := (Executor{}).Run(ctx, engine.binary)
	result := EngineResult{Stderr: commandResult.Stderr}
	if err != nil {
		return result, err
	}

	assetValue := strings.TrimSpace(string(commandResult.Stdout))
	result.Output = Output{
		Assets: []graph.Asset{{Value: assetValue}},
		Services: []graph.Service{{
			AssetValue: assetValue,
			Protocol:   "tcp",
			Port:       443,
		}},
		Findings: []graph.Finding{{
			AssetValue: assetValue,
			Kind:       graph.FindingKindExposedService,
			Template:   "fixture-exposure",
			Port:       443,
		}},
		Relationships: []graph.AssetRelationship{{
			SourceAssetValue: assetValue,
			TargetAssetValue: targets[0],
			RelType:          graph.RelTypeSubdomainOf,
		}},
	}

	return result, nil
}

func TestRunnerEngineOutcomes(t *testing.T) {
	fixtureDirectory := t.TempDir()
	writeExecutableFixture(t, fixtureDirectory, "fixture-success", `#!/bin/sh
printf 'success diagnostic\n' >&2
printf 'asset.example.test\n'
`)
	writeExecutableFixture(t, fixtureDirectory, "fixture-timeout", `#!/bin/sh
printf 'timeout diagnostic\n' >&2
exec sleep 5
`)
	writeExecutableFixture(t, fixtureDirectory, "fixture-error", `#!/bin/sh
printf 'error diagnostic\n' >&2
exit 17
`)
	t.Setenv("PATH", fixtureDirectory+string(os.PathListSeparator)+os.Getenv("PATH"))

	tests := []struct {
		name             string
		engines          []Engine
		timeout          time.Duration
		wantStatuses     []EngineStatus
		wantAssetValues  []string
		wantStderr       []string
		wantReason       []string
		maximumRunLength time.Duration
	}{
		{
			name: "successful binary output is normalized",
			engines: []Engine{
				fixtureEngine{name: "success", binary: "fixture-success"},
			},
			timeout:         time.Second,
			wantStatuses:    []EngineStatus{EngineStatusOK},
			wantAssetValues: []string{"asset.example.test"},
			wantStderr:      []string{"success diagnostic"},
			wantReason:      []string{""},
		},
		{
			name: "timed out binary is killed without blocking successful engine",
			engines: []Engine{
				fixtureEngine{name: "slow", binary: "fixture-timeout"},
				fixtureEngine{name: "success", binary: "fixture-success"},
			},
			timeout:          100 * time.Millisecond,
			wantStatuses:     []EngineStatus{EngineStatusTimeout, EngineStatusOK},
			wantAssetValues:  []string{"asset.example.test"},
			wantStderr:       []string{"timeout diagnostic", "success diagnostic"},
			wantReason:       []string{context.DeadlineExceeded.Error(), ""},
			maximumRunLength: 2 * time.Second,
		},
		{
			name: "failed binary is recorded without blocking successful engine",
			engines: []Engine{
				fixtureEngine{name: "failure", binary: "fixture-error"},
				fixtureEngine{name: "success", binary: "fixture-success"},
			},
			timeout:         time.Second,
			wantStatuses:    []EngineStatus{EngineStatusError, EngineStatusOK},
			wantAssetValues: []string{"asset.example.test"},
			wantStderr:      []string{"error diagnostic", "success diagnostic"},
			wantReason:      []string{"exit status 17", ""},
		},
		{
			name: "missing binary is skipped with installation hint",
			engines: []Engine{
				fixtureEngine{name: "missing", binary: "surfacematrix-missing-fixture-binary"},
			},
			timeout:         time.Second,
			wantStatuses:    []EngineStatus{EngineStatusSkippedMissingBinary},
			wantAssetValues: nil,
			wantStderr:      []string{""},
			wantReason:      []string{"surfacematrix-missing-fixture-binary"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runner := NewRunner(RunnerConfig{
				MaxConcurrency: 2,
				EngineTimeout:  test.timeout,
			})
			configs := map[string]EngineConfig{}
			for _, engine := range test.engines {
				configs[engine.Name()] = "fixture-config"
			}

			started := time.Now()
			summary, err := runner.Run(context.Background(), []string{"example.test"}, test.engines, configs)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}
			if test.maximumRunLength > 0 && time.Since(started) > test.maximumRunLength {
				t.Fatalf("Run() took %s, want at most %s", time.Since(started), test.maximumRunLength)
			}

			if len(summary.Engines) != len(test.wantStatuses) {
				t.Fatalf("len(summary.Engines) = %d, want %d", len(summary.Engines), len(test.wantStatuses))
			}
			for index, wantStatus := range test.wantStatuses {
				report := summary.Engines[index]
				if report.Status != wantStatus {
					t.Errorf("engine %d status = %q, want %q", index, report.Status, wantStatus)
				}
				if !strings.Contains(report.Stderr, test.wantStderr[index]) {
					t.Errorf("engine %d stderr = %q, want substring %q", index, report.Stderr, test.wantStderr[index])
				}
				if !strings.Contains(report.Reason, test.wantReason[index]) {
					t.Errorf("engine %d reason = %q, want substring %q", index, report.Reason, test.wantReason[index])
				}
			}

			assertOutput(t, summary.Output, test.wantAssetValues)
		})
	}
}

func TestRunnerCancellationStopsSubprocess(t *testing.T) {
	fixtureDirectory := t.TempDir()
	writeExecutableFixture(t, fixtureDirectory, "fixture-cancel", `#!/bin/sh
printf 'cancel diagnostic\n' >&2
exec sleep 5
`)
	t.Setenv("PATH", fixtureDirectory+string(os.PathListSeparator)+os.Getenv("PATH"))

	runner := NewRunner(RunnerConfig{
		MaxConcurrency: 1,
		EngineTimeout:  10 * time.Second,
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	time.AfterFunc(100*time.Millisecond, cancel)

	started := time.Now()
	summary, err := runner.Run(
		ctx,
		[]string{"example.test"},
		[]Engine{fixtureEngine{name: "cancel", binary: "fixture-cancel"}},
		map[string]EngineConfig{"cancel": "fixture-config"},
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context canceled", err)
	}
	if time.Since(started) > 2*time.Second {
		t.Fatalf("Run() took %s after cancellation, want at most 2s", time.Since(started))
	}
	if len(summary.Engines) != 1 {
		t.Fatalf("len(summary.Engines) = %d, want 1", len(summary.Engines))
	}
	report := summary.Engines[0]
	if report.Status != EngineStatusError {
		t.Errorf("status = %q, want %q", report.Status, EngineStatusError)
	}
	if report.Reason != context.Canceled.Error() {
		t.Errorf("reason = %q, want %q", report.Reason, context.Canceled.Error())
	}
	if !strings.Contains(report.Stderr, "cancel diagnostic") {
		t.Errorf("stderr = %q, want cancellation diagnostic", report.Stderr)
	}
}

func writeExecutableFixture(t *testing.T, directory, name, contents string) {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
		t.Fatalf("write executable fixture %q: %v", name, err)
	}
}

func assertOutput(t *testing.T, output Output, wantAssetValues []string) {
	t.Helper()
	if len(output.Assets) != len(wantAssetValues) {
		t.Fatalf("len(output.Assets) = %d, want %d", len(output.Assets), len(wantAssetValues))
	}
	if len(output.Services) != len(wantAssetValues) {
		t.Errorf("len(output.Services) = %d, want %d", len(output.Services), len(wantAssetValues))
	}
	if len(output.Findings) != len(wantAssetValues) {
		t.Errorf("len(output.Findings) = %d, want %d", len(output.Findings), len(wantAssetValues))
	}
	if len(output.Relationships) != len(wantAssetValues) {
		t.Errorf("len(output.Relationships) = %d, want %d", len(output.Relationships), len(wantAssetValues))
	}
	for index, want := range wantAssetValues {
		if output.Assets[index].Value != want {
			t.Errorf("output.Assets[%d].Value = %q, want %q", index, output.Assets[index].Value, want)
		}
	}
}
