// SPDX-License-Identifier: Apache-2.0

package subfinder

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

func TestEngineIdentity(t *testing.T) {
	tests := []struct {
		name string
		got  string
		want string
	}{
		{name: "engine name", got: (Engine{}).Name(), want: "subfinder"},
		{name: "binary name", got: (Engine{}).BinaryName(), want: "subfinder"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.got != test.want {
				t.Fatalf("got %q, want %q", test.got, test.want)
			}
		})
	}
}

func TestParseJSONLines(t *testing.T) {
	tests := []struct {
		name               string
		fixture            string
		wantAssets         []graph.Asset
		wantMalformedLines int
	}{
		{
			name: "valid records tolerate unknown fields and preserve raw hosts",
			fixture: `{"host":"api.example.test","source":"crtsh","unknown":{"nested":true}}
{"host":"api.example.test"}
{"host":""}
`,
			wantAssets: []graph.Asset{
				{Value: "api.example.test"},
				{Value: "api.example.test"},
				{Value: ""},
			},
		},
		{
			name: "blank and malformed lines are skipped",
			fixture: `
not-json
   
{"host":"valid.example.test"}
{"host":
`,
			wantAssets:         []graph.Asset{{Value: "valid.example.test"}},
			wantMalformedLines: 2,
		},
		{
			name:       "empty input produces no assets",
			fixture:    "",
			wantAssets: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assets, malformedLines, err := parseJSONLines(strings.NewReader(test.fixture))
			if err != nil {
				t.Fatalf("parseJSONLines() error = %v", err)
			}
			if !reflect.DeepEqual(assets, test.wantAssets) {
				t.Fatalf("parseJSONLines() assets = %#v, want %#v", assets, test.wantAssets)
			}
			if malformedLines != test.wantMalformedLines {
				t.Fatalf("parseJSONLines() malformed lines = %d, want %d", malformedLines, test.wantMalformedLines)
			}
		})
	}
}

func TestEngineRunWithFixtureBinary(t *testing.T) {
	fixtureDirectory := t.TempDir()
	writeExecutableFixture(t, fixtureDirectory, "subfinder", `#!/bin/sh
: > "${SUBFINDER_ARGS_FILE}"
for arg in "$@"; do
    printf '%s\n' "$arg" >> "${SUBFINDER_ARGS_FILE}"
done
printf 'fixture diagnostic\n' >&2
printf '%s\n' \
    '{"host":"api.example.test","source":"fixture"}' \
    'not-json' \
    '{"host":"api.example.test","extra":true}'
`)
	t.Setenv("PATH", fixtureDirectory+string(os.PathListSeparator)+os.Getenv("PATH"))

	tests := []struct {
		name     string
		targets  []string
		config   discovery.EngineConfig
		wantArgs []string
	}{
		{
			name:     "single target uses defaults",
			targets:  []string{"example.test"},
			config:   nil,
			wantArgs: []string{"-json", "-silent", "-d", "example.test"},
		},
		{
			name:    "multiple targets and configured passive sources",
			targets: []string{"example.test", "example.org"},
			config: &Config{
				Timeout:    1500 * time.Millisecond,
				AllSources: true,
				ExtraArgs:  []string{"-s", "crtsh,github"},
			},
			wantArgs: []string{
				"-timeout", "2",
				"-all",
				"-s", "crtsh,github",
				"-json", "-silent",
				"-d", "example.test",
				"-d", "example.org",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			argsFile := filepath.Join(t.TempDir(), "args")
			t.Setenv("SUBFINDER_ARGS_FILE", argsFile)

			result, err := (Engine{}).Run(context.Background(), test.targets, test.config)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			wantAssets := []graph.Asset{
				{Value: "api.example.test"},
				{Value: "api.example.test"},
			}
			if !reflect.DeepEqual(result.Output.Assets, wantAssets) {
				t.Errorf("Run() assets = %#v, want %#v", result.Output.Assets, wantAssets)
			}
			if !strings.Contains(result.Stderr, "fixture diagnostic") {
				t.Errorf("Run() stderr = %q, want fixture diagnostic", result.Stderr)
			}
			if !strings.Contains(result.Stderr, "count=1") {
				t.Errorf("Run() stderr = %q, want malformed line count", result.Stderr)
			}

			argsBytes, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatalf("read fixture arguments: %v", err)
			}
			gotArgs := strings.Split(strings.TrimSpace(string(argsBytes)), "\n")
			if !reflect.DeepEqual(gotArgs, test.wantArgs) {
				t.Errorf("subfinder args = %#v, want %#v", gotArgs, test.wantArgs)
			}
		})
	}
}

func TestRunnerSkipsMissingSubfinderBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tests := []struct {
		name       string
		engine     discovery.Engine
		wantStatus discovery.EngineStatus
	}{
		{
			name:       "subfinder is unavailable",
			engine:     Engine{},
			wantStatus: discovery.EngineStatusSkippedMissingBinary,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runner := discovery.NewRunner(discovery.RunnerConfig{})
			summary, err := runner.Run(
				context.Background(),
				[]string{"example.test"},
				[]discovery.Engine{test.engine},
				nil,
			)
			if err != nil {
				t.Fatalf("Runner.Run() error = %v", err)
			}
			if len(summary.Engines) != 1 {
				t.Fatalf("len(summary.Engines) = %d, want 1", len(summary.Engines))
			}
			report := summary.Engines[0]
			if report.Status != test.wantStatus {
				t.Errorf("status = %q, want %q", report.Status, test.wantStatus)
			}
			if report.Binary != "subfinder" {
				t.Errorf("binary = %q, want subfinder", report.Binary)
			}
			if !strings.Contains(report.Reason, "subfinder") {
				t.Errorf("reason = %q, want missing subfinder diagnostic", report.Reason)
			}
			if len(summary.Output.Assets) != 0 {
				t.Errorf("len(summary.Output.Assets) = %d, want 0", len(summary.Output.Assets))
			}
		})
	}
}

func writeExecutableFixture(t *testing.T, directory, name, contents string) {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
		t.Fatalf("write executable fixture %q: %v", name, err)
	}
}
