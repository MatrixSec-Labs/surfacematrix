// SPDX-License-Identifier: Apache-2.0

package naabu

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
		{name: "engine name", got: (Engine{}).Name(), want: "naabu"},
		{name: "binary name", got: (Engine{}).BinaryName(), want: "naabu"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.got != test.want {
				t.Fatalf("got %q, want %q", test.got, test.want)
			}
		})
	}
}

func TestConfigFrom(t *testing.T) {
	config := Config{
		Ports:     "80,443",
		Rate:      150,
		Timeout:   2 * time.Second,
		ExtraArgs: []string{"-retries", "1"},
	}
	tests := []struct {
		name    string
		input   discovery.EngineConfig
		want    Config
		wantErr string
	}{
		{name: "nil uses zero value", input: nil, want: Config{}},
		{name: "value is accepted", input: config, want: config},
		{name: "pointer is accepted", input: &config, want: config},
		{name: "nil pointer uses zero value", input: (*Config)(nil), want: Config{}},
		{name: "other type is rejected", input: "invalid", wantErr: "naabu config has type string"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := configFrom(test.input)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("configFrom() error = %v, want substring %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("configFrom() error = %v", err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("configFrom() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestParseJSONLines(t *testing.T) {
	tests := []struct {
		name            string
		fixture         string
		wantServices    []graph.Service
		wantDiagnostics parseDiagnostics
	}{
		{
			name: "host and IP records normalize protocol and tolerate unknown fields",
			fixture: `{"host":"api.example.test","ip":"192.0.2.40","port":443,"protocol":"TCP","unknown":{"nested":true}}
{"host":"","ip":"192.0.2.41","port":53,"protocol":"udp"}
{"host":"edge.example.test","port":65535}
`,
			wantServices: []graph.Service{
				{AssetValue: "api.example.test", Protocol: "tcp", Port: 443},
				{AssetValue: "192.0.2.41", Protocol: "udp", Port: 53},
				{AssetValue: "edge.example.test", Protocol: "tcp", Port: 65535},
			},
		},
		{
			name: "blank malformed invalid-port and empty-asset records are skipped",
			fixture: `
not-json
   
{"host":"zero.example.test","port":0}
{"host":"high.example.test","port":65536}
{"host":"negative.example.test","port":-1}
{"host":"","ip":"","port":80}
{"host":"valid.example.test","port":22}
{"host":
`,
			wantServices: []graph.Service{
				{AssetValue: "valid.example.test", Protocol: "tcp", Port: 22},
			},
			wantDiagnostics: parseDiagnostics{
				malformedLines:     2,
				invalidPorts:       3,
				missingAssetValues: 1,
			},
		},
		{
			name:            "empty input produces no services",
			fixture:         "",
			wantServices:    nil,
			wantDiagnostics: parseDiagnostics{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			services, diagnostics, err := parseJSONLines(strings.NewReader(test.fixture))
			if err != nil {
				t.Fatalf("parseJSONLines() error = %v", err)
			}
			if !reflect.DeepEqual(services, test.wantServices) {
				t.Fatalf("parseJSONLines() services = %#v, want %#v", services, test.wantServices)
			}
			if diagnostics != test.wantDiagnostics {
				t.Fatalf("parseJSONLines() diagnostics = %#v, want %#v", diagnostics, test.wantDiagnostics)
			}
		})
	}
}

func TestEngineRunWithFixtureBinary(t *testing.T) {
	fixtureDirectory := t.TempDir()
	writeExecutableFixture(t, fixtureDirectory, "naabu", `#!/bin/sh
: > "${NAABU_ARGS_FILE}"
for arg in "$@"; do
    printf '%s\n' "$arg" >> "${NAABU_ARGS_FILE}"
done
printf 'fixture diagnostic\n' >&2
printf '%s\n' \
    '{"host":"api.example.test","ip":"192.0.2.50","port":443,"protocol":"tcp"}' \
    '{"host":"","ip":"192.0.2.51","port":53,"protocol":"udp","extra":true}' \
    '{"host":"invalid.example.test","port":70000}' \
    'not-json'
`)
	t.Setenv("PATH", fixtureDirectory+string(os.PathListSeparator)+os.Getenv("PATH"))

	tests := []struct {
		name     string
		targets  []string
		config   discovery.EngineConfig
		wantArgs []string
	}{
		{
			name:     "single target uses conservative defaults",
			targets:  []string{"example.test"},
			config:   nil,
			wantArgs: []string{"-json", "-silent", "-host", "example.test"},
		},
		{
			name:    "multiple targets and explicit scan controls",
			targets: []string{"example.test", "192.0.2.0/28"},
			config: &Config{
				Ports:     "80,443,8000-8010",
				Rate:      150,
				Timeout:   1500 * time.Millisecond,
				ExtraArgs: []string{"-retries", "1"},
			},
			wantArgs: []string{
				"-p", "80,443,8000-8010",
				"-rate", "150",
				"-timeout", "1500",
				"-retries", "1",
				"-json", "-silent",
				"-host", "example.test",
				"-host", "192.0.2.0/28",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			argsFile := filepath.Join(t.TempDir(), "args")
			t.Setenv("NAABU_ARGS_FILE", argsFile)

			result, err := (Engine{}).Run(context.Background(), test.targets, test.config)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			wantServices := []graph.Service{
				{AssetValue: "api.example.test", Protocol: "tcp", Port: 443},
				{AssetValue: "192.0.2.51", Protocol: "udp", Port: 53},
			}
			if !reflect.DeepEqual(result.Output.Services, wantServices) {
				t.Errorf("Run() services = %#v, want %#v", result.Output.Services, wantServices)
			}
			if !strings.Contains(result.Stderr, "fixture diagnostic") {
				t.Errorf("Run() stderr = %q, want fixture diagnostic", result.Stderr)
			}
			if !strings.Contains(result.Stderr, "malformed JSON lines: count=1") {
				t.Errorf("Run() stderr = %q, want malformed line count", result.Stderr)
			}
			if !strings.Contains(result.Stderr, "invalid ports: count=1") {
				t.Errorf("Run() stderr = %q, want invalid port count", result.Stderr)
			}

			argsBytes, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatalf("read fixture arguments: %v", err)
			}
			gotArgs := strings.Split(strings.TrimSpace(string(argsBytes)), "\n")
			if !reflect.DeepEqual(gotArgs, test.wantArgs) {
				t.Errorf("naabu args = %#v, want %#v", gotArgs, test.wantArgs)
			}
			if test.config == nil && containsAllPorts(gotArgs) {
				t.Errorf("naabu default args request all ports: %#v", gotArgs)
			}
		})
	}
}

func TestRunnerSkipsMissingNaabuBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tests := []struct {
		name       string
		engine     discovery.Engine
		wantStatus discovery.EngineStatus
	}{
		{
			name:       "naabu is unavailable",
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
			if report.Binary != "naabu" {
				t.Errorf("binary = %q, want naabu", report.Binary)
			}
			if !strings.Contains(report.Reason, "naabu") {
				t.Errorf("reason = %q, want missing naabu diagnostic", report.Reason)
			}
			if len(summary.Output.Services) != 0 {
				t.Errorf("len(summary.Output.Services) = %d, want 0", len(summary.Output.Services))
			}
		})
	}
}

func containsAllPorts(args []string) bool {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == "-p" && args[index+1] == "-" {
			return true
		}
	}

	return false
}

func writeExecutableFixture(t *testing.T, directory, name, contents string) {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
		t.Fatalf("write executable fixture %q: %v", name, err)
	}
}

// Resolvers are how an operator points a scan at their own DNS. A port scan
// of a private zone that quietly used public resolvers would scan nothing.
func TestBuildArgsCarriesResolvers(t *testing.T) {
	args := buildArgs([]string{"internal.test"}, Config{
		Resolvers: []string{"10.0.0.53", "10.0.0.54"},
	})

	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-r 10.0.0.53,10.0.0.54") {
		t.Errorf("naabu args = %q, want the configured resolvers", joined)
	}
}
