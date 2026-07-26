// SPDX-License-Identifier: Apache-2.0

package dnsx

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
		{name: "engine name", got: (Engine{}).Name(), want: "dnsx"},
		{name: "binary name", got: (Engine{}).BinaryName(), want: "dnsx"},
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
	config := Config{Timeout: 2 * time.Second, ExtraArgs: []string{"-retry", "1"}}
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
		{name: "other type is rejected", input: "invalid", wantErr: "dnsx config has type string"},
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
		wantAssets      []graph.Asset
		wantRelations   []graph.AssetRelationship
		wantDiagnostics parseDiagnostics
	}{
		{
			name: "A and AAAA records tolerate CNAME and unknown fields",
			fixture: `{"host":"api.example.test","a":["192.0.2.10"],"aaaa":["2001:db8::10"],"cname":["edge.example.test"],"unknown":{"nested":true}}
{"host":"empty.example.test","a":["","not-an-ip"],"aaaa":[]}
`,
			wantAssets: []graph.Asset{
				{Value: "192.0.2.10"},
				{Value: "2001:db8::10"},
			},
			wantRelations: []graph.AssetRelationship{
				{
					SourceAssetValue: "api.example.test",
					TargetAssetValue: "192.0.2.10",
					RelType:          graph.RelTypeResolvesTo,
				},
				{
					SourceAssetValue: "api.example.test",
					TargetAssetValue: "2001:db8::10",
					RelType:          graph.RelTypeResolvesTo,
				},
			},
			wantDiagnostics: parseDiagnostics{invalidIPs: 2},
		},
		{
			name: "blank malformed and missing-host records are skipped",
			fixture: `
not-json
   
{"host":"","a":["192.0.2.20"]}
{"host":"valid.example.test","a":["192.0.2.21"]}
{"host":
`,
			wantAssets: []graph.Asset{{Value: "192.0.2.21"}},
			wantRelations: []graph.AssetRelationship{{
				SourceAssetValue: "valid.example.test",
				TargetAssetValue: "192.0.2.21",
				RelType:          graph.RelTypeResolvesTo,
			}},
			wantDiagnostics: parseDiagnostics{malformedLines: 2, missingHostRows: 1},
		},
		{
			name:            "empty input produces no graph output",
			fixture:         "",
			wantAssets:      nil,
			wantRelations:   nil,
			wantDiagnostics: parseDiagnostics{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assets, relationships, diagnostics, err := parseJSONLines(strings.NewReader(test.fixture))
			if err != nil {
				t.Fatalf("parseJSONLines() error = %v", err)
			}
			if !reflect.DeepEqual(assets, test.wantAssets) {
				t.Fatalf("parseJSONLines() assets = %#v, want %#v", assets, test.wantAssets)
			}
			if !reflect.DeepEqual(relationships, test.wantRelations) {
				t.Fatalf(
					"parseJSONLines() relationships = %#v, want %#v",
					relationships,
					test.wantRelations,
				)
			}
			if diagnostics != test.wantDiagnostics {
				t.Fatalf("parseJSONLines() diagnostics = %#v, want %#v", diagnostics, test.wantDiagnostics)
			}
		})
	}
}

func TestEngineRunWithFixtureBinary(t *testing.T) {
	fixtureDirectory := t.TempDir()
	// The fixture records the target list as well as the arguments. dnsx
	// takes hosts to resolve through -l; passing them as -d, which is the
	// bruteforce entry point, makes the real binary exit with "missing
	// wordlist" — and a fixture that accepts anything is exactly how that
	// went unnoticed.
	writeExecutableFixture(t, fixtureDirectory, "dnsx", `#!/bin/sh
: > "${DNSX_ARGS_FILE}"
previous=""
for arg in "$@"; do
    printf '%s\n' "$arg" >> "${DNSX_ARGS_FILE}"
    if [ "${previous}" = "-l" ]; then
        cp "$arg" "${DNSX_TARGETS_FILE}"
    fi
    previous="$arg"
done
printf 'fixture diagnostic\n' >&2
printf '%s\n' \
    '{"host":"api.example.test","a":["192.0.2.30"],"aaaa":["2001:db8::30"]}' \
    'not-json' \
    '{"host":"alias.example.test","cname":["api.example.test"],"extra":true}'
`)
	t.Setenv("PATH", fixtureDirectory+string(os.PathListSeparator)+os.Getenv("PATH"))

	tests := []struct {
		name        string
		targets     []string
		config      discovery.EngineConfig
		wantArgs    []string
		wantTargets []string
	}{
		{
			name:        "single target uses defaults",
			targets:     []string{"example.test"},
			config:      nil,
			wantArgs:    []string{"-json", "-silent", "-l"},
			wantTargets: []string{"example.test"},
		},
		{
			name:    "multiple targets and configured timeout",
			targets: []string{"example.test", "example.org"},
			config: &Config{
				Timeout:   1500 * time.Millisecond,
				ExtraArgs: []string{"-retry", "1"},
			},
			wantArgs: []string{
				"-timeout", "2",
				"-retry", "1",
				"-json", "-silent", "-l",
			},
			wantTargets: []string{"example.test", "example.org"},
		},
		{
			name:    "configured resolvers reach the engine",
			targets: []string{"internal.test"},
			config: &Config{
				Resolvers: []string{"10.0.0.53", "10.0.0.54"},
			},
			wantArgs: []string{
				"-r", "10.0.0.53,10.0.0.54",
				"-json", "-silent", "-l",
			},
			wantTargets: []string{"internal.test"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			workDirectory := t.TempDir()
			argsFile := filepath.Join(workDirectory, "args")
			targetsFile := filepath.Join(workDirectory, "targets")
			t.Setenv("DNSX_ARGS_FILE", argsFile)
			t.Setenv("DNSX_TARGETS_FILE", targetsFile)

			result, err := (Engine{}).Run(context.Background(), test.targets, test.config)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			wantAssets := []graph.Asset{
				{Value: "192.0.2.30"},
				{Value: "2001:db8::30"},
			}
			if !reflect.DeepEqual(result.Output.Assets, wantAssets) {
				t.Errorf("Run() assets = %#v, want %#v", result.Output.Assets, wantAssets)
			}
			wantRelationships := []graph.AssetRelationship{
				{
					SourceAssetValue: "api.example.test",
					TargetAssetValue: "192.0.2.30",
					RelType:          graph.RelTypeResolvesTo,
				},
				{
					SourceAssetValue: "api.example.test",
					TargetAssetValue: "2001:db8::30",
					RelType:          graph.RelTypeResolvesTo,
				},
			}
			if !reflect.DeepEqual(result.Output.Relationships, wantRelationships) {
				t.Errorf(
					"Run() relationships = %#v, want %#v",
					result.Output.Relationships,
					wantRelationships,
				)
			}
			if !strings.Contains(result.Stderr, "fixture diagnostic") {
				t.Errorf("Run() stderr = %q, want fixture diagnostic", result.Stderr)
			}
			if !strings.Contains(result.Stderr, "malformed JSON lines: count=1") {
				t.Errorf("Run() stderr = %q, want malformed line count", result.Stderr)
			}

			argsBytes, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatalf("read fixture arguments: %v", err)
			}
			gotArgs := strings.Split(strings.TrimSpace(string(argsBytes)), "\n")
			// The last argument is the temporary list file's path, which
			// changes every run.
			if len(gotArgs) != len(test.wantArgs)+1 {
				t.Fatalf("dnsx args = %#v, want %#v plus a list file", gotArgs, test.wantArgs)
			}
			if !reflect.DeepEqual(gotArgs[:len(test.wantArgs)], test.wantArgs) {
				t.Errorf("dnsx args = %#v, want %#v", gotArgs[:len(test.wantArgs)], test.wantArgs)
			}

			targetBytes, err := os.ReadFile(targetsFile)
			if err != nil {
				t.Fatalf("read fixture target list: %v", err)
			}
			gotTargets := strings.Split(strings.TrimSpace(string(targetBytes)), "\n")
			if !reflect.DeepEqual(gotTargets, test.wantTargets) {
				t.Errorf("dnsx target list = %#v, want %#v", gotTargets, test.wantTargets)
			}
			if _, err := os.Stat(gotArgs[len(gotArgs)-1]); !os.IsNotExist(err) {
				t.Errorf("the target list file outlived the scan: %v", err)
			}
		})
	}
}

func TestRunnerSkipsMissingDNSXBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tests := []struct {
		name       string
		engine     discovery.Engine
		wantStatus discovery.EngineStatus
	}{
		{
			name:       "dnsx is unavailable",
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
			if report.Binary != "dnsx" {
				t.Errorf("binary = %q, want dnsx", report.Binary)
			}
			if !strings.Contains(report.Reason, "dnsx") {
				t.Errorf("reason = %q, want missing dnsx diagnostic", report.Reason)
			}
			if len(summary.Output.Assets) != 0 {
				t.Errorf("len(summary.Output.Assets) = %d, want 0", len(summary.Output.Assets))
			}
			if len(summary.Output.Relationships) != 0 {
				t.Errorf(
					"len(summary.Output.Relationships) = %d, want 0",
					len(summary.Output.Relationships),
				)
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
