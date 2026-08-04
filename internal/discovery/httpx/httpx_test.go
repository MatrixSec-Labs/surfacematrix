// SPDX-License-Identifier: Apache-2.0

package httpx

import (
	"context"
	"errors"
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
		{name: "engine name", got: (Engine{}).Name(), want: "httpx"},
		{name: "binary name", got: (Engine{}).BinaryName(), want: "httpx"},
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
	config := Config{Timeout: 2 * time.Second, ExtraArgs: []string{"-follow-redirects"}}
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
		{name: "other type is rejected", input: "invalid", wantErr: "httpx config has type string"},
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

func TestBuildArgs(t *testing.T) {
	tests := []struct {
		name   string
		config Config
		want   []string
	}{
		{
			name: "zero config adds only required options",
			want: []string{"-json", "-silent", "-tech-detect", "-l", "/tmp/targets"},
		},
		{
			name: "timeout rounds up before extra and required options",
			config: Config{
				Timeout:   1501 * time.Millisecond,
				ExtraArgs: []string{"-follow-redirects", "-probe"},
			},
			want: []string{
				"-timeout", "2",
				"-follow-redirects", "-probe",
				"-json", "-silent", "-tech-detect",
				"-l", "/tmp/targets",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := buildArgs("/tmp/targets", test.config)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("buildArgs() = %#v, want %#v", got, test.want)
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
			name: "web and TLS metadata tolerate version variants and preserve collections",
			fixture: `{"input":" api.example.test ","host":"ignored.example.test","port":443,"scheme":"HTTPS","url":"https://api.example.test","status_code":200,"title":"API","webserver":"nginx","tech":["Go","HSTS","Go"],"tls":{"issuer_dn":"CN=Test Issuer","subject_dn":"CN=api.example.test","subject_an":["api.example.test","www.example.test"],"not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"},"unknown":{"nested":true}}
{"input":"","host":" 192.0.2.60 ","port":"80","scheme":"HTTP","url":"http://192.0.2.60","status_code":204,"title":"","webserver":"fixture","tech":null}
{"input":"fallback.example.test","port":"8443","scheme":"https","url":"https://fallback.example.test:8443","tls":{"issuer_cn":"Fallback Issuer","subject_cn":"fallback.example.test","subject_an":["fallback.example.test"]}}
{"input":"api.example.test","port":443,"scheme":"https","url":"https://api.example.test/again"}
`,
			wantServices: []graph.Service{
				{
					AssetValue: "api.example.test",
					Protocol:   "tcp",
					Port:       443,
					HTTP: &graph.HTTPInfo{
						Scheme:       "https",
						URL:          "https://api.example.test",
						StatusCode:   200,
						Title:        "API",
						Webserver:    "nginx",
						Technologies: []string{"Go", "HSTS", "Go"},
						TLS: &graph.TLSInfo{
							Issuer:    "CN=Test Issuer",
							Subject:   "CN=api.example.test",
							SubjectAN: []string{"api.example.test", "www.example.test"},
							NotBefore: "2026-01-01T00:00:00Z",
							NotAfter:  "2027-01-01T00:00:00Z",
						},
					},
				},
				{
					AssetValue: "192.0.2.60",
					Protocol:   "tcp",
					Port:       80,
					HTTP: &graph.HTTPInfo{
						Scheme:     "http",
						URL:        "http://192.0.2.60",
						StatusCode: 204,
						Webserver:  "fixture",
					},
				},
				{
					AssetValue: "fallback.example.test",
					Protocol:   "tcp",
					Port:       8443,
					HTTP: &graph.HTTPInfo{
						Scheme: "https",
						URL:    "https://fallback.example.test:8443",
						TLS: &graph.TLSInfo{
							Issuer:    "Fallback Issuer",
							Subject:   "fallback.example.test",
							SubjectAN: []string{"fallback.example.test"},
						},
					},
				},
				{
					AssetValue: "api.example.test",
					Protocol:   "tcp",
					Port:       443,
					HTTP: &graph.HTTPInfo{
						Scheme: "https",
						URL:    "https://api.example.test/again",
					},
				},
			},
		},
		{
			name: "missing ports are inferred while malformed and invalid records are classified",
			fixture: `
not-json
   
{"input":"scheme.example.test","scheme":"HTTP","url":"http://scheme.example.test"}
{"input":"url.example.test","url":"https://url.example.test","unknown":true}
{"input":"unknown-scheme.example.test","scheme":"ws","url":"ws://unknown-scheme.example.test"}
{"input":"high.example.test","port":65536}
{"input":"bad.example.test","port":"bad"}
{"input":"zero.example.test","port":0}
{"input":" ","host":" ","port":80}
{"input":"unknown.example.test","port":8080,"scheme":"http","extra":{"nested":true}}
{"input":
`,
			wantServices: []graph.Service{
				{
					AssetValue: "scheme.example.test",
					Protocol:   "tcp",
					Port:       80,
					HTTP: &graph.HTTPInfo{
						Scheme: "http",
						URL:    "http://scheme.example.test",
					},
				},
				{
					AssetValue: "url.example.test",
					Protocol:   "tcp",
					Port:       443,
					HTTP: &graph.HTTPInfo{
						URL: "https://url.example.test",
					},
				},
				{
					AssetValue: "unknown-scheme.example.test",
					Protocol:   "tcp",
					Port:       0,
					HTTP: &graph.HTTPInfo{
						Scheme: "ws",
						URL:    "ws://unknown-scheme.example.test",
					},
				},
				{
					AssetValue: "unknown.example.test",
					Protocol:   "tcp",
					Port:       8080,
					HTTP: &graph.HTTPInfo{
						Scheme: "http",
					},
				},
			},
			wantDiagnostics: parseDiagnostics{
				malformedLines:     4,
				invalidPorts:       3,
				missingAssetValues: 1,
				missingPorts:       1,
			},
		},
		{
			name:            "empty input produces no services or diagnostics",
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
	writeExecutableFixture(t, fixtureDirectory, "httpx", `#!/bin/sh
: > "${HTTPX_ARGS_FILE}"
list_file=''
previous=''
for arg in "$@"; do
    printf '%s\n' "$arg" >> "${HTTPX_ARGS_FILE}"
    if [ "$previous" = "-l" ]; then
        list_file="$arg"
    fi
    previous="$arg"
done
printf '%s\n' 'fixture diagnostic' '<targets>' >&2
cat "$list_file" >&2
printf '%s\n' '</targets>' >&2
printf '%s\n' \
    '{"input":"api.example.test","port":443,"scheme":"https","url":"https://api.example.test","status_code":200,"tech":["fixture"],"tls":{"issuer_cn":"Fixture Issuer","subject_cn":"api.example.test"}}' \
    'not-json'
`)
	t.Setenv("PATH", fixtureDirectory+string(os.PathListSeparator)+os.Getenv("PATH"))

	tests := []struct {
		name           string
		targets        []string
		config         discovery.EngineConfig
		wantArgsPrefix []string
	}{
		{
			name:           "single target uses conservative defaults",
			targets:        []string{"example.test"},
			config:         nil,
			wantArgsPrefix: []string{"-json", "-silent"},
		},
		{
			name:    "multiple targets use rounded timeout and extra arguments",
			targets: []string{"example.test", "192.0.2.61:8443"},
			config: &Config{
				Timeout:   1500 * time.Millisecond,
				ExtraArgs: []string{"-follow-redirects"},
			},
			wantArgsPrefix: []string{
				"-timeout", "2",
				"-follow-redirects",
				"-json", "-silent",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			argsFile := filepath.Join(t.TempDir(), "args")
			t.Setenv("HTTPX_ARGS_FILE", argsFile)

			result, err := (Engine{}).Run(context.Background(), test.targets, test.config)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			wantServices := []graph.Service{{
				AssetValue: "api.example.test",
				Protocol:   "tcp",
				Port:       443,
				HTTP: &graph.HTTPInfo{
					Scheme:       "https",
					URL:          "https://api.example.test",
					StatusCode:   200,
					Technologies: []string{"fixture"},
					TLS: &graph.TLSInfo{
						Issuer:  "Fixture Issuer",
						Subject: "api.example.test",
					},
				},
			}}
			if !reflect.DeepEqual(result.Output.Services, wantServices) {
				t.Errorf("Run() services = %#v, want %#v", result.Output.Services, wantServices)
			}
			targetBlock := "<targets>\n" + strings.Join(test.targets, "\n") + "\n</targets>\n"
			if !strings.Contains(result.Stderr, targetBlock) {
				t.Errorf("Run() stderr = %q, want target-file contents %q", result.Stderr, targetBlock)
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
			// The prefix, then -tech-detect, then -l and the target file.
			wantArgumentCount := len(test.wantArgsPrefix) + 3
			if len(gotArgs) != wantArgumentCount {
				t.Fatalf("httpx args = %#v, want %d arguments", gotArgs, wantArgumentCount)
			}
			if !reflect.DeepEqual(gotArgs[:len(test.wantArgsPrefix)], test.wantArgsPrefix) {
				t.Errorf(
					"httpx args prefix = %#v, want %#v",
					gotArgs[:len(test.wantArgsPrefix)],
					test.wantArgsPrefix,
				)
			}
			if gotArgs[len(gotArgs)-2] != "-l" {
				t.Errorf("httpx args = %#v, want trailing -l <path>", gotArgs)
			}
			targetFilePath := gotArgs[len(gotArgs)-1]
			if _, err := os.Stat(targetFilePath); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("temporary target file %q remains after Run(), stat error = %v", targetFilePath, err)
			}
		})
	}
}

func TestEngineRunWithNoTargetsDoesNotStartProcess(t *testing.T) {
	fixtureDirectory := t.TempDir()
	markerFile := filepath.Join(t.TempDir(), "started")
	writeExecutableFixture(t, fixtureDirectory, "httpx", `#!/bin/sh
: > "${HTTPX_MARKER_FILE}"
`)
	t.Setenv("PATH", fixtureDirectory+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HTTPX_MARKER_FILE", markerFile)

	result, err := (Engine{}).Run(context.Background(), nil, "unused invalid config")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if !reflect.DeepEqual(result, discovery.EngineResult{}) {
		t.Fatalf("Run() result = %#v, want empty result", result)
	}
	if _, err := os.Stat(markerFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("httpx process started for empty targets, marker stat error = %v", err)
	}
}

func TestRunnerSkipsMissingHTTPXBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tests := []struct {
		name       string
		engine     discovery.Engine
		wantStatus discovery.EngineStatus
	}{
		{
			name:       "httpx is unavailable",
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
			if report.Binary != "httpx" {
				t.Errorf("binary = %q, want httpx", report.Binary)
			}
			if !strings.Contains(report.Reason, "httpx") {
				t.Errorf("reason = %q, want missing httpx diagnostic", report.Reason)
			}
			if len(summary.Output.Services) != 0 {
				t.Errorf("len(summary.Output.Services) = %d, want 0", len(summary.Output.Services))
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

// See the equivalent naabu test: a web probe that resolves names somewhere
// else is probing somebody else's hosts.
func TestBuildArgsCarriesResolvers(t *testing.T) {
	args := buildArgs("/tmp/targets", Config{
		Resolvers: []string{"10.0.0.53"},
	})

	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-r 10.0.0.53") {
		t.Errorf("httpx args = %q, want the configured resolver", joined)
	}
}

// TestBuildArgsCarriesRateLimit: politeness is enforced by the engine, so the
// limit has to actually reach it. A scan that trips somebody's abuse
// detection ends the engagement more surely than a missed finding would.
func TestBuildArgsCarriesRateLimit(t *testing.T) {
	joined := strings.Join(buildArgs("/tmp/targets", Config{RateLimit: 25}), " ")
	if !strings.Contains(joined, "-rl 25") {
		t.Errorf("httpx args = %q, want the rate limit", joined)
	}

	// Zero means "leave the engine on its own default" rather than "no
	// requests at all".
	if strings.Contains(strings.Join(buildArgs("/tmp/targets", Config{}), " "), "-rl") {
		t.Error("an unset rate limit still passed -rl")
	}
}
