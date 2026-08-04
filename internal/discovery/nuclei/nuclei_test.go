// SPDX-License-Identifier: Apache-2.0

package nuclei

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
		{name: "engine name", got: (Engine{}).Name(), want: "nuclei"},
		{name: "binary name", got: (Engine{}).BinaryName(), want: "nuclei"},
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
		Timeout:   2 * time.Second,
		Tags:      []string{"http", "ssl"},
		Severity:  "medium,high,critical",
		ExtraArgs: []string{"-rate-limit", "10"},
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
		{name: "other type is rejected", input: "invalid", wantErr: "nuclei config has type string"},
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

func TestBuildArgsKeepsSafetyControls(t *testing.T) {
	tests := []struct {
		name   string
		config Config
		want   []string
	}{
		{
			name: "zero config uses only required safe options",
			want: []string{
				"-exclude-tags", "intrusive,dos,fuzz,fuzzing,brute-force",
				"-disable-update-check",
				"-jsonl", "-silent",
				"-l", "/tmp/targets",
			},
		},
		{
			name: "filters and extras retain required safe options in order",
			config: Config{
				Timeout:   1501 * time.Millisecond,
				Tags:      []string{"http", "ssl"},
				Severity:  "medium,high,critical",
				ExtraArgs: []string{"-rate-limit", "10"},
			},
			want: []string{
				"-timeout", "2",
				"-tags", "http,ssl",
				"-severity", "medium,high,critical",
				"-exclude-tags", "intrusive,dos,fuzz,fuzzing,brute-force",
				"-disable-update-check",
				"-rate-limit", "10",
				"-jsonl", "-silent",
				"-l", "/tmp/targets",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := buildArgs("/tmp/targets", "", test.config)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("buildArgs() = %#v, want %#v", got, test.want)
			}
			assertRequiredSafetyArgs(t, got)
		})
	}
}

func TestParseJSONLines(t *testing.T) {
	tests := []struct {
		name            string
		fixture         string
		wantFindings    []graph.Finding
		wantDiagnostics parseDiagnostics
	}{
		{
			name: "maps ordered kinds fields CVE forms assets and ports without deduplication",
			fixture: `{"template-id":"cve-array","matched-at":"https://cve.example.test/proof","host":" cve.example.test ","ip":"192.0.2.70","port":443,"type":"http","info":{"name":"CVE array title","severity":"high","tags":["takeover"],"classification":{"cve-id":[" "," cve-2026-1234 ","CVE-2026-9999"]}},"unknown":{"nested":true}}
{"template-id":"cve-string","matched-at":"https://cve-string.example.test:8443","host":"cve-string.example.test","port":"8443","info":{"name":"CVE string title","severity":"critical","tags":["panel"],"classification":{"cve-id":"CVE-2026-5678"}}}
{"template-id":"takeover-template","matched-at":"https://takeover.example.test","host":"takeover.example.test","port":444,"info":{"name":"Takeover title","severity":"high","tags":["panel","TakeOver"],"classification":{}}}
{"template-id":"weak-template","matched-at":"https://weak.example.test/login","host":"weak.example.test","info":{"name":"Weak credentials title","severity":"medium","tags":["secret","WEAK-CREDENTIALS"]}}
{"template-id":"leak-template","matched-at":"http://leak.example.test/data","host":"leak.example.test","info":{"name":"Leak title","severity":"medium","tags":["tls","Disclosure"]}}
{"template-id":"tls-template","matched-at":"https://tls.example.test:9443/check","host":"tls.example.test","info":{"name":"TLS title","severity":"low","tags":["misconfig","SSL"]}}
{"template-id":"misconfig-template","matched-at":"http://misconfig.example.test:8080","host":"misconfig.example.test","port":8080,"info":{"name":"Misconfig title","severity":"low","tags":["panel","MisConfiguration"]}}
{"template-id":"panel-template","matched-at":"http://panel.example.test/admin","host":"","info":{"name":"Panel title","severity":"info","tags":["PANEL"]},"extra":true}
{"template-id":"info-template","matched-at":"info.example.test","host":"info.example.test","info":{"name":"Info title","severity":"unknown","tags":["technology"]}}
{"template-id":"info-template","matched-at":"info.example.test","host":"info.example.test","info":{"name":"Info title","severity":"unknown","tags":["technology"]}}
`,
			wantFindings: []graph.Finding{
				{
					AssetValue:   "cve.example.test",
					Kind:         graph.FindingKindCVE,
					Template:     "cve-array",
					CVE:          " cve-2026-1234 ",
					Port:         443,
					Title:        "CVE array title",
					Severity:     "high",
					SourceEngine: "nuclei",
					MatchedAt:    "https://cve.example.test/proof",
				},
				{
					AssetValue:   "cve-string.example.test",
					Kind:         graph.FindingKindCVE,
					Template:     "cve-string",
					CVE:          "CVE-2026-5678",
					Port:         8443,
					Title:        "CVE string title",
					Severity:     "critical",
					SourceEngine: "nuclei",
					MatchedAt:    "https://cve-string.example.test:8443",
				},
				{
					AssetValue:   "takeover.example.test",
					Kind:         graph.FindingKindTakeover,
					Template:     "takeover-template",
					Port:         444,
					Title:        "Takeover title",
					Severity:     "high",
					SourceEngine: "nuclei",
					MatchedAt:    "https://takeover.example.test",
				},
				{
					AssetValue:   "weak.example.test",
					Kind:         graph.FindingKindWeakCred,
					Template:     "weak-template",
					Port:         443,
					Title:        "Weak credentials title",
					Severity:     "medium",
					SourceEngine: "nuclei",
					MatchedAt:    "https://weak.example.test/login",
				},
				{
					AssetValue:   "leak.example.test",
					Kind:         graph.FindingKindLeakedSecret,
					Template:     "leak-template",
					Port:         80,
					Title:        "Leak title",
					Severity:     "medium",
					SourceEngine: "nuclei",
					MatchedAt:    "http://leak.example.test/data",
				},
				{
					AssetValue:   "tls.example.test",
					Kind:         graph.FindingKindDeprecatedTLS,
					Template:     "tls-template",
					Port:         9443,
					Title:        "TLS title",
					Severity:     "low",
					SourceEngine: "nuclei",
					MatchedAt:    "https://tls.example.test:9443/check",
				},
				{
					AssetValue:   "misconfig.example.test",
					Kind:         graph.FindingKindMisconfig,
					Template:     "misconfig-template",
					Port:         8080,
					Title:        "Misconfig title",
					Severity:     "low",
					SourceEngine: "nuclei",
					MatchedAt:    "http://misconfig.example.test:8080",
				},
				{
					AssetValue:   "panel.example.test",
					Kind:         graph.FindingKindExposedService,
					Template:     "panel-template",
					Port:         80,
					Title:        "Panel title",
					Severity:     "info",
					SourceEngine: "nuclei",
					MatchedAt:    "http://panel.example.test/admin",
				},
				{
					AssetValue:   "info.example.test",
					Kind:         graph.FindingKindInfo,
					Template:     "info-template",
					Title:        "Info title",
					Severity:     "unknown",
					SourceEngine: "nuclei",
					MatchedAt:    "info.example.test",
				},
				{
					AssetValue:   "info.example.test",
					Kind:         graph.FindingKindInfo,
					Template:     "info-template",
					Title:        "Info title",
					Severity:     "unknown",
					SourceEngine: "nuclei",
					MatchedAt:    "info.example.test",
				},
			},
		},
		{
			name: "counts blank malformed missing-asset and invalid-port records",
			fixture: `
   
not-json
{"host":
{"template-id":"missing-asset","host":" ","matched-at":"","port":80}
{"template-id":"high-port","host":"high.example.test","port":65536}
{"template-id":"bad-port","host":"bad.example.test","port":"bad"}
{"template-id":"zero-port","host":"zero.example.test","port":0}
{"template-id":"negative-port","host":"negative.example.test","port":-1}
{"template-id":"object-port","host":"object.example.test","port":{"value":443}}
{"template-id":"valid-after-errors","host":"valid.example.test","port":null,"matched-at":"https://valid.example.test/path","info":{"name":"Valid","severity":"info","tags":[]},"unknown":true}
`,
			wantFindings: []graph.Finding{{
				AssetValue:   "valid.example.test",
				Kind:         graph.FindingKindInfo,
				Template:     "valid-after-errors",
				Port:         443,
				Title:        "Valid",
				Severity:     "info",
				SourceEngine: "nuclei",
				MatchedAt:    "https://valid.example.test/path",
			}},
			wantDiagnostics: parseDiagnostics{
				malformedLines:     4,
				invalidPorts:       5,
				missingAssetValues: 1,
			},
		},
		{
			name:            "empty input produces no findings or diagnostics",
			fixture:         "",
			wantFindings:    nil,
			wantDiagnostics: parseDiagnostics{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			findings, diagnostics, err := parseJSONLines(strings.NewReader(test.fixture))
			if err != nil {
				t.Fatalf("parseJSONLines() error = %v", err)
			}
			if !reflect.DeepEqual(findings, test.wantFindings) {
				t.Fatalf("parseJSONLines() findings = %#v, want %#v", findings, test.wantFindings)
			}
			if diagnostics != test.wantDiagnostics {
				t.Fatalf("parseJSONLines() diagnostics = %#v, want %#v", diagnostics, test.wantDiagnostics)
			}
		})
	}
}

func TestEngineRunWithFixtureBinary(t *testing.T) {
	fixtureDirectory := t.TempDir()
	writeExecutableFixture(t, fixtureDirectory, "nuclei", `#!/bin/sh
: > "${NUCLEI_ARGS_FILE}"
list_file=''
previous=''
for arg in "$@"; do
    printf '%s\n' "$arg" >> "${NUCLEI_ARGS_FILE}"
    if [ "$previous" = "-l" ]; then
        list_file="$arg"
    fi
    previous="$arg"
done
printf '%s\n' 'fixture diagnostic' '<targets>' >&2
cat "$list_file" >&2
printf '%s\n' '</targets>' >&2
printf '%s\n' \
    '{"template-id":"fixture-cve","matched-at":"https://api.example.test/check","host":"api.example.test","info":{"name":"Fixture CVE","severity":"high","tags":["takeover"],"classification":{"cve-id":"CVE-2026-7000"}}}' \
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
			name:    "single target uses safe defaults",
			targets: []string{"https://api.example.test"},
			config:  nil,
			wantArgsPrefix: []string{
				"-exclude-tags", "intrusive,dos,fuzz,fuzzing,brute-force",
				"-disable-update-check",
				"-jsonl", "-silent",
			},
		},
		{
			name:    "multiple targets retain safety with configured filters",
			targets: []string{"https://api.example.test", "192.0.2.71:8443"},
			config: &Config{
				Timeout:   1500 * time.Millisecond,
				Tags:      []string{"http", "ssl"},
				Severity:  "high,critical",
				ExtraArgs: []string{"-rate-limit", "10"},
			},
			wantArgsPrefix: []string{
				"-timeout", "2",
				"-tags", "http,ssl",
				"-severity", "high,critical",
				"-exclude-tags", "intrusive,dos,fuzz,fuzzing,brute-force",
				"-disable-update-check",
				"-rate-limit", "10",
				"-jsonl", "-silent",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			argsFile := filepath.Join(t.TempDir(), "args")
			t.Setenv("NUCLEI_ARGS_FILE", argsFile)

			result, err := (Engine{}).Run(context.Background(), test.targets, test.config)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			wantFindings := []graph.Finding{{
				AssetValue:   "api.example.test",
				Kind:         graph.FindingKindCVE,
				Template:     "fixture-cve",
				CVE:          "CVE-2026-7000",
				Port:         443,
				Title:        "Fixture CVE",
				Severity:     "high",
				SourceEngine: "nuclei",
				MatchedAt:    "https://api.example.test/check",
			}}
			if !reflect.DeepEqual(result.Output.Findings, wantFindings) {
				t.Errorf("Run() findings = %#v, want %#v", result.Output.Findings, wantFindings)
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
			if len(gotArgs) != len(test.wantArgsPrefix)+2 {
				t.Fatalf("nuclei args = %#v, want %d arguments", gotArgs, len(test.wantArgsPrefix)+2)
			}
			if !reflect.DeepEqual(gotArgs[:len(test.wantArgsPrefix)], test.wantArgsPrefix) {
				t.Errorf(
					"nuclei args prefix = %#v, want %#v",
					gotArgs[:len(test.wantArgsPrefix)],
					test.wantArgsPrefix,
				)
			}
			assertRequiredSafetyArgs(t, gotArgs)
			if gotArgs[len(gotArgs)-2] != "-l" {
				t.Errorf("nuclei args = %#v, want trailing -l <path>", gotArgs)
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
	writeExecutableFixture(t, fixtureDirectory, "nuclei", `#!/bin/sh
: > "${NUCLEI_MARKER_FILE}"
`)
	t.Setenv("PATH", fixtureDirectory+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NUCLEI_MARKER_FILE", markerFile)

	result, err := (Engine{}).Run(context.Background(), nil, "unused invalid config")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if !reflect.DeepEqual(result, discovery.EngineResult{}) {
		t.Fatalf("Run() result = %#v, want empty result", result)
	}
	if _, err := os.Stat(markerFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("nuclei process started for empty targets, marker stat error = %v", err)
	}
}

func TestRunnerSkipsMissingNucleiBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tests := []struct {
		name       string
		engine     discovery.Engine
		wantStatus discovery.EngineStatus
	}{
		{
			name:       "nuclei is unavailable",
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
			if report.Binary != "nuclei" {
				t.Errorf("binary = %q, want nuclei", report.Binary)
			}
			if !strings.Contains(report.Reason, "nuclei") {
				t.Errorf("reason = %q, want missing nuclei diagnostic", report.Reason)
			}
			if len(summary.Output.Findings) != 0 {
				t.Errorf("len(summary.Output.Findings) = %d, want 0", len(summary.Output.Findings))
			}
		})
	}
}

func assertRequiredSafetyArgs(t *testing.T, args []string) {
	t.Helper()

	excludeIndex := argumentIndex(args, "-exclude-tags")
	if excludeIndex < 0 || excludeIndex+1 >= len(args) {
		t.Fatalf("nuclei args = %#v, want -exclude-tags value", args)
	}
	if args[excludeIndex+1] != dangerousExcludeTags {
		t.Fatalf(
			"nuclei -exclude-tags = %q, want %q",
			args[excludeIndex+1],
			dangerousExcludeTags,
		)
	}
	for _, required := range []string{"-disable-update-check", "-jsonl", "-silent"} {
		if argumentIndex(args, required) < 0 {
			t.Fatalf("nuclei args = %#v, want required %q", args, required)
		}
	}
	if argumentIndex(args, "-code") >= 0 {
		t.Fatalf("nuclei args enable code templates: %#v", args)
	}
}

func argumentIndex(args []string, want string) int {
	for index, arg := range args {
		if arg == want {
			return index
		}
	}

	return -1
}

func writeExecutableFixture(t *testing.T, directory, name, contents string) {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
		t.Fatalf("write executable fixture %q: %v", name, err)
	}
}

// TestResolversAreWrittenToAFile: nuclei takes resolvers as a file, and a
// scan of a private zone that silently used public ones would report a clean
// result for a host it never reached — which reads exactly like a host with
// nothing wrong.
func TestResolversAreWrittenToAFile(t *testing.T) {
	directory := t.TempDir()
	argsFile := filepath.Join(directory, "args")
	copyFile := filepath.Join(directory, "resolvers")
	writeExecutableFixture(t, directory, "nuclei", `#!/bin/sh
previous=""
for arg in "$@"; do
    printf '%s\n' "$arg" >> "${NUCLEI_ARGS_FILE}"
    if [ "$previous" = "-r" ]; then cp "$arg" "${NUCLEI_RESOLVERS_COPY}"; fi
    previous="$arg"
done
`)
	t.Setenv("PATH", directory+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NUCLEI_ARGS_FILE", argsFile)
	t.Setenv("NUCLEI_RESOLVERS_COPY", copyFile)

	if _, err := (Engine{}).Run(
		context.Background(),
		[]string{"https://api.example.test"},
		Config{Resolvers: []string{"10.0.0.53", "10.0.0.54"}},
	); err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	recorded, err := os.ReadFile(copyFile)
	if err != nil {
		t.Fatalf("read the resolver file nuclei was given: %v", err)
	}
	if strings.TrimSpace(string(recorded)) != "10.0.0.53\n10.0.0.54" {
		t.Errorf("resolver file = %q, want both resolvers, one per line", recorded)
	}

	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read fixture arguments: %v", err)
	}
	// The spilled file is the engine's to clean up.
	for _, line := range strings.Split(strings.TrimSpace(string(args)), "\n") {
		if strings.Contains(line, "surfacematrix-nuclei-resolvers-") {
			if _, statErr := os.Stat(line); !os.IsNotExist(statErr) {
				t.Errorf("resolver file %q outlived the scan: %v", line, statErr)
			}
		}
	}
}

// TestOutOfBandCollaboratorConfiguration covers the checks a target confirms
// by calling back.
//
// The default collaborators are public: a callback carries the target's name
// to somebody else's server, and needs egress the scanned network may not
// have. Both alternatives — a self-hosted collaborator, or skipping those
// templates and saying so — have to reach the engine.
func TestOutOfBandCollaboratorConfiguration(t *testing.T) {
	testCases := []struct {
		name   string
		config Config
		want   []string
		absent []string
	}{
		{
			name:   "a self-hosted collaborator is used",
			config: Config{InteractshServer: "https://oast.range:8443"},
			want:   []string{"-iserver", "https://oast.range:8443"},
			absent: []string{"-no-interactsh"},
		},
		{
			name: "an authenticated collaborator carries its token",
			config: Config{
				InteractshServer: "https://oast.range:8443",
				InteractshToken:  "s3cret",
			},
			want: []string{"-iserver", "https://oast.range:8443", "-itoken", "s3cret"},
		},
		{
			name:   "out-of-band checks can be skipped instead",
			config: Config{DisableInteractsh: true},
			want:   []string{"-no-interactsh"},
			absent: []string{"-iserver"},
		},
		{
			// A collaborator and a skip together is a contradiction; the
			// collaborator wins, because it is the one that keeps the check.
			name: "a configured collaborator outranks the skip",
			config: Config{
				InteractshServer:  "https://oast.range:8443",
				DisableInteractsh: true,
			},
			want:   []string{"-iserver"},
			absent: []string{"-no-interactsh"},
		},
		{
			name:   "nothing configured leaves nuclei's own default alone",
			config: Config{},
			absent: []string{"-iserver", "-itoken", "-no-interactsh"},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			joined := strings.Join(buildArgs("/tmp/targets", "", testCase.config), " ")
			for _, want := range testCase.want {
				if !strings.Contains(joined, want) {
					t.Errorf("args = %q, want %q", joined, want)
				}
			}
			for _, absent := range testCase.absent {
				if strings.Contains(joined, absent) {
					t.Errorf("args = %q, want no %q", joined, absent)
				}
			}
		})
	}
}

// TestRateLimitIsPerHostWhenAsked: what matters to whoever is being scanned
// is the traffic they receive, not the total the scan sends. nuclei can pace
// each host separately, so it is asked to.
func TestRateLimitIsPerHostWhenAsked(t *testing.T) {
	perHost := strings.Join(
		buildArgs("/tmp/targets", "", Config{RateLimit: 10, PerHostRateLimit: true}), " ")
	if !strings.Contains(perHost, "-rl 10") || !strings.Contains(perHost, "-per-host-rate-limit") {
		t.Errorf("args = %q, want a per-host rate limit", perHost)
	}

	global := strings.Join(buildArgs("/tmp/targets", "", Config{RateLimit: 10}), " ")
	if !strings.Contains(global, "-rl 10") || strings.Contains(global, "-per-host-rate-limit") {
		t.Errorf("args = %q, want a global rate limit", global)
	}

	if strings.Contains(strings.Join(buildArgs("/tmp/targets", "", Config{}), " "), "-rl") {
		t.Error("an unset rate limit still passed -rl")
	}
}
