// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/httpx"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/naabu"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/nuclei"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/lifecycle"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize/feeds"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scan"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

// fakePipeline records what the command asked for and replays a canned result,
// so the CLI is tested without engines, network access or a real scan.
type fakePipeline struct {
	result       scan.Result
	err          error
	options      scan.Options
	backend      store.Store
	storeConfig  storeConfig
	triageConfig triage.Config
	targets      []string
	calls        int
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
		newTriage: func(config triage.Config) triage.Triage {
			pipeline.triageConfig = config

			return triage.Disabled{Reason: triage.SkipNotConfigured}
		},
		newStore: func(config storeConfig) (store.Store, error) {
			pipeline.storeConfig = config
			if pipeline.backend == nil {
				pipeline.backend = store.NewMemory(store.MemoryConfig{})
			}

			return pipeline.backend, nil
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
		Findings: []scan.ScannedFinding{{
			Record: graph.FindingRecord{
				Finding:     finding,
				DedupKey:    finding.DedupKey(),
				Sources:     []string{"nuclei"},
				Occurrences: 1,
			},
			Risk: prioritize.RiskScore{
				DedupKey:  finding.DedupKey(),
				Tier:      prioritize.TierP2,
				Score:     58.5,
				Reachable: true,
				Factors: []prioritize.Factor{{
					Name:      prioritize.FactorExploitability,
					Value:     0.5,
					Weight:    0.5,
					Available: true,
					Basis:     prioritize.BasisTemplateMatch,
				}},
			},
			Lifecycle: lifecycle.Entry{State: lifecycle.StateOpen, TimesSeen: 2},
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

	// Keep the feed lookup inside the test unless the case chose its own
	// location, so a developer's real cache can never change a result.
	if !mentionsFeedFlag(args) {
		args = append(args, "--dir", t.TempDir())
	}

	var stdout, stderr bytes.Buffer
	command := newRootCommand(&stdout, &stderr, pipeline.dependencies())
	command.SetArgs(append([]string{"scan"}, args...))
	err := command.Execute()

	return stdout.String(), stderr.String(), err
}

func mentionsFeedFlag(args []string) bool {
	for _, arg := range args {
		switch arg {
		case "--dir", "--kev-file", "--epss-file":
			return true
		}
	}

	return false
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

func TestScanPassiveFlagReachesPipeline(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}

	if _, _, err := executeScan(t, pipeline, "example.com", "--passive"); err != nil {
		t.Fatalf("execute passive scan: %v", err)
	}
	if !pipeline.options.PassiveOnly {
		t.Error("scan.Options.PassiveOnly = false after --passive")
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

func TestScanPassesExploitabilityFeedsToThePipeline(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, feeds.KEVFileName), []byte(kevTestFeed), 0o600); err != nil {
		t.Fatalf("write KEV cache: %v", err)
	}
	pipeline := &fakePipeline{result: completedResult()}

	if _, _, err := executeScan(t, pipeline, "example.com", "--dir", dir); err != nil {
		t.Fatalf("execute scan: %v", err)
	}

	if pipeline.options.Feeds == nil {
		t.Fatal("no feed set was passed to the pipeline")
	}
	if _, ok := pipeline.options.Feeds.KEV("CVE-2021-44228"); !ok {
		t.Error("the cached KEV catalog did not reach the pipeline")
	}
}

func TestScanRanksWithoutFeeds(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}

	// An empty cache directory must not stop the scan: ranking degrades.
	if _, _, err := executeScan(t, pipeline, "example.com", "--dir", t.TempDir()); err != nil {
		t.Fatalf("execute scan: %v", err)
	}
	if pipeline.calls != 1 {
		t.Errorf("pipeline runs = %d, want the scan to proceed without feeds", pipeline.calls)
	}
	if pipeline.options.Feeds.Available() {
		t.Error("an empty cache reported available feeds")
	}
}

func TestScanLoadsBaseline(t *testing.T) {
	// The baseline is a previous scan's own JSON output, which is what makes
	// `--json > scan.json` followed by `--baseline scan.json` work.
	previous := &fakePipeline{result: completedResult()}
	document, _, err := executeScan(t, previous, "example.com", "--json")
	if err != nil {
		t.Fatalf("execute first scan: %v", err)
	}

	path := filepath.Join(t.TempDir(), "scan.json")
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatalf("write baseline: %v", err)
	}

	pipeline := &fakePipeline{result: completedResult()}
	if _, _, err := executeScan(t, pipeline, "example.com", "--baseline", path); err != nil {
		t.Fatalf("execute rescan: %v", err)
	}

	// The baseline document is applied by seeding the store the pipeline was
	// given, not by handing the pipeline a file.
	if pipeline.options.Store == nil {
		t.Fatal("no store was passed to the pipeline")
	}
	page, err := pipeline.options.Store.ListFindings(
		context.Background(),
		store.FindingFilter{},
	)
	if err != nil {
		t.Fatalf("list stored findings: %v", err)
	}
	if len(page.Items) != 1 {
		t.Errorf("stored findings = %d, want the previous finding seeded", len(page.Items))
	}
}

// TestScanSelectsTheRuntimeBackend checks the one place that chooses a
// backend: everything above it is unchanged.
func TestScanSelectsTheRuntimeBackend(t *testing.T) {
	t.Setenv(runtimeTokenEnv, "secret-token")
	pipeline := &fakePipeline{result: completedResult()}

	if _, _, err := executeScan(t, pipeline,
		"example.com",
		"--runtime-url", "https://runtime.internal:8080",
	); err != nil {
		t.Fatalf("execute scan: %v", err)
	}

	if pipeline.storeConfig.runtimeURL != "https://runtime.internal:8080" {
		t.Errorf("runtime URL = %q, want the flag value", pipeline.storeConfig.runtimeURL)
	}
	// The token comes from the environment, never from a flag.
	if pipeline.storeConfig.runtimeToken != "secret-token" {
		t.Errorf("runtime token = %q, want it read from %s",
			pipeline.storeConfig.runtimeToken, runtimeTokenEnv)
	}
}

func TestScanKeepsResultsInMemoryByDefault(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}

	if _, _, err := executeScan(t, pipeline, "example.com"); err != nil {
		t.Fatalf("execute scan: %v", err)
	}
	if pipeline.storeConfig.runtimeURL != "" {
		t.Errorf("runtime URL = %q, want no runtime without configuration",
			pipeline.storeConfig.runtimeURL)
	}
}

func TestScanReportsAnUnusableStoreConfiguration(t *testing.T) {
	// The real constructor rejects the URL; the scan must not run.
	pipeline := &fakePipeline{result: completedResult()}
	deps := pipeline.dependencies()
	deps.newStore = newStore

	var stdout, stderr bytes.Buffer
	command := newRootCommand(&stdout, &stderr, deps)
	command.SetArgs([]string{
		"scan", "example.com",
		"--dir", t.TempDir(),
		"--runtime-url", "file:///etc/passwd",
	})

	err := command.Execute()
	if err == nil {
		t.Fatal("scan succeeded with an unusable runtime URL")
	}
	if code := ExitCode(err); code != ExitUsage {
		t.Errorf("exit code = %d, want %d", code, ExitUsage)
	}
	if pipeline.calls != 0 {
		t.Error("the scan ran despite an unusable store configuration")
	}
}

func TestScanReportsAnUnreadableStoreAsNotRun(t *testing.T) {
	pipeline := &fakePipeline{
		result: scan.Result{},
		err:    fmt.Errorf("%w: connection refused", scan.ErrStoreUnavailable),
	}

	_, _, err := executeScan(t, pipeline, "example.com")
	if err == nil {
		t.Fatal("scan succeeded with an unreadable store")
	}
	if code := ExitCode(err); code != ExitAborted {
		t.Errorf("exit code = %d, want %d", code, ExitAborted)
	}
	// Nothing was scanned, so saying the results could not be stored would
	// misdescribe what happened.
	if !strings.Contains(err.Error(), "did not run") {
		t.Errorf("error = %v, want it to say the scan did not run", err)
	}
}

func TestScanRejectsUnusableBaseline(t *testing.T) {
	directory := t.TempDir()
	malformed := filepath.Join(directory, "malformed.json")
	if err := os.WriteFile(malformed, []byte("{ truncated"), 0o600); err != nil {
		t.Fatalf("write baseline: %v", err)
	}

	testCases := []struct {
		name string
		path string
	}{
		{name: "missing file", path: filepath.Join(directory, "absent.json")},
		{name: "malformed file", path: malformed},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			pipeline := &fakePipeline{result: completedResult()}

			_, _, err := executeScan(t, pipeline, "example.com", "--baseline", testCase.path)
			if err == nil {
				t.Fatal("execute scan succeeded, want an error for an unusable baseline")
			}
			if code := ExitCode(err); code != ExitUsage {
				t.Errorf("exit code = %d, want %d", code, ExitUsage)
			}
			// Scanning anyway would report every exposure as never seen before.
			if pipeline.calls != 0 {
				t.Error("the scan ran despite an unusable baseline")
			}
		})
	}
}

func TestScanRejectsUnusableFeedFile(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}

	_, _, err := executeScan(t, pipeline,
		"example.com",
		"--kev-file", filepath.Join(t.TempDir(), "absent.json"),
	)
	if err == nil {
		t.Fatal("execute scan succeeded, want an error for a missing explicit feed file")
	}
	if code := ExitCode(err); code != ExitUsage {
		t.Errorf("exit code = %d, want %d", code, ExitUsage)
	}
	if pipeline.calls != 0 {
		t.Error("the scan ran despite an unusable feed file")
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

// TestScanTriageIsOffUnlessConfigured pins the default: no gateway
// configured means no model call and an unchanged scan.
func TestScanTriageIsOffUnlessConfigured(t *testing.T) {
	t.Setenv(triage.EnvURL, "")
	t.Setenv(triage.EnvProvider, "")
	t.Setenv(triage.EnvModel, "")
	pipeline := &fakePipeline{result: completedResult()}

	if _, _, err := executeScan(t, pipeline, "example.com"); err != nil {
		t.Fatalf("execute scan: %v", err)
	}

	if pipeline.triageConfig.IsConfigured() {
		t.Errorf("triage config = %+v, want it unconfigured", pipeline.triageConfig)
	}
	if pipeline.options.SuppressAbove != 0 {
		t.Errorf("suppress threshold = %v, want nothing hidden by default",
			pipeline.options.SuppressAbove)
	}
}

// TestScanTriageReadsTheGatewayEnvironment checks the operator's settings
// reach the layer, including that the token is never a flag.
func TestScanTriageReadsTheGatewayEnvironment(t *testing.T) {
	t.Setenv(triage.EnvURL, "http://matrixd:8080")
	t.Setenv(triage.EnvProvider, "local")
	t.Setenv(triage.EnvModel, "llama3.1")
	t.Setenv(triage.EnvToken, "secret-token")
	pipeline := &fakePipeline{result: completedResult()}

	if _, _, err := executeScan(t, pipeline, "example.com", "--drafts", "3"); err != nil {
		t.Fatalf("execute scan: %v", err)
	}

	config := pipeline.triageConfig
	if !config.IsConfigured() || config.Provider != "local" || config.Model != "llama3.1" {
		t.Errorf("triage config = %+v, want the environment applied", config)
	}
	if config.Token != "secret-token" {
		t.Errorf("token = %q, want it read from the environment", config.Token)
	}
	if config.DraftCount != 3 {
		t.Errorf("draft count = %d, want the flag applied", config.DraftCount)
	}
	if config.AllowPublic {
		t.Error("public egress was allowed without the opt-in")
	}
}

func TestScanRejectsAnImpossibleConfidence(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}

	_, _, err := executeScan(t, pipeline, "example.com", "--min-confidence", "1.5")
	if err == nil {
		t.Fatal("scan succeeded with an out-of-range threshold")
	}
	if code := ExitCode(err); code != ExitUsage {
		t.Errorf("exit code = %d, want %d", code, ExitUsage)
	}
	if pipeline.calls != 0 {
		t.Error("the scan ran despite an unusable threshold")
	}
}

func TestScanDraftsOffTranslatesToDisabled(t *testing.T) {
	t.Setenv(triage.EnvURL, "http://matrixd:8080")
	t.Setenv(triage.EnvProvider, "local")
	t.Setenv(triage.EnvModel, "llama3.1")
	pipeline := &fakePipeline{result: completedResult()}

	if _, _, err := executeScan(t, pipeline, "example.com", "--drafts", "0"); err != nil {
		t.Fatalf("execute scan: %v", err)
	}

	// Zero means off on the command line; the layer's zero means "default",
	// so the flag must not silently turn drafting on.
	if pipeline.triageConfig.DraftCount >= 0 {
		t.Errorf("draft count = %d, want drafting disabled", pipeline.triageConfig.DraftCount)
	}
}

// TestScanFlagsBuildTheScope covers the wiring an operator's authorisation
// travels through: a mistake here means the boundary the pipeline enforces is
// not the one that was written down.
func TestScanFlagsBuildTheScope(t *testing.T) {
	scopeFile := filepath.Join(t.TempDir(), "scope.txt")
	if err := os.WriteFile(scopeFile, []byte("# programme scope\n*.acme.test\n!partner.acme.test\n"), 0o600); err != nil {
		t.Fatalf("write scope file: %v", err)
	}

	pipeline := &fakePipeline{result: completedResult()}
	if _, _, err := executeScan(t, pipeline,
		"acme.test", "--scope", "198.51.100.0/24", "--scope-file", scopeFile,
	); err != nil {
		t.Fatalf("execute scan: %v", err)
	}

	authorised := pipeline.options.Scope
	if authorised == nil {
		t.Fatal("no scope reached the pipeline")
	}
	for candidate, want := range map[string]bool{
		"api.acme.test":     true,
		"198.51.100.7":      true,
		"partner.acme.test": false,
		"elsewhere.test":    false,
	} {
		if got := authorised.Allows(candidate).InScope; got != want {
			t.Errorf("Allows(%q) = %v, want %v (flag and file merged?)", candidate, got, want)
		}
	}
}

// TestScanWithoutScopeFlagsLeavesItToThePipeline: no scope on the command
// line means "derive it from the targets", which the pipeline does. The CLI
// must not invent an empty one, which would authorise nothing.
func TestScanWithoutScopeFlagsLeavesItToThePipeline(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}
	if _, _, err := executeScan(t, pipeline, "acme.test"); err != nil {
		t.Fatalf("execute scan: %v", err)
	}
	if pipeline.options.Scope != nil {
		t.Error("the CLI supplied a scope nobody asked for")
	}
}

// TestScopeThatAuthorisesNothingIsRefused: a file of nothing but exclusions
// would scan nothing at all, which is never what somebody meant by writing
// one.
func TestScopeThatAuthorisesNothingIsRefused(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}
	_, _, err := executeScan(t, pipeline, "acme.test", "--scope", "!acme.test")
	if err == nil {
		t.Fatal("the scan ran, want it refused")
	}
	if ExitCode(err) != ExitUsage {
		t.Errorf("exit code = %d, want %d", ExitCode(err), ExitUsage)
	}
	if pipeline.calls != 0 {
		t.Error("the pipeline ran despite an unusable scope")
	}
}

// TestRateLimitsReachTheEngines: the per-host limit is the one that matters
// to whoever is being scanned, and only nuclei can enforce it natively. The
// others get it as a global bound, which is conservative rather than
// approximate.
func TestRateLimitsReachTheEngines(t *testing.T) {
	pipeline := &fakePipeline{result: completedResult()}
	if _, _, err := executeScan(t, pipeline,
		"acme.test", "--rate", "80", "--rate-per-host", "20",
	); err != nil {
		t.Fatalf("execute scan: %v", err)
	}

	configs := pipeline.options.Configs
	nucleiConfig, ok := configs["nuclei"].(nuclei.Config)
	if !ok {
		t.Fatalf("nuclei config = %#v, want a nuclei.Config", configs["nuclei"])
	}
	if nucleiConfig.RateLimit != 20 || !nucleiConfig.PerHostRateLimit {
		t.Errorf("nuclei config = %+v, want the per-host limit", nucleiConfig)
	}

	httpxConfig, ok := configs["httpx"].(httpx.Config)
	if !ok {
		t.Fatalf("httpx config = %#v, want an httpx.Config", configs["httpx"])
	}
	if httpxConfig.RateLimit != 20 {
		t.Errorf("httpx rate = %d, want the lower of the two limits", httpxConfig.RateLimit)
	}

	naabuConfig, ok := configs["naabu"].(naabu.Config)
	if !ok {
		t.Fatalf("naabu config = %#v, want a naabu.Config", configs["naabu"])
	}
	if naabuConfig.Rate != 20 {
		t.Errorf("naabu rate = %d, want the lower of the two limits", naabuConfig.Rate)
	}
}
