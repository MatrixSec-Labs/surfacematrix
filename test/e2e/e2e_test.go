// SPDX-License-Identifier: Apache-2.0

//go:build e2e

// Package e2e drives the whole product against a running stack: discovery,
// ranking, persistence through Matrix Runtime, the rescan lifecycle read back
// out of it, and AI triage degrading when no model is configured.
//
// What makes this different from the unit suites: nothing here is a fixture
// or a stand-in. The assertions that matter read the runtime's own API rather
// than the scanner's output, because a scanner agreeing with itself proves
// nothing.
//
// Run it with test/e2e/run.sh, which brings the stack up and tears it down.
package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Configuration, all supplied by run.sh.
var (
	runtimeURL = envOr("SURFACEMATRIX_E2E_RUNTIME_URL", "http://127.0.0.1:8080")
	binary     = envOr("SURFACEMATRIX_E2E_BINARY", "../../bin/surfacematrix")
	authToken  = os.Getenv("SURFACEMATRIX_E2E_AUTH_TOKEN")
	// The target is scanned for real, so it must be something the operator
	// owns. run.sh defaults it to the stack's own runtime container.
	target = envOr("SURFACEMATRIX_E2E_TARGET", "127.0.0.1")
	// "host" runs the freshly built binary, which is fast but only exercises
	// the engines the developer happens to have installed. "container" runs
	// the shipped image, engines and all, which is the only way to prove the
	// discovery half of the chain.
	scanMode = envOr("SURFACEMATRIX_E2E_SCAN", "host")
)

// composeRun builds a command that runs the scanner service from the deploy
// bundle. The service sits behind the "cli" profile because it is a command,
// not a daemon.
func composeRun(t *testing.T, ctx context.Context, scanArgs []string) *exec.Cmd {
	t.Helper()

	shared := []string{
		"-p", envOr("SURFACEMATRIX_E2E_PROJECT", "surfacematrix"),
		"-f", "deploy/docker-compose.yml", "--profile", "cli",
		"run", "--rm", "-T", "surfacematrix",
	}

	if path, err := exec.LookPath("docker"); err == nil {
		return exec.CommandContext(ctx, path,
			append(append([]string{"compose"}, shared...), scanArgs...)...)
	}
	if path, err := exec.LookPath("podman-compose"); err == nil {
		return exec.CommandContext(ctx, path, append(shared, scanArgs...)...)
	}
	t.Skip("container scan mode needs docker compose or podman-compose")

	return nil
}

const httpTimeout = 30 * time.Second

func envOr(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}

	return fallback
}

// scanDocument is the part of the scan JSON the assertions read.
type scanDocument struct {
	SchemaVersion string `json:"schema_version"`
	Assets        []struct {
		Value string `json:"value"`
	} `json:"assets"`
	Findings []struct {
		DedupKey string `json:"dedup_key"`
		Title    string `json:"title"`
		// Tier and score are reported under "risk", alongside the factors
		// that produced them.
		Risk struct {
			Tier  string  `json:"tier"`
			Score float64 `json:"score"`
		} `json:"risk"`
		Lifecycle struct {
			State string `json:"state"`
		} `json:"lifecycle"`
	} `json:"findings"`
	Fixed []struct {
		DedupKey string `json:"dedup_key"`
		Title    string `json:"title"`
	} `json:"fixed"`
	Changes struct {
		HasBaseline bool `json:"has_baseline"`
		Fixed       int  `json:"fixed"`
	} `json:"changes"`
	Triage struct {
		Ran        bool   `json:"ran"`
		Skipped    bool   `json:"skipped"`
		SkipReason string `json:"skip_reason"`
		Judged     int    `json:"judged"`
		Note       string `json:"note"`
	} `json:"triage"`
	Stages []struct {
		Stage  string `json:"stage"`
		Status string `json:"status"`
	} `json:"stages"`
	Summary struct {
		Assets   int      `json:"assets"`
		Services int      `json:"services"`
		Findings int      `json:"findings"`
		Degraded bool     `json:"degraded"`
		Notes    []string `json:"notes"`
	} `json:"summary"`
}

// TestStackIsHealthy fails early and clearly when the stack is not up, so the
// rest of the failures are about the product rather than the harness.
func TestStackIsHealthy(t *testing.T) {
	status, body := get(t, "/healthz")

	if status != http.StatusOK {
		t.Fatalf("healthz = %d (%s), want 200: is the stack up? see test/e2e/README.md",
			status, strings.TrimSpace(string(body)))
	}
}

// TestScanPersistsThroughTheRuntime is the chain the product exists for:
// scan, then find the result in the runtime's own store.
func TestScanPersistsThroughTheRuntime(t *testing.T) {
	document := scan(t, "--json")

	if document.SchemaVersion == "" {
		t.Fatal("scan produced no document")
	}
	if document.Summary.Assets == 0 {
		t.Fatal("scan found no assets at all, not even the requested target")
	}

	// Read it back from the runtime, not from the scan we just printed: a
	// scanner agreeing with itself proves nothing.
	stored := listAssets(t)
	if !containsAsset(stored, target) {
		t.Errorf("the runtime holds %v, want the scanned target %q among them",
			assetValues(stored), target)
	}
}

// TestDiscoveryRunsRealEngines is the half of the chain a bare binary cannot
// prove: the shipped image orchestrating real engines against a real service.
// It runs only in container mode, because a host without engines would
// otherwise pass this by finding nothing and calling it success.
func TestDiscoveryRunsRealEngines(t *testing.T) {
	if scanMode != "container" {
		t.Skip("set SURFACEMATRIX_E2E_SCAN=container (or run test/e2e/run.sh --container) to exercise the engines")
	}

	document := scan(t, "--json")

	ran := map[string]string{}
	for _, stage := range document.Stages {
		ran[stage.Stage] = stage.Status
	}
	// A missing engine reports skipped-missing-binary rather than failing the
	// scan, which is right for an operator and useless as a test signal: the
	// point of this mode is that the image carries them.
	for _, stage := range []string{"port-scan", "web-probe", "exposure-detection"} {
		if ran[stage] != "ok" {
			t.Errorf("stage %s = %q, want ok: the image should carry every engine",
				stage, ran[stage])
		}
	}

	// The stack's runtime is a live HTTP service on a known port; a port scan
	// that misses it has not run.
	if document.Summary.Services == 0 {
		t.Error("no services discovered on a host that is serving HTTP")
	}

	// Whatever was discovered has to survive the trip through the runtime.
	if !containsAsset(listAssets(t), target) {
		t.Errorf("the scanned target %q is missing from the runtime after a full scan", target)
	}
}

// TestRankingIsScoreDescendingInTheRuntime checks the moat's contract where a
// consumer would actually read it: the runtime's default sort.
func TestRankingIsScoreDescendingInTheRuntime(t *testing.T) {
	assetID := seedAsset(t, "ranking.e2e.invalid")
	seedFinding(t, assetID, "e2e-low", "low ranked", 12.5)
	seedFinding(t, assetID, "e2e-high", "high ranked", 87.5)

	// Scoped to the seeded asset: a real finding from a real scan can
	// legitimately outrank these, and this test is about the ordering rather
	// than about what else the stack happens to hold.
	items := listFindings(t, "?asset_id="+assetID+"&sort=score_desc")
	if len(items) != 2 {
		t.Fatalf("findings for the seeded asset = %d, want the 2 seeded", len(items))
	}

	previous := items[0].Score
	for _, finding := range items[1:] {
		if finding.Score > previous {
			t.Fatalf("findings are not score_desc: %v", scores(items))
		}
		previous = finding.Score
	}
	if items[0].DedupKey != "e2e-high" {
		t.Errorf("first finding = %q, want the highest scored", items[0].DedupKey)
	}
}

// TestRescanReadsItsHistoryFromTheRuntime is the M3 claim, end to end: with
// no file passed between runs, the lifecycle comes from the store.
func TestRescanReadsItsHistoryFromTheRuntime(t *testing.T) {
	assetID := seedAsset(t, target)
	seedFinding(t, assetID, "e2e-vanished", "Exposure that will not be found again", 50)

	document := scan(t, "--json")

	if !document.Changes.HasBaseline {
		t.Fatal("the rescan found no history, but the runtime holds a finding for this asset")
	}
	if document.Changes.Fixed == 0 {
		t.Error("changes.fixed = 0, want the seeded exposure reported as gone")
	}

	var found bool
	for _, fixed := range document.Fixed {
		if fixed.DedupKey == "e2e-vanished" {
			found = true
		}
	}
	if !found {
		t.Errorf("fixed = %v, want the seeded exposure among them", document.Fixed)
	}
}

// TestTriageDegradesWithoutAModel pins the promise that the optional AI is
// optional: no model configured, scan unaffected, and the skip stated.
func TestTriageDegradesWithoutAModel(t *testing.T) {
	document := scan(t, "--json")

	if !document.Triage.Skipped || document.Triage.Ran {
		t.Fatalf("triage = %+v, want it skipped with no model configured", document.Triage)
	}
	if document.Triage.SkipReason != "not-configured" {
		t.Errorf("skip reason = %q, want not-configured", document.Triage.SkipReason)
	}
	// The scan is the product; the AI is an addition to it.
	if document.Summary.Assets == 0 {
		t.Error("the scan produced nothing while triage was unavailable")
	}
	// An operator has to be able to tell "flagged nothing" from "never ran".
	var stated bool
	for _, note := range document.Summary.Notes {
		if strings.Contains(note, "triage skipped") {
			stated = true
		}
	}
	if !stated {
		t.Errorf("summary notes = %v, want the skip reported", document.Summary.Notes)
	}
}

// TestTriageDegradesWhenTheGatewayIsUnreachable is the other half of "the AI
// is optional": configured but down is not the same as absent, and neither
// may take the scan with it.
func TestTriageDegradesWhenTheGatewayIsUnreachable(t *testing.T) {
	if scanMode == "container" {
		t.Skip("this configures the scanner through the environment; the image takes its settings from compose")
	}

	// Port 1 on loopback: reserved, and nothing listens there.
	document := scanWithEnv(t, []string{
		"MATRIX_AI_URL=http://127.0.0.1:1",
		"MATRIX_AI_PROVIDER=local",
		"MATRIX_AI_MODEL=whichever",
	}, "--json")

	if !document.Triage.Skipped {
		t.Fatalf("triage = %+v, want it skipped when the gateway is unreachable", document.Triage)
	}
	if document.Triage.SkipReason != "gateway-unavailable" {
		t.Errorf("skip reason = %q, want gateway-unavailable", document.Triage.SkipReason)
	}
	if document.Summary.Assets == 0 {
		t.Error("a dead gateway took the scan down with it")
	}
}

// TestPublicProviderNeedsAnExplicitOptIn proves the sovereignty default where
// it counts: in the binary an operator actually runs. A public provider named
// without the opt-in must not be called at all.
func TestPublicProviderNeedsAnExplicitOptIn(t *testing.T) {
	if scanMode == "container" {
		t.Skip("this configures the scanner through the environment; the image takes its settings from compose")
	}

	document := scanWithEnv(t, []string{
		"MATRIX_AI_URL=" + runtimeURL,
		"MATRIX_AI_PROVIDER=openai",
		"MATRIX_AI_MODEL=gpt",
		// MATRIX_AI_ALLOW_PUBLIC deliberately unset: this is the default a
		// self-hosting operator gets.
	}, "--json")

	if !document.Triage.Skipped {
		t.Fatalf("triage = %+v, want it refused: findings would have left the network", document.Triage)
	}
	// Which refusal depends on how the operator's gateway is configured. A
	// default stack offers no public provider at all, so naming one is
	// refused as unknown before egress is ever considered; a stack that does
	// offer one refuses on the missing opt-in. The invariant under test is
	// the same either way: nothing was sent.
	switch document.Triage.SkipReason {
	case "public-egress-disabled", "unknown-provider":
		t.Logf("refused as %q: %s", document.Triage.SkipReason, document.Triage.Note)
	default:
		t.Errorf("skip reason = %q, want the request refused rather than attempted",
			document.Triage.SkipReason)
	}
	if document.Triage.Judged != 0 {
		t.Errorf("judged = %d, want nothing sent to a public provider",
			document.Triage.Judged)
	}
}

// TestDataSovereigntyDefaults checks the stack ships closed: no public model
// provider is on offer, and asking for one does not succeed.
func TestDataSovereigntyDefaults(t *testing.T) {
	status, body := get(t, "/v1/ai/providers")
	if status != http.StatusOK {
		t.Fatalf("providers = %d, want 200", status)
	}

	var listed struct {
		Providers []struct {
			Name   string `json:"name"`
			Public bool   `json:"public"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		t.Fatalf("decode providers: %v", err)
	}
	for _, provider := range listed.Providers {
		if provider.Public {
			t.Errorf("provider %q is public on a default stack: findings could leave the network",
				provider.Name)
		}
	}

	// Asking for a public provider must not succeed. Whether it is refused as
	// unknown or as forbidden depends on what the operator configured; what
	// matters is that it is not answered.
	status, body = post(t, "/v1/ai/chat", map[string]any{
		"provider": "openai",
		"model":    "gpt",
		"messages": []map[string]string{{"role": "user", "content": "ping"}},
	})
	if status == http.StatusOK {
		t.Fatalf("a public provider was answered on a default stack: %s", body)
	}
	t.Logf("public provider refused with %d: %s", status, strings.TrimSpace(string(body)))
}

// TestAuthenticationIsEnforcedWhenConfigured runs only when the stack was
// brought up with a token, since an isolated stack legitimately runs without
// one.
func TestAuthenticationIsEnforcedWhenConfigured(t *testing.T) {
	if authToken == "" {
		t.Skip("set SURFACEMATRIX_E2E_AUTH_TOKEN and bring the stack up with MATRIX_AUTH_TOKENS to run this")
	}

	request, err := http.NewRequest(http.MethodGet, runtimeURL+"/v1/data/assets", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	response, err := (&http.Client{Timeout: httpTimeout}).Do(request)
	if err != nil {
		t.Fatalf("unauthenticated request: %v", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated request = %d, want 401", response.StatusCode)
	}

	if status, _ := get(t, "/v1/data/assets"); status != http.StatusOK {
		t.Errorf("authenticated request = %d, want 200", status)
	}
}

// TestDataModelSurfaces records which contract versions this stack can
// actually serve. v0.1 is what SurfaceMatrix uses and is asserted; v0.2 is
// probed and reported, because a v0.2 defect upstream is not a reason to fail
// this repository's pipeline.
func TestDataModelSurfaces(t *testing.T) {
	t.Run("v0.1 assets, edges and findings round-trip", func(t *testing.T) {
		assetID := seedAsset(t, "surfaces.e2e.invalid")
		otherID := seedAsset(t, "surfaces-two.e2e.invalid")

		status, body := post(t, "/v1/data/edges", map[string]any{
			"src_asset_id": assetID,
			"dst_asset_id": otherID,
			"rel_type":     "resolves_to",
		})
		if status != http.StatusOK && status != http.StatusCreated {
			t.Fatalf("edge upsert = %d (%s), want 200 or 201", status, body)
		}

		seedFinding(t, assetID, "e2e-surfaces", "surface check", 10)
		if items := listFindings(t, "?asset_id="+assetID); len(items) != 1 {
			t.Errorf("findings for the asset = %d, want 1", len(items))
		}
	})

	t.Run("v0.2 surfaces", func(t *testing.T) {
		for _, path := range []string{"/v1/data/scan-jobs"} {
			status, body := get(t, path)
			switch status {
			case http.StatusOK:
				t.Logf("%s: served (v0.2 available)", path)
			case http.StatusNotFound:
				t.Skipf("%s: not served by this build (v0.1-only runtime)", path)
			default:
				// On the PostgreSQL backend v0.2 is a tracked follow-up
				// upstream, so an error here is expected. What is worth
				// recording is the shape of it: it arrives as 500 internal
				// rather than 501, which reads to an operator as a broken
				// database rather than an unbuilt feature.
				t.Skipf("%s: %d (%s) — v0.2 is not implemented on this backend; see the PR that added this test",
					path, status, strings.TrimSpace(string(body)))
			}
		}
	})
}

// Helpers.

func scan(t *testing.T, args ...string) scanDocument {
	t.Helper()

	return scanWithEnv(t, nil, args...)
}

func scanWithEnv(t *testing.T, environment []string, args ...string) scanDocument {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	scanArgs := append([]string{"scan", target}, args...)

	var command *exec.Cmd
	if scanMode == "container" {
		if len(environment) > 0 {
			t.Skip("container scan mode cannot take per-test environment overrides")
		}
		// The image already carries the runtime URL for the stack's own
		// network, so nothing is passed in here.
		command = composeRun(t, ctx, scanArgs)
		command.Dir = "../.."
	} else {
		command = exec.CommandContext(ctx, binary, scanArgs...)
		command.Env = append(os.Environ(),
			"MATRIX_RUNTIME_URL="+runtimeURL,
			"MATRIX_RUNTIME_TOKEN="+authToken,
		)
		command.Env = append(command.Env, environment...)
	}

	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr

	// A degraded scan still exits non-zero when no engine ran, which is
	// correct behaviour and not a reason to fail the chain assertions.
	if err := command.Run(); err != nil {
		t.Logf("scan exited with %v: %s", err, strings.TrimSpace(stderr.String()))
	}

	var document scanDocument
	if err := json.Unmarshal(jsonObject(stdout.Bytes()), &document); err != nil {
		t.Fatalf("decode scan output: %v\nstdout: %s\nstderr: %s",
			err, stdout.String(), stderr.String())
	}

	return document
}

// jsonObject trims whatever the container runtime decided to print around the
// document. The scanner itself writes nothing but JSON on stdout.
func jsonObject(output []byte) []byte {
	start := bytes.IndexByte(output, '{')
	end := bytes.LastIndexByte(output, '}')
	if start < 0 || end <= start {
		return output
	}

	return output[start : end+1]
}

type storedAsset struct {
	ID    string `json:"id"`
	Value string `json:"value"`
}

type storedFinding struct {
	DedupKey string  `json:"dedup_key"`
	Score    float64 `json:"score"`
}

func listAssets(t *testing.T) []storedAsset {
	t.Helper()

	status, body := get(t, "/v1/data/assets?limit=200")
	if status != http.StatusOK {
		t.Fatalf("list assets = %d (%s), want 200", status, body)
	}

	var page struct {
		Items []storedAsset `json:"items"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode assets: %v", err)
	}

	return page.Items
}

func listFindings(t *testing.T, query string) []storedFinding {
	t.Helper()

	status, body := get(t, "/v1/data/findings"+query)
	if status != http.StatusOK {
		t.Fatalf("list findings = %d (%s), want 200", status, body)
	}

	var page struct {
		Items []storedFinding `json:"items"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode findings: %v", err)
	}

	return page.Items
}

func seedAsset(t *testing.T, value string) string {
	t.Helper()

	status, body := post(t, "/v1/data/assets", map[string]any{
		"type":  "domain",
		"value": value,
	})
	if status != http.StatusOK && status != http.StatusCreated {
		t.Fatalf("seed asset = %d (%s)", status, body)
	}

	var asset storedAsset
	if err := json.Unmarshal(body, &asset); err != nil {
		t.Fatalf("decode seeded asset: %v", err)
	}

	return asset.ID
}

func seedFinding(t *testing.T, assetID, dedupKey, title string, score float64) {
	t.Helper()

	status, body := post(t, "/v1/data/findings", map[string]any{
		"asset_id":      assetID,
		"kind":          "misconfig",
		"title":         title,
		"source_engine": "e2e",
		"dedup_key":     dedupKey,
		"status":        "open",
		"score":         score,
	})
	if status != http.StatusOK && status != http.StatusCreated {
		t.Fatalf("seed finding = %d (%s)", status, body)
	}
}

func get(t *testing.T, path string) (int, []byte) {
	t.Helper()

	return do(t, http.MethodGet, path, nil)
}

func post(t *testing.T, path string, body any) (int, []byte) {
	t.Helper()

	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}

	return do(t, http.MethodPost, path, encoded)
}

func do(t *testing.T, method, path string, body []byte) (int, []byte) {
	t.Helper()

	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		reader = bytes.NewReader(body)
	}

	request, err := http.NewRequest(method, runtimeURL+path, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	if authToken != "" {
		request.Header.Set("Authorization", "Bearer "+authToken)
	}

	response, err := (&http.Client{Timeout: httpTimeout}).Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer response.Body.Close()

	var buffer bytes.Buffer
	if _, err := buffer.ReadFrom(response.Body); err != nil {
		t.Fatalf("read %s %s: %v", method, path, err)
	}

	return response.StatusCode, buffer.Bytes()
}

func containsAsset(assets []storedAsset, value string) bool {
	for _, asset := range assets {
		if asset.Value == value {
			return true
		}
	}

	return false
}

func assetValues(assets []storedAsset) []string {
	values := make([]string, 0, len(assets))
	for _, asset := range assets {
		values = append(values, asset.Value)
	}

	return values
}

func scores(findings []storedFinding) string {
	parts := make([]string, 0, len(findings))
	for _, finding := range findings {
		parts = append(parts, fmt.Sprintf("%s=%.1f", finding.DedupKey, finding.Score))
	}

	return strings.Join(parts, " ")
}
