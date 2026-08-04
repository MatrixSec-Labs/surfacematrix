// SPDX-License-Identifier: Apache-2.0

//go:build ctem

// Package ctem_test closes the loop the product argues for, on a live stack.
//
// Everything else tests a leg of it. This tests the claim itself: a scan finds
// an exposure and ranks it on prediction; somebody verifies whether it can
// actually be exploited here and writes that back, signed; the next scan ranks
// on the evidence instead. Prediction in, evidence out — that is the whole
// argument, and until it runs end to end against a real runtime it is a
// diagram.
//
// The verifier here is a stub. It reproduces nothing: it signs a claim with a
// test key the stack was told to trust, so the consuming half — signed write,
// storage, re-read, re-rank, explanation — is proven live before
// adversarymatrix's real verification is wired in behind the same interface.
package ctem_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/matrix-sdk/go/apierr"
	"github.com/MatrixSec-Labs/matrix-sdk/go/data"

	"github.com/MatrixSec-Labs/surfacematrix/test/ctem/verifierkey"
)

var (
	runtimeURL = envOr("CTEM_RUNTIME_URL", "http://127.0.0.1:8080")
	binary     = envOr("CTEM_BINARY", "../../bin/surfacematrix")
	authToken  = os.Getenv("CTEM_AUTH_TOKEN")
	target     = envOr("CTEM_TARGET", "127.0.0.1")
	feedsDir   = os.Getenv("CTEM_FEEDS_DIR")
	// Container mode runs the shipped image inside a network, which is how the
	// range is scanned. Host mode runs the built binary.
	scanMode = envOr("CTEM_SCAN", "host")
	network  = os.Getenv("CTEM_NETWORK")
	// stackNetwork is the second network the scanner joins in range mode, so
	// one process can scan an isolated range and persist through the runtime.
	stackNetwork   = os.Getenv("CTEM_STACK_NETWORK")
	rangeContainer = os.Getenv("CTEM_RANGE_CONTAINER")
	resolver       = os.Getenv("CTEM_RESOLVER")
	// The runtime has two addresses: the one the harness uses from the host,
	// and the one the scanner uses from inside the compose network.
	runtimeURLInNetwork = envOr("CTEM_RUNTIME_URL_IN_NETWORK", "http://matrixd:8080")
)

func envOr(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}

	return fallback
}

func client(t *testing.T) *data.Client {
	t.Helper()

	options := []data.Option{data.WithHTTPClient(&http.Client{Timeout: 30 * time.Second})}
	if authToken != "" {
		options = append(options, data.WithToken(authToken))
	}

	return data.New(runtimeURL, options...)
}

// TestCTEMLoop is the whole argument in one test.
func TestCTEMLoop(t *testing.T) {
	ctx := context.Background()
	backend := client(t)

	// 1. Scan twice, before anything is verified.
	//
	// Twice because the loop's assertions are about a finding changing tier
	// between scans, and a finding that only some scans report cannot show
	// that: it would look like the verification made it disappear. The
	// candidates are taken from what both scans agree exists.
	first := scan(t)
	t.Logf("first scan: %d findings on %s", first.Summary.Findings, target)
	if first.Summary.Findings == 0 {
		t.Skip("the scan found no exposures on this target, so there is nothing to verify")
	}
	confirmation := scan(t)
	t.Logf("second scan: %d findings", confirmation.Summary.Findings)

	promoteCandidates, demoteCandidates := pickCandidates(t, first, confirmation)
	stored := findingsByDedupKey(t, ctx, backend)

	// 2. Verify, signed, through the contract's own write path.
	//
	// Several candidates on each side because this range's informational
	// templates do not fire on every run: an assertion that depended on one
	// particular finding reappearing would fail for a reason that has nothing
	// to do with the loop.
	for _, finding := range promoteCandidates {
		applied := verify(t, ctx, backend, requireStored(t, stored, finding.DedupKey),
			finding.DedupKey, data.StateVerifiedExploitable)
		if applied.Verification == nil ||
			applied.Verification.State != data.StateVerifiedExploitable {
			t.Fatalf("runtime returned %+v, want the verification applied",
				applied.Verification)
		}
	}
	for _, finding := range demoteCandidates {
		applied := verify(t, ctx, backend, requireStored(t, stored, finding.DedupKey),
			finding.DedupKey, data.StateVerifiedNotExploitable)
		if applied.Verification == nil ||
			applied.Verification.State != data.StateVerifiedNotExploitable {
			t.Fatalf("runtime returned %+v, want the verification applied",
				applied.Verification)
		}
	}

	// 3. Rescan. The ranking now reads the evidence rather than predicting.
	second := scan(t)
	t.Logf("rescan: %d findings", second.Summary.Findings)

	promoted := firstPresent(second, promoteCandidates)
	demoted := firstPresent(second, demoteCandidates)
	if promoted == nil && demoted == nil {
		t.Fatalf("none of the %d verified findings were reported again, so the "+
			"re-ranking could not be observed.\nverified: %s\nrescan reported: %s",
			len(promoteCandidates)+len(demoteCandidates),
			keys(append(append([]scanFinding{}, promoteCandidates...), demoteCandidates...)),
			keys(second.Findings))
	}

	if promoted == nil {
		t.Error("no verified-exploitable finding reappeared, so the promotion was not observed")
	} else {
		before := candidateByKey(promoteCandidates, promoted.DedupKey)
		if promoted.Risk.Tier != "P0" {
			t.Errorf("verified-exploitable finding %q is %s after the rescan, want P0 (was %s)",
				promoted.Title, promoted.Risk.Tier, before.Risk.Tier)
		}
		if second.Findings[0].DedupKey != promoted.DedupKey {
			t.Errorf("first finding is %q, want the verified-exploitable one: the "+
				"ranking is what an operator reads", second.Findings[0].Title)
		}
		t.Logf("promoted %q on %s: %s -> %s", promoted.Title, promoted.AssetValue,
			before.Risk.Tier, promoted.Risk.Tier)
	}

	if demoted == nil {
		t.Error("no verified-not-exploitable finding reappeared, so the demotion was not observed")
	} else {
		before := candidateByKey(demoteCandidates, demoted.DedupKey)
		if demoted.Risk.Tier != "P3" {
			t.Errorf("verified-not-exploitable finding %q is %s after the rescan, want P3",
				demoted.Title, demoted.Risk.Tier)
		}
		t.Logf("demoted %q on %s: %s -> %s", demoted.Title, demoted.AssetValue,
			before.Risk.Tier, demoted.Risk.Tier)
	}

	// 4. The evidence has to be visible, or the ranking looks arbitrary.
	if promoted != nil {
		if promoted.Risk.Verification == nil ||
			promoted.Risk.Verification.ReplayID == "" ||
			promoted.Risk.Verification.VerifiedBy != verifierkey.VerifiedBy {
			t.Errorf("verification in the scan output = %+v, want the verdict with its "+
				"provenance", promoted.Risk.Verification)
		}
		if !strings.Contains(promoted.Risk.Explanation.Headline, "verified exploitable") {
			t.Errorf("headline = %q, want the verdict stated",
				promoted.Risk.Explanation.Headline)
		}
	}
	if demoted != nil &&
		!strings.Contains(demoted.Risk.Explanation.Headline, "verified not exploitable") {
		t.Errorf("headline = %q, want the negative verdict stated",
			demoted.Risk.Explanation.Headline)
	}
}

// TestUnsignedAndForgedClaimsAreRefused is what makes the loop worth trusting.
//
// A verification outranks every heuristic, so the write path has to be the
// narrow gate the contract describes. If any of these were accepted, anything
// that could reach the runtime could silently decide what an operator fixes
// first.
func TestUnsignedAndForgedClaimsAreRefused(t *testing.T) {
	ctx := context.Background()
	backend := client(t)

	stored := listFindings(t, ctx, backend)
	if len(stored) == 0 {
		t.Skip("no stored finding to attempt a verification against")
	}
	victim := stored[0]

	claim := buildClaim(t, victim.DedupKey, data.StateVerifiedExploitable)
	signature := hex.EncodeToString(ed25519.Sign(verifierkey.Private(), claim))

	forged := ed25519.Sign(otherKey(), claim)
	otherClaim := buildClaim(t, strings.Repeat("0", 64), data.StateVerifiedExploitable)

	testCases := []struct {
		name      string
		claim     []byte
		signature string
		keyID     string
		wantCode  string
		// wantMessage is checked when the contract's own vocabulary lives in
		// the message rather than in the transport code.
		wantMessage string
		// clientSide marks a refusal the sdk makes before any request.
		clientSide bool
	}{
		{
			// The sdk refuses an empty signature before the wire, which is
			// the same answer one step earlier. Either is a refusal; what
			// must not happen is an unsigned claim being applied.
			name:  "unsigned",
			claim: claim, signature: "", keyID: verifierkey.KeyID,
			wantCode:   "unsigned",
			clientSide: true,
		},
		{
			name:  "a key the keyring does not know",
			claim: claim, signature: signature, keyID: "somebody-elses-key",
			wantCode: "untrusted",
		},
		{
			// A real signature over the same bytes, from a key that is not
			// the one being claimed.
			name:  "a signature from the wrong key",
			claim: claim, signature: hex.EncodeToString(forged), keyID: verifierkey.KeyID,
			wantCode: "signature_invalid",
		},
		{
			// Correctly signed by a trusted key, about somebody else's
			// exposure: a verification must not be replayable onto another
			// finding.
			name:  "a claim about a different finding",
			claim: otherClaim,
			signature: hex.EncodeToString(
				ed25519.Sign(verifierkey.Private(), otherClaim)),
			keyID:    verifierkey.KeyID,
			wantCode: apierr.CodeConflict,
			// The contract calls this dedup_mismatch and the runtime returns
			// it as a conflict with that message.
			wantMessage: "dedup_mismatch",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := backend.VerifyFinding(
				ctx, victim.ID, testCase.claim, testCase.signature, testCase.keyID)
			if err == nil {
				t.Fatal("the runtime accepted it, want the write refused")
			}
			if testCase.clientSide {
				// Refused without a request; there is no server code to read.
				t.Logf("refused before the wire: %v", err)

				return
			}
			if code := codeOf(err); code != testCase.wantCode {
				t.Errorf("error code = %q, want %q (error: %v)", code, testCase.wantCode, err)
			}
			if testCase.wantMessage != "" && !strings.Contains(err.Error(), testCase.wantMessage) {
				t.Errorf("error = %v, want it to say %q", err, testCase.wantMessage)
			}
		})
	}

	// After all that, the finding must be exactly as it was.
	after, err := backend.GetFinding(ctx, victim.ID)
	if err != nil {
		t.Fatalf("re-read finding: %v", err)
	}
	if after.Verification != nil && victim.Verification == nil {
		t.Errorf("a refused write still landed: %+v", after.Verification)
	}
}

// TestTheRangeGainsNoRouteOut is the price of running the loop on a real
// range: one container is on both the range's network and the stack's, and
// that has to buy the range nothing.
//
// A container does not forward between its interfaces, and the range's
// networks are `internal`, so the claim is that the range still cannot reach
// the runtime. Asserting it beats assuming it — the whole reason a range may
// run real exploitable services is that it cannot reach anything.
func TestTheRangeGainsNoRouteOut(t *testing.T) {
	if stackNetwork == "" || rangeContainer == "" {
		t.Skip("not running against a range")
	}

	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("no container runtime available")
	}

	address := runtimeAddressOnStackNetwork(t, docker)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	probe := exec.CommandContext(ctx, docker, "exec", rangeContainer,
		"wget", "-T", "3", "-q", "-O", "-", "http://"+address+":8080/healthz")
	output, err := probe.CombinedOutput()
	if err == nil {
		t.Errorf("a range container reached the runtime at %s: %s", address, output)
	} else {
		t.Logf("range container cannot reach the runtime (%v), as it must not", err)
	}
}

// runtimeAddressOnStackNetwork returns the runtime's address on the network
// the scanner shares with it.
func runtimeAddressOnStackNetwork(t *testing.T, docker string) string {
	t.Helper()

	name := exec.Command(docker, "ps", "--filter", "name=matrixd", "--format", "{{.Names}}")
	names, err := name.Output()
	if err != nil || len(bytes.TrimSpace(names)) == 0 {
		t.Skipf("no matrixd container to probe: %v", err)
	}
	container := strings.Fields(string(names))[0]

	inspect := exec.Command(docker, "inspect", "-f",
		"{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", container)
	addresses, err := inspect.Output()
	if err != nil || len(bytes.TrimSpace(addresses)) == 0 {
		t.Skipf("could not read the runtime address: %v", err)
	}

	return strings.Fields(string(addresses))[0]
}

// verify signs a claim and writes it the way a verifier would.
//
// The claim bytes come from the sdk rather than from a fmt.Sprintf here: the
// signature covers the exact bytes, so the only safe way to build them is the
// one the runtime's verifier was built against.
func verify(
	t *testing.T,
	ctx context.Context,
	backend *data.Client,
	findingID, dedupKey, state string,
) *data.Finding {
	t.Helper()

	claim := buildClaim(t, dedupKey, state)
	signature := hex.EncodeToString(ed25519.Sign(verifierkey.Private(), claim))

	finding, err := backend.VerifyFinding(ctx, findingID, claim, signature, verifierkey.KeyID)
	if err != nil {
		t.Fatalf("write %s verification for %s: %v", state, dedupKey, err)
	}

	return finding
}

func buildClaim(t *testing.T, dedupKey, state string) []byte {
	t.Helper()

	claim, err := data.BuildVerificationClaim(data.VerificationClaim{
		DedupKey:   dedupKey,
		State:      state,
		ReplayID:   replayID(dedupKey),
		VerifiedBy: verifierkey.VerifiedBy,
		VerifiedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("build verification claim: %v", err)
	}

	return claim
}

// replayID is where a real verifier would put the handle of its own audited
// run. The stub has no run to point at and says so.
func replayID(dedupKey string) string {
	suffix := dedupKey
	if len(suffix) > 12 {
		suffix = suffix[:12]
	}

	return "00000000-0000-4000-8000-stub" + suffix[:8]
}

func otherKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, "not-the-harness-key-------------")

	return ed25519.NewKeyFromSeed(seed)
}

func codeOf(err error) string {
	var apiError *apierr.APIError
	if errors.As(err, &apiError) {
		return apiError.Code
	}

	return err.Error()
}

// Scan document reading. Only the parts this test judges.

type scanDocument struct {
	Findings []scanFinding `json:"findings"`
	Summary  struct {
		Findings int `json:"findings"`
	} `json:"summary"`
}

type scanFinding struct {
	DedupKey   string `json:"dedup_key"`
	AssetValue string `json:"asset_value"`
	Title      string `json:"title"`
	Risk       struct {
		Tier         string `json:"tier"`
		Score        float64
		Verification *struct {
			State      string `json:"state"`
			VerifiedBy string `json:"verified_by"`
			ReplayID   string `json:"replay_id"`
		} `json:"verification"`
		Explanation struct {
			Headline string `json:"headline"`
		} `json:"explanation"`
	} `json:"risk"`
}

func scan(t *testing.T) scanDocument {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	arguments := []string{"scan", target, "--json"}
	if resolver != "" {
		arguments = append(arguments, "--resolvers", resolver)
	}
	// See the range harness: a callback check needs a collaborator the
	// scanned network can reach, or it should be skipped out loud.
	if collaborator := os.Getenv("RANGE_OOB_COLLABORATOR"); collaborator != "" {
		arguments = append(arguments, "--oob-collaborator", collaborator)
	} else if network != "" {
		arguments = append(arguments, "--no-oob")
	}

	var command *exec.Cmd
	if scanMode == "container" {
		docker, err := exec.LookPath("docker")
		if err != nil {
			t.Skip("container scan mode needs docker")
		}
		run := []string{
			"run", "--rm", "--network", network, "--cap-add", "NET_RAW",
		}
		if stackNetwork != "" {
			run = append(run, "--network", stackNetwork)
		}
		run = append(run, []string{
			"-e", "HOME=/home/surfacematrix",
			"-e", "MATRIX_RUNTIME_URL=" + runtimeURLInNetwork,
			"-e", "MATRIX_RUNTIME_TOKEN=" + authToken,
		}...)
		if resolver != "" {
			run = append(run, "--dns", resolver)
		}
		if feedsDir != "" {
			run = append(run, "-v", feedsDir+":/feeds:ro,z")
			arguments = append(arguments, "--dir", "/feeds")
		}
		run = append(run, envOr("CTEM_IMAGE", "surfacematrix-surfacematrix"))
		command = exec.CommandContext(ctx, docker, append(run, arguments...)...)
	} else {
		if feedsDir != "" {
			arguments = append(arguments, "--dir", feedsDir)
		}
		command = exec.CommandContext(ctx, binary, arguments...)
		command.Env = append(os.Environ(),
			"MATRIX_RUNTIME_URL="+runtimeURL,
			"MATRIX_RUNTIME_TOKEN="+authToken,
		)
	}

	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		t.Logf("scan exited with %v: %s", err, strings.TrimSpace(stderr.String()))
	}

	var document scanDocument
	if err := json.Unmarshal(jsonObject(stdout.Bytes()), &document); err != nil {
		t.Fatalf("decode scan output: %v\nstderr: %s", err, stderr.String())
	}

	return document
}

func jsonObject(output []byte) []byte {
	start := bytes.IndexByte(output, '{')
	end := bytes.LastIndexByte(output, '}')
	if start < 0 || end <= start {
		return output
	}

	return output[start : end+1]
}

// pickCandidates chooses which findings the loop is demonstrated on.
//
// Only findings both scans reported are eligible, and several are taken on
// each side: this range's informational templates do not all fire every run,
// and a loop that hinged on one finding reappearing would report the product
// as broken when the range was merely noisy.
//
// The lowest-ranked are promoted and the highest-ranked demoted, so each
// assertion is about the ranking moving rather than about a tier the finding
// already had.
func pickCandidates(t *testing.T, first, second scanDocument) ([]scanFinding, []scanFinding) {
	t.Helper()

	stable := make(map[string]struct{}, len(second.Findings))
	for _, finding := range second.Findings {
		stable[finding.DedupKey] = struct{}{}
	}

	candidates := make([]scanFinding, 0, len(first.Findings))
	for _, finding := range first.Findings {
		if _, repeated := stable[finding.DedupKey]; repeated {
			candidates = append(candidates, finding)
		}
	}

	if len(candidates) < 2 {
		t.Skipf("only %d of %d findings were reported by both scans; the loop needs "+
			"two that reliably reappear", len(candidates), len(first.Findings))
	}

	perSide := min(3, len(candidates)/2)
	promote := append([]scanFinding(nil), candidates[len(candidates)-perSide:]...)
	demote := append([]scanFinding(nil), candidates[:perSide]...)

	t.Logf("verifying %d exploitable (%s) and %d not exploitable (%s)",
		len(promote), titles(promote), len(demote), titles(demote))

	return promote, demote
}

func keys(findings []scanFinding) string {
	lines := make([]string, 0, len(findings))
	for _, finding := range findings {
		lines = append(lines, fmt.Sprintf("  %s %s on %s",
			finding.DedupKey[:12], finding.Title, finding.AssetValue))
	}

	return "\n" + strings.Join(lines, "\n")
}

// titles names findings the way the log has to distinguish them: the same
// template fires on several hosts, so a title alone is ambiguous.
func titles(findings []scanFinding) string {
	names := make([]string, 0, len(findings))
	for _, finding := range findings {
		names = append(names, finding.Title+" on "+finding.AssetValue)
	}

	return strings.Join(names, "; ")
}

// firstPresent returns the first candidate the rescan reported again.
func firstPresent(document scanDocument, candidates []scanFinding) *scanFinding {
	for _, candidate := range candidates {
		for index, finding := range document.Findings {
			if finding.DedupKey == candidate.DedupKey {
				return &document.Findings[index]
			}
		}
	}

	return nil
}

func candidateByKey(candidates []scanFinding, dedupKey string) scanFinding {
	for _, candidate := range candidates {
		if candidate.DedupKey == dedupKey {
			return candidate
		}
	}

	return scanFinding{}
}

func findingByKey(t *testing.T, document scanDocument, dedupKey string) scanFinding {
	t.Helper()

	for _, finding := range document.Findings {
		if finding.DedupKey == dedupKey {
			return finding
		}
	}
	t.Fatalf("finding %q vanished from the rescan", dedupKey)

	return scanFinding{}
}

func listFindings(t *testing.T, ctx context.Context, backend *data.Client) []data.Finding {
	t.Helper()

	items, _, err := backend.ListFindings(ctx, data.FindingFilter{Limit: 200})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}

	return items
}

func findingsByDedupKey(
	t *testing.T,
	ctx context.Context,
	backend *data.Client,
) map[string]data.Finding {
	t.Helper()

	byKey := make(map[string]data.Finding)
	for _, finding := range listFindings(t, ctx, backend) {
		byKey[finding.DedupKey] = finding
	}

	return byKey
}

func requireStored(t *testing.T, stored map[string]data.Finding, dedupKey string) string {
	t.Helper()

	finding, found := stored[dedupKey]
	if !found {
		t.Fatalf("finding %q is not in the runtime: the scan did not persist it", dedupKey)
	}

	return finding.ID
}
