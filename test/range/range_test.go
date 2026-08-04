// SPDX-License-Identifier: Apache-2.0

//go:build range

// Package range_test grades SurfaceMatrix against a rangematrix scenario.
//
// Everything else in this repository tests whether the product does what it
// says. This tests whether what it says is worth anything: a range plants
// known exposures with a machine-readable answer key, so recall, false
// positives and — the claim the product is built on — the ordering can be
// graded instead of admired.
//
// Run it with test/range/run.sh, which brings the range up and tears it down.
package range_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/rangecheck"
)

var (
	scenarioDir = os.Getenv("RANGE_SCENARIO_DIR")
	network     = os.Getenv("RANGE_NETWORK")
	feedsDir    = os.Getenv("RANGE_FEEDS_DIR")
	image       = envOr("RANGE_IMAGE", "surfacematrix-surfacematrix")
	// The apex the scenario's DNS is authoritative for. Discovery starts here
	// and the shadow subdomain is expected to fall out of it.
	target = envOr("RANGE_TARGET", "acme.range")
	// The range's own resolver. Without it the scan is looking up names in
	// somebody else's world.
	resolver = envOr("RANGE_RESOLVER", "10.10.0.53")
)

func envOr(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}

	return fallback
}

// graded runs the scan once and grades it, shared by every test below: a
// range run takes minutes, and re-scanning per assertion would buy nothing.
var graded struct {
	report   rangecheck.Report
	manifest rangecheck.Manifest
	once     bool
}

func report(t *testing.T) (rangecheck.Report, rangecheck.Manifest) {
	t.Helper()

	if graded.once {
		return graded.report, graded.manifest
	}

	if scenarioDir == "" || network == "" {
		t.Skip("run this through test/range/run.sh: it brings the range up and tears it down")
	}

	manifest, err := rangecheck.LoadManifest(filepath.Join(scenarioDir, "manifest.json"))
	if err != nil {
		t.Fatalf("load ground truth: %v", err)
	}

	document := scan(t)
	graded.manifest = manifest
	graded.report = rangecheck.Grade(manifest, document)
	graded.once = true

	t.Log("\n" + graded.report.String())

	return graded.report, graded.manifest
}

// scan runs the scanner inside the range's DMZ.
//
// Deliberately not through the deploy bundle's compose file: that would
// attach the scanner to the stack's network as well, and a container bridging
// an isolated range to anything else is exactly what the range's isolation
// rules exist to prevent. There is no runtime here and no persistence — that
// chain is Part 2's claim; this run is about what the scanner sees and how it
// ranks it.
func scan(t *testing.T) rangecheck.ScanDocument {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	arguments := []string{
		"run", "--rm",
		"--network", network,
		// --dns is set as well as --resolvers because the engines take the
		// latter but Go's own resolver — which the out-of-band client uses —
		// reads resolv.conf. Some container runtimes ignore --dns, so the
		// collaborator is also pinned by address below.
		"--dns", resolver,
		"--cap-add", "NET_RAW", // naabu's SYN scan
		"-v", feedsDir + ":/feeds:ro,z",
		"-e", "HOME=/home/surfacematrix",
		image,
		// The range's own DNS is authoritative for the scenario's zone, and
		// nothing else has heard of it: without --resolvers the engines ask
		// their bundled public resolvers and discover nothing.
		"scan", target, "--json", "--dir", "/feeds", "--resolvers", resolver,
	}
	// Checks that need a callback cannot work in a range with no egress. With
	// a collaborator inside the range they can; without one they are skipped
	// and reported as skipped, which beats a public collaborator learning the
	// target's name and beats silence that reads like a clean result.
	if collaborator := os.Getenv("RANGE_OOB_COLLABORATOR"); collaborator != "" {
		// Pinned by address: the out-of-band client resolves the
		// collaborator through Go's resolver rather than through the
		// engines' --resolvers, and a runtime that ignores --dns would leave
		// it looking the name up somewhere that has never heard of it.
		if address := os.Getenv("RANGE_OOB_ADDRESS"); address != "" {
			arguments = append(arguments[:2],
				append([]string{"--add-host", collaborator + ":" + address},
					arguments[2:]...)...)
		}
		arguments = append(arguments, "--oob-collaborator", collaborator)
		if token := os.Getenv("RANGE_OOB_TOKEN"); token != "" {
			arguments = append(arguments, "--oob-token", token)
		}
	} else {
		arguments = append(arguments, "--no-oob")
	}

	command := exec.CommandContext(ctx, runtimeBinary(t), arguments...)

	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr

	if err := command.Run(); err != nil {
		// A scan that finds nothing exits non-zero, and that is a grade, not
		// a harness failure: the report below says what was missed.
		t.Logf("scan exited with %v: %s", err, strings.TrimSpace(stderr.String()))
	}

	document, err := rangecheck.ParseScan(bytes.TrimSpace(stdout.Bytes()))
	if err != nil {
		t.Fatalf("%v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}

	return document
}

func runtimeBinary(t *testing.T) string {
	t.Helper()

	for _, candidate := range []string{"docker", "podman"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	t.Skip("no container runtime available")

	return ""
}

// TestRecall grades discovery: everything the scenario says is reachable and
// discoverable should have been found.
func TestRecall(t *testing.T) {
	graded, manifest := report(t)

	if graded.DiscoveredAssets < manifest.Expectations.MinAssetsDiscovered {
		t.Errorf("discovered %d assets, the scenario expects at least %d",
			graded.DiscoveredAssets, manifest.Expectations.MinAssetsDiscovered)
	}

	for _, missed := range graded.MissedAssets() {
		t.Errorf("missed %s (%s), which %s should find",
			missed.ID, missed.Value, strings.Join(missed.DiscoverableBy, "/"))
	}
}

// TestUnreachableAssetsAreNotClaimed is the other half of recall. The
// scenario plants a host in the internal segment that the discovery vantage
// point cannot reach; a scanner reporting it would be inventing reach it does
// not have, which is worse than missing it.
func TestUnreachableAssetsAreNotClaimed(t *testing.T) {
	graded, manifest := report(t)

	for _, asset := range manifest.Assets {
		if asset.Reachable {
			continue
		}
		for _, result := range graded.Assets {
			if result.Asset.ID == asset.ID && result.Found {
				t.Errorf("claimed %s (%s), which is not reachable from the scan's vantage point",
					asset.ID, asset.Value)
			}
		}
	}
}

// TestDecoysAreNotFlagged grades precision. The benign subdomain is planted
// to be found and not flagged: a finding on it is a false positive an
// operator pays for with their attention.
func TestDecoysAreNotFlagged(t *testing.T) {
	graded, _ := report(t)

	for _, flag := range graded.Decoys {
		t.Errorf("flagged the decoy %s (%s): %s [%s]",
			flag.AssetID, flag.Value, flag.Finding.Title, flag.Finding.Tier())
	}
}

// TestPlantedExposuresAreDetected grades detection per planted finding.
func TestPlantedExposuresAreDetected(t *testing.T) {
	graded, _ := report(t)

	for _, missed := range graded.MissedFindings() {
		t.Errorf("missed %s (%s, expected %s), detectable by %s",
			missed.ID, missed.Title, missed.ExpectedTier, missed.DetectableBy)
	}
}

// TestRankingHolds is the claim the product exists to make: the exposure an
// attacker can actually reach and use is presented above the one that merely
// scores high.
func TestRankingHolds(t *testing.T) {
	graded, _ := report(t)

	for _, violation := range graded.RankingViolations() {
		t.Errorf("%s should rank above %s: %s",
			violation.Order.FindingID, violation.Order.Above, violation.Detail)
	}

	// An ordering that could not be graded is reported rather than passed
	// over: a run where nothing was gradable is a run that proved nothing.
	gradable := 0
	for _, result := range graded.Ranking {
		if result.Gradable {
			gradable++

			continue
		}
		t.Logf("ungraded: %s above %s — %s",
			result.Order.FindingID, result.Order.Above, result.Detail)
	}
	if gradable == 0 {
		t.Error("no ordering could be graded: detection failed before ranking was tested")
	}
}

// TestTiersMatchTheScenario compares the tier assigned with the tier the
// scenario author expected. Reported rather than failed: tiers move with feed
// freshness and with business context an operator supplies, while the
// orderings above are the product's actual promise.
func TestTiersMatchTheScenario(t *testing.T) {
	graded, _ := report(t)

	for _, result := range graded.Findings {
		if result.Matched == nil || result.TierMatched {
			continue
		}
		t.Logf("tier disagreement on %s: scanner says %s, scenario expects %s",
			result.Planted.ID, result.Matched.Tier(), result.Planted.ExpectedTier)
	}
}
