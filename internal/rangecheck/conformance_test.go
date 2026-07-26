// SPDX-License-Identifier: Apache-2.0

package rangecheck_test

import (
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/rangecheck"
)

// ConformanceManifest is the handbook's range-manifest example, vendored
// verbatim from MatrixSec-Labs/handbook contracts/range-manifest/
// conformance.json at blob b604d7a133bc2ed1577cfe18e3de0e9107c34ce7
// (contract v0.1.0, ADR-0015).
//
// rangematrix produces these; this repository consumes them. Reading the
// contract's own example here means a producer-side change shows up as a
// failing test rather than as a range run that grades against nothing.
const ConformanceManifest = "testdata/range-manifest-conformance.json"

// TestVendoredManifestIsPinned fails if the vendored example drifts from the
// contract version this build reads.
func TestVendoredManifestIsPinned(t *testing.T) {
	manifest, err := rangecheck.LoadManifest(ConformanceManifest)
	if err != nil {
		t.Fatalf("load vendored manifest: %v", err)
	}

	if !rangecheck.SupportsManifestVersion(manifest.SchemaVersion) {
		t.Errorf("schema_version = %q, which this build does not grade: re-vendored without updating the pin?",
			manifest.SchemaVersion)
	}

	// The example is the shape the grader depends on: assets to find, a decoy
	// not to flag, and orderings to hold. A vendored file missing any of them
	// would parse and prove nothing.
	if len(manifest.Assets) == 0 {
		t.Error("the contract example declares no assets")
	}
	if len(manifest.Expectations.MustNotFlagAssetIDs) == 0 {
		t.Error("the contract example declares no decoy, so precision is ungraded")
	}
	if len(manifest.Expectations.Ranking) == 0 {
		t.Error("the contract example declares no ranking expectations")
	}
}

// TestContractExampleIsGradable runs the grader over the contract's own
// example. The point is not the verdict but that every field the grader reads
// is one the contract actually defines.
func TestContractExampleIsGradable(t *testing.T) {
	manifest, err := rangecheck.LoadManifest(ConformanceManifest)
	if err != nil {
		t.Fatalf("load vendored manifest: %v", err)
	}

	// An empty scan: everything expected is missed, nothing is flagged, and
	// no ordering can be graded.
	report := rangecheck.Grade(manifest, rangecheck.ScanDocument{SchemaVersion: "0.2"})

	if len(report.MissedAssets()) != len(manifest.ExpectedAssets()) {
		t.Errorf("missed %d of %d expected assets on an empty scan",
			len(report.MissedAssets()), len(manifest.ExpectedAssets()))
	}
	if len(report.Decoys) != 0 {
		t.Errorf("decoys = %v, want none: an empty scan flags nothing", report.Decoys)
	}
	for _, result := range report.Ranking {
		if result.Gradable {
			t.Errorf("%v graded on an empty scan", result.Order)
		}
	}

	// Every finding the contract example declares must be one the grader can
	// look for: a kind and either a CVE or an asset to match it on.
	for _, planted := range manifest.Findings {
		if planted.Kind == "" {
			t.Errorf("finding %s has no kind, so it can never be matched", planted.ID)
		}
		if (planted.CVE == nil || *planted.CVE == "") && planted.AssetID == "" {
			t.Errorf("finding %s has neither a CVE nor an asset to match it on", planted.ID)
		}
		if planted.ExpectedTier == "" {
			t.Errorf("finding %s declares no expected tier", planted.ID)
		}
	}
}
