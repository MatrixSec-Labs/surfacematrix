// SPDX-License-Identifier: Apache-2.0

// Package rangecheck reads a rangematrix ground-truth manifest and grades a
// scan against it.
//
// A range without an answer key is a playground: you look at the output, it
// looks plausible, and nothing was tested. The manifest states what was
// planted — which assets exist, which findings are real, which of those are
// genuinely exploitable, and which exposure must outrank which — so a scan can
// be graded rather than admired.
//
// This package holds the grading, separate from the harness that brings a
// range up, so the rules can be tested without one.
package rangecheck

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// ManifestVersion is the newest range-manifest contract this package reads,
// from MatrixSec-Labs/handbook contracts/range-manifest.md.
const ManifestVersion = "0.1.1"

// SupportedManifestVersions are the contract versions this build can grade
// against.
//
// More than one, because the contract's additions are additive by design: a
// v0.1.0 manifest stays valid, and v0.1.1's segment reachability and
// attack-path expectations are for the depth consumers rather than for this
// one. A version outside this list is refused rather than read on a guess —
// a silently misread answer key grades against the wrong answers.
var SupportedManifestVersions = []string{"0.1.0", "0.1.1"}

// SupportsManifestVersion reports whether a manifest can be graded here.
func SupportsManifestVersion(version string) bool {
	for _, supported := range SupportedManifestVersions {
		if version == supported {
			return true
		}
	}

	return false
}

// Manifest is a scenario's ground truth.
type Manifest struct {
	SchemaVersion string       `json:"schema_version"`
	Scenario      Scenario     `json:"scenario"`
	Assets        []Asset      `json:"assets"`
	Findings      []Finding    `json:"findings"`
	Expectations  Expectations `json:"expectations"`
}

// Scenario identifies the range.
type Scenario struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Isolation string   `json:"isolation"`
	Segments  []string `json:"segments"`
}

// Asset is something planted in the range.
type Asset struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Value string `json:"value"`
	// Segment and Reachable describe where it sits relative to the discovery
	// vantage point. An unreachable asset is not a recall failure.
	Segment   string `json:"segment"`
	Reachable bool   `json:"reachable"`
	Shadow    bool   `json:"shadow"`
	// DiscoverableBy names the engines that can find it. Empty means nothing
	// in the golden path is expected to.
	DiscoverableBy []string `json:"discoverable_by"`
	// Decoy assets are benign. Finding them is right; flagging them is not.
	Decoy bool `json:"decoy"`
}

// Finding is an exposure planted in the range.
type Finding struct {
	ID          string   `json:"id"`
	AssetID     string   `json:"asset_id"`
	Kind        string   `json:"kind"`
	Title       string   `json:"title"`
	CVE         *string  `json:"cve"`
	KEV         bool     `json:"kev"`
	EPSS        *float64 `json:"epss"`
	SeverityRaw string   `json:"severity_raw"`
	// TrulyExploitable is the distinction the whole product is built around:
	// a CVSS-critical finding that cannot actually be exploited here is not
	// the thing to fix first.
	TrulyExploitable bool   `json:"truly_exploitable"`
	ExpectedTier     string `json:"expected_tier"`
	DetectableBy     string `json:"detectable_by"`
}

// Expectations are the assertions the scenario author wants made.
type Expectations struct {
	MinAssetsDiscovered int      `json:"min_assets_discovered"`
	MustNotFlagAssetIDs []string `json:"must_not_flag_asset_ids"`
	Ranking             []Order  `json:"ranking"`
}

// Order requires one finding to outrank another.
type Order struct {
	FindingID string `json:"finding_id"`
	Above     string `json:"above"`
}

// LoadManifest reads and validates a scenario's ground truth.
func LoadManifest(path string) (Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("read manifest: %w", err)
	}

	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return Manifest{}, fmt.Errorf("parse manifest: %w", err)
	}

	if !SupportsManifestVersion(manifest.SchemaVersion) {
		return Manifest{}, fmt.Errorf(
			"manifest is range-manifest %s, this build grades %s: re-vendor the contract before grading against it",
			manifest.SchemaVersion, strings.Join(SupportedManifestVersions, "/"),
		)
	}
	if len(manifest.Assets) == 0 || len(manifest.Findings) == 0 {
		return Manifest{}, fmt.Errorf(
			"manifest %q declares no assets or no findings, so it can grade nothing",
			manifest.Scenario.ID,
		)
	}

	return manifest, nil
}

// asset returns the planted asset with an ID.
func (manifest Manifest) asset(id string) (Asset, bool) {
	for _, asset := range manifest.Assets {
		if asset.ID == id {
			return asset, true
		}
	}

	return Asset{}, false
}

// ExpectedAssets are the assets a scan run from the declared vantage point
// should discover: reachable, and named by at least one engine.
//
// An asset the scenario says is unreachable is not counted against recall.
// Missing it is the correct answer, and a range that plants one exists to
// check exactly that.
func (manifest Manifest) ExpectedAssets() []Asset {
	expected := make([]Asset, 0, len(manifest.Assets))
	for _, asset := range manifest.Assets {
		if asset.Reachable && len(asset.DiscoverableBy) > 0 {
			expected = append(expected, asset)
		}
	}

	return expected
}
