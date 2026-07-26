// SPDX-License-Identifier: Apache-2.0

package rangecheck

import (
	"fmt"
	"sort"
	"strings"
)

// Report is a scan graded against a range's ground truth.
//
// Every category is kept separate because they fail for different reasons and
// mean different things: missing an asset is a discovery gap, flagging a decoy
// is noise an operator pays for, and mis-ordering two findings is the ranking
// claim itself being wrong.
type Report struct {
	Scenario string
	Assets   []AssetResult
	Findings []FindingResult
	Decoys   []DecoyFlag
	Ranking  []RankingResult
	Stages   []ScanStage

	// DiscoveredAssets is everything the scan found, planted or not. A range
	// is a closed world, but the scanner does not know that, so this is
	// reported rather than asserted against.
	DiscoveredAssets int
	MinExpected      int
}

// AssetResult is one planted asset, found or missed.
type AssetResult struct {
	Asset Asset
	Found bool
	Via   string
}

// FindingResult is one planted exposure, detected or missed.
type FindingResult struct {
	Planted Finding
	Matched *ScanFinding
	// TierMatched compares the tier the scanner assigned with the tier the
	// scenario expects. False with no match at all is not a tier problem.
	TierMatched bool
}

// DecoyFlag is a finding raised against an asset the scenario planted as
// benign: a false positive with a name.
type DecoyFlag struct {
	AssetID string
	Value   string
	Finding ScanFinding
}

// RankingResult is one required ordering, held or violated.
type RankingResult struct {
	Order    Order
	Held     bool
	Detail   string
	Gradable bool
}

// Grade compares a scan against a manifest.
func Grade(manifest Manifest, document ScanDocument) Report {
	report := Report{
		Scenario:         manifest.Scenario.ID,
		Stages:           document.Stages,
		DiscoveredAssets: len(document.Assets),
		MinExpected:      manifest.Expectations.MinAssetsDiscovered,
	}

	for _, asset := range manifest.ExpectedAssets() {
		via, found := document.matchesAsset(asset)
		report.Assets = append(report.Assets, AssetResult{Asset: asset, Found: found, Via: via})
	}

	matches := map[string]*ScanFinding{}
	for _, planted := range manifest.Findings {
		matched := match(manifest, document, planted)
		matches[planted.ID] = matched

		result := FindingResult{Planted: planted, Matched: matched}
		if matched != nil {
			result.TierMatched = strings.EqualFold(matched.Tier(), planted.ExpectedTier)
		}
		report.Findings = append(report.Findings, result)
	}

	report.Decoys = decoyFlags(manifest, document)
	report.Ranking = gradeRanking(manifest, matches)

	return report
}

// match finds the scanner's version of a planted finding.
//
// Identities are tried strongest first. A CVE is one both sides agree on. The
// scenario's own detectable_by hint is next: when ground truth says
// "nuclei:git-config", the template that fired is a far better identity than
// the category it was filed under — a template exposing a credential in a
// config file can be read as a leaked secret or as an exposed service, and
// grading a scanner down for choosing the other reading would test taxonomy
// rather than detection. Kind on the same asset is the last resort.
func match(manifest Manifest, document ScanDocument, planted Finding) *ScanFinding {
	if planted.CVE != nil && *planted.CVE != "" {
		for index, found := range document.Findings {
			if strings.EqualFold(found.CVE, *planted.CVE) {
				return &document.Findings[index]
			}
		}

		return nil
	}

	if template := templateHint(planted.DetectableBy); template != "" {
		for index, found := range document.Findings {
			if strings.EqualFold(found.Template, template) {
				return &document.Findings[index]
			}
		}
	}

	asset, known := manifest.asset(planted.AssetID)
	if !known {
		return nil
	}
	target := normalise(asset.Value)

	for index, found := range document.Findings {
		if !strings.EqualFold(found.Kind, planted.Kind) {
			continue
		}
		if normalise(found.AssetValue) == target ||
			strings.Contains(normalise(found.AssetValue), target) ||
			strings.Contains(target, normalise(found.AssetValue)) {
			return &document.Findings[index]
		}
	}

	return nil
}

// templateHint reads a detector out of the scenario's detectable_by note.
//
// The contract's field is prose ("naabu:5432 + service-version fingerprint"),
// so only the unambiguous form is used: a single engine:template pair with
// nothing else in it.
func templateHint(detectableBy string) string {
	value := strings.TrimSpace(detectableBy)
	if value == "" || strings.ContainsAny(value, " +,") {
		return ""
	}

	engine, template, found := strings.Cut(value, ":")
	if !found || !strings.EqualFold(engine, "nuclei") {
		return ""
	}

	return strings.TrimSpace(template)
}

// decoyFlags lists findings raised against assets the scenario planted as
// benign.
func decoyFlags(manifest Manifest, document ScanDocument) []DecoyFlag {
	flags := make([]DecoyFlag, 0)

	for _, id := range manifest.Expectations.MustNotFlagAssetIDs {
		asset, known := manifest.asset(id)
		if !known {
			continue
		}
		target := normalise(asset.Value)

		for _, found := range document.Findings {
			if normalise(found.AssetValue) != target {
				continue
			}
			flags = append(flags, DecoyFlag{AssetID: id, Value: asset.Value, Finding: found})
		}
	}

	return flags
}

// gradeRanking checks each required ordering.
//
// An ordering can only be graded when both findings were detected: an
// undetected finding is a recall failure, and counting it again as a ranking
// failure would report one problem twice.
func gradeRanking(manifest Manifest, matches map[string]*ScanFinding) []RankingResult {
	results := make([]RankingResult, 0, len(manifest.Expectations.Ranking))

	for _, order := range manifest.Expectations.Ranking {
		result := RankingResult{Order: order}

		higher, lower := matches[order.FindingID], matches[order.Above]
		switch {
		case higher == nil && lower == nil:
			result.Detail = "neither finding was detected"
		case higher == nil:
			result.Detail = order.FindingID + " was not detected"
		case lower == nil:
			result.Detail = order.Above + " was not detected"
		default:
			result.Gradable = true
			result.Held = outranks(*higher, *lower)
			result.Detail = fmt.Sprintf("%s %s/%.1f vs %s %s/%.1f",
				order.FindingID, higher.Tier(), higher.Score(),
				order.Above, lower.Tier(), lower.Score())
		}

		results = append(results, result)
	}

	return results
}

// outranks reports whether one finding is presented above another: tier
// first, then score inside the tier, which is the order an operator reads.
func outranks(higher, lower ScanFinding) bool {
	high, low := tierRank(higher.Tier()), tierRank(lower.Tier())
	if high != low {
		return high < low
	}

	return higher.Score() > lower.Score()
}

func tierRank(tier string) int {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "P0":
		return 0
	case "P1":
		return 1
	case "P2":
		return 2
	case "P3":
		return 3
	default:
		return 4
	}
}

// MissedAssets returns the planted assets a scan should have found and did
// not.
func (report Report) MissedAssets() []Asset {
	missed := make([]Asset, 0)
	for _, result := range report.Assets {
		if !result.Found {
			missed = append(missed, result.Asset)
		}
	}

	return missed
}

// MissedFindings returns the planted exposures a scan did not detect.
func (report Report) MissedFindings() []Finding {
	missed := make([]Finding, 0)
	for _, result := range report.Findings {
		if result.Matched == nil {
			missed = append(missed, result.Planted)
		}
	}

	return missed
}

// RankingViolations returns the orderings that were graded and did not hold.
func (report Report) RankingViolations() []RankingResult {
	violations := make([]RankingResult, 0)
	for _, result := range report.Ranking {
		if result.Gradable && !result.Held {
			violations = append(violations, result)
		}
	}

	return violations
}

// Recall is the share of expected assets that were discovered.
func (report Report) Recall() float64 {
	if len(report.Assets) == 0 {
		return 0
	}

	found := 0
	for _, result := range report.Assets {
		if result.Found {
			found++
		}
	}

	return float64(found) / float64(len(report.Assets))
}

// String renders the report the way a person would want to read it after a
// run: what was planted, what was found, and where the scanner was wrong.
func (report Report) String() string {
	var out strings.Builder

	fmt.Fprintf(&out, "range %s\n", report.Scenario)
	fmt.Fprintf(&out, "  assets: %d discovered, recall %.0f%% of %d expected (manifest floor %d)\n",
		report.DiscoveredAssets, report.Recall()*100, len(report.Assets), report.MinExpected)

	for _, result := range report.Assets {
		status := "MISSED"
		if result.Found {
			status = "found via " + result.Via
		}
		fmt.Fprintf(&out, "    %-6s %-24s %s\n", result.Asset.ID, result.Asset.Value, status)
	}

	out.WriteString("  findings:\n")
	for _, result := range report.Findings {
		if result.Matched == nil {
			fmt.Fprintf(&out, "    %-6s %-12s MISSED (%s)\n",
				result.Planted.ID, result.Planted.ExpectedTier, result.Planted.DetectableBy)

			continue
		}
		tier := result.Matched.Tier()
		if !result.TierMatched {
			tier = fmt.Sprintf("%s (expected %s)", tier, result.Planted.ExpectedTier)
		}
		fmt.Fprintf(&out, "    %-6s %-12s score %.1f  %s\n",
			result.Planted.ID, tier, result.Matched.Score(), result.Matched.Title)
	}

	if len(report.Decoys) > 0 {
		out.WriteString("  decoys flagged:\n")
		for _, flag := range report.Decoys {
			fmt.Fprintf(&out, "    %s (%s): %s\n", flag.AssetID, flag.Value, flag.Finding.Title)
		}
	}

	out.WriteString("  ranking:\n")
	for _, result := range report.Ranking {
		status := "ungradable"
		if result.Gradable {
			status = "held"
			if !result.Held {
				status = "VIOLATED"
			}
		}
		fmt.Fprintf(&out, "    %s above %s: %s — %s\n",
			result.Order.FindingID, result.Order.Above, status, result.Detail)
	}

	stages := make([]string, 0, len(report.Stages))
	for _, stage := range report.Stages {
		stages = append(stages, stage.Stage+"="+stage.Status)
	}
	sort.Strings(stages)
	fmt.Fprintf(&out, "  stages: %s\n", strings.Join(stages, " "))

	return out.String()
}
