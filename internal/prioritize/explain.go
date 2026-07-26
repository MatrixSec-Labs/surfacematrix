// SPDX-License-Identifier: Apache-2.0

package prioritize

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Reason codes are stable machine identifiers for one line of a ranking
// rationale. Text may be reworded; codes may not.
const (
	ReasonKEVListed              = "kev-listed"
	ReasonEPSSScored             = "epss-scored"
	ReasonTemplateMatched        = "template-matched"
	ReasonSeverityOnly           = "severity-only"
	ReasonNoExploitData          = "no-exploitability-data"
	ReasonWebReachable           = "web-reachable"
	ReasonPortReachable          = "port-reachable"
	ReasonAssetReachable         = "asset-reachable-elsewhere"
	ReasonNotObserved            = "no-reachability-observed"
	ReasonShadowAsset            = "shadow-asset"
	ReasonVerifiedExploitable    = "verified-exploitable"
	ReasonVerifiedNotExploitable = "verified-not-exploitable"
	ReasonHeuristicsOverridden   = "heuristics-overridden-by-verification"
	ReasonNoBusinessContext      = "no-business-context"
	ReasonNoAttackPathData       = "no-attack-path-data"
	ReasonUnknownFactorBasis     = "unexplained-factor"
)

// Reason is one line of a ranking rationale: what drove the score, by how
// much, and on what evidence.
//
// Scored distinguishes a factor's own contribution from a contextual note.
// A note is already priced into a factor's value, so reporting a contribution
// for it would double-count what the reader sees.
type Reason struct {
	Code         string
	Factor       string
	Text         string
	Value        float64
	Contribution float64
	Scored       bool
}

// Explanation is the deterministic answer to "why does this rank here".
//
// It is generated from the score factors alone: the same factors always
// produce the same words, no model is consulted, and a scan with no
// exploitability feed still gets a full rationale that says what was missing.
type Explanation struct {
	Headline string
	Reasons  []Reason
}

// explain renders the rationale for one scored finding. Reasons are ordered
// by what actually moved the score, so the first line is the one that decided
// the ranking.
func (engine *Engine) explain(risk RiskScore, finding scoredFindingContext) Explanation {
	reasons := make([]Reason, 0, len(risk.Factors)+1)
	for _, factor := range risk.Factors {
		reasons = append(reasons, engine.factorReason(factor, risk))
	}

	sort.SliceStable(reasons, func(first, second int) bool {
		return reasons[first].Contribution > reasons[second].Contribution
	})

	// Notes follow the scored factors: they qualify a value already counted
	// above rather than adding one of their own.
	//
	// An override is stated explicitly. An operator who knows this CVE is in
	// the KEV catalogue and sees it ranked P3 is owed the reason in the same
	// place as the ranking, not in a changelog.
	if note, overridden := overrideNote(risk); overridden {
		reasons = append(reasons, note)
	}
	if risk.Shadow {
		reasons = append(reasons, Reason{
			Code:   ReasonShadowAsset,
			Factor: FactorExposure,
			Text: fmt.Sprintf(
				"%s was discovered by the scan, not requested: shadow inventory nobody is watching",
				finding.assetValue,
			),
		})
	}

	return Explanation{
		Headline: engine.headline(risk, finding),
		Reasons:  reasons,
	}
}

// overrideNote reports where a verifier's verdict contradicts what the
// heuristics would have said on their own.
func overrideNote(risk RiskScore) (Reason, bool) {
	if !risk.Verification.Verified() {
		return Reason{}, false
	}

	predicted := risk.KEV || risk.HasEPSS
	if !predicted {
		return Reason{}, false
	}

	basis := "the KEV catalog"
	if !risk.KEV {
		basis = fmt.Sprintf("an exploitation probability of %s", formatProbability(risk.EPSS))
	}

	text := fmt.Sprintf(
		"%s would have ranked this higher; a verifier tried it here and could not exploit it, "+
			"so the evidence decides",
		basis,
	)
	if risk.Verification.State == VerificationExploitable {
		text = fmt.Sprintf(
			"%s already suggested this; a verifier confirmed it here, which is why it is P0 "+
				"rather than a prediction",
			basis,
		)
	}

	return Reason{
		Code:   ReasonHeuristicsOverridden,
		Factor: FactorExploitability,
		Text:   text,
	}, true
}

// scoredFindingContext is the finding detail the wording needs.
type scoredFindingContext struct {
	assetValue string
	severity   string
}

// headline states the tier rule that placed the finding, in the operator's
// terms rather than the engine's.
func (engine *Engine) headline(risk RiskScore, finding scoredFindingContext) string {
	prefix := fmt.Sprintf("%s · %s", risk.Tier, formatScore(risk.Score))

	switch {
	case risk.Verification.State == VerificationExploitable:
		return prefix + " — verified exploitable here" + verifiedBySuffix(risk.Verification)
	case risk.Verification.State == VerificationNotExploitable:
		return prefix + " — verified not exploitable here" +
			verifiedBySuffix(risk.Verification)
	case risk.Tier == TierP0:
		return prefix + " — known exploited in the wild, and reachable"
	case risk.Tier == TierP1 && risk.KEV:
		return prefix + " — known exploited in the wild, but nothing reachable was observed"
	case risk.Tier == TierP1:
		return prefix + fmt.Sprintf(
			" — %s chance of exploitation, on a service that is reachable",
			formatProbability(risk.EPSS),
		)
	case risk.Tier == TierP2 && risk.HasEPSS && risk.EPSS >= engine.epssNotable:
		return prefix + fmt.Sprintf(" — %s chance of exploitation", formatProbability(risk.EPSS))
	case risk.Tier == TierP2:
		return prefix + fmt.Sprintf(
			" — reachable exposure rated %s, with no exploitation data to confirm it",
			displaySeverity(finding.severity),
		)
	case risk.Reachable:
		return prefix + " — reachable, but nothing indicates it is exploitable"
	default:
		return prefix + " — no exploitation evidence, and nothing reachable was observed"
	}
}

// verifiedBySuffix names who verified it, because "verified" without a
// verifier is an assertion rather than evidence.
func verifiedBySuffix(verification Verification) string {
	switch {
	case verification.VerifiedBy != "" && verification.ReplayID != "":
		return fmt.Sprintf(" (%s, replay %s)", verification.VerifiedBy, verification.ReplayID)
	case verification.VerifiedBy != "":
		return " (" + verification.VerifiedBy + ")"
	case verification.ReplayID != "":
		return fmt.Sprintf(" (replay %s)", verification.ReplayID)
	default:
		return ""
	}
}

func (engine *Engine) factorReason(factor Factor, risk RiskScore) Reason {
	reason := Reason{
		Factor:       factor.Name,
		Value:        factor.Value,
		Contribution: factor.Contribution,
		Scored:       true,
		Code:         ReasonUnknownFactorBasis,
		Text: fmt.Sprintf(
			"%s scored %s",
			strings.ReplaceAll(factor.Name, "_", " "),
			formatValue(factor.Value),
		),
	}

	details := detailMap(factor)
	switch factor.Basis {
	case BasisVerifiedExploitable:
		reason.Code = ReasonVerifiedExploitable
		reason.Text = verifiedText(details, true)
	case BasisVerifiedNotExploitable:
		reason.Code = ReasonVerifiedNotExploitable
		reason.Text = verifiedText(details, false)
	case BasisKEV:
		reason.Code = ReasonKEVListed
		reason.Text = kevText(details)
	case BasisEPSS:
		reason.Code = ReasonEPSSScored
		reason.Text = epssText(details, risk.EPSS)
	case BasisTemplateMatch:
		reason.Code = ReasonTemplateMatched
		reason.Text = templateText(details)
	case BasisSeverity:
		reason.Code = ReasonSeverityOnly
		reason.Text = severityText(details, factor.Available)
		if !factor.Available {
			reason.Code = ReasonNoExploitData
		}
	case BasisWebReachable:
		reason.Code = ReasonWebReachable
		reason.Text = webReachableText(details)
	case BasisPortReachable:
		reason.Code = ReasonPortReachable
		reason.Text = fmt.Sprintf("an open port was observed on %s", details["service"])
	case BasisAssetHasPorts:
		reason.Code = ReasonAssetReachable
		reason.Text = "the asset exposes other services, but nothing was observed on this one"
	case BasisNoObservation:
		reason.Code = ReasonNotObserved
		reason.Text = "no reachable service was observed for this finding"
	case BasisNoBusinessContext:
		reason.Code = ReasonNoBusinessContext
		reason.Text = fmt.Sprintf(
			"no business context yet: scored at the neutral default %s",
			formatValue(factor.Value),
		)
	case BasisNoAttackPathData:
		reason.Code = ReasonNoAttackPathData
		reason.Text = "no attack-path analysis yet: contributes nothing to the score"
	}

	return reason
}

// verifiedText states what was verified, by whom, and where the audit lives.
func verifiedText(details map[string]string, exploitable bool) string {
	text := "verified not exploitable in this environment"
	if exploitable {
		text = "reproduced here by a verifier, so exploitability is evidence rather than prediction"
	}

	if by := details["verified_by"]; by != "" {
		text += ", by " + by
	}
	if at := details["verified_at"]; at != "" {
		text += " on " + at
	}
	if replay := details["replay_id"]; replay != "" {
		text += " (replay " + replay + ")"
	}

	return text
}

func kevText(details map[string]string) string {
	text := "listed in the CISA known-exploited catalog"
	if added := details["kev_date_added"]; added != "" {
		text += ", added " + added
	}
	if details["kev_known_ransomware"] == "true" {
		text += ", with known ransomware campaign use"
	}

	return text
}

func epssText(details map[string]string, score float64) string {
	text := fmt.Sprintf("%s chance of exploitation in the next 30 days", formatProbability(score))
	if percentile := details["epss_percentile"]; percentile != "" {
		if parsed, err := strconv.ParseFloat(percentile, 64); err == nil {
			text += fmt.Sprintf(" (higher than %s of all scored CVEs)", formatProbability(parsed))
		}
	}

	return text
}

func templateText(details map[string]string) string {
	text := "a detection template matched, so a working check exists"
	if template := details["template"]; template != "" {
		text += fmt.Sprintf(" (%s", template)
		if engine := details["engine"]; engine != "" {
			text += " via " + engine
		}
		text += ")"
	}

	return text
}

func severityText(details map[string]string, available bool) string {
	if !available {
		return "no exploitability evidence at all: no catalog entry, no score, no matched check"
	}

	return fmt.Sprintf(
		"rated %s by the reporting engine, with no exploitation data to confirm it",
		displaySeverity(details["severity_raw"]),
	)
}

func webReachableText(details map[string]string) string {
	text := "reachable over the web"
	if service := details["service"]; service != "" {
		text += " on " + service
	}
	if status := details["http_status"]; status != "" {
		text += fmt.Sprintf(" (HTTP %s)", status)
	}

	return text
}

func detailMap(factor Factor) map[string]string {
	details := make(map[string]string, len(factor.Details))
	for _, detail := range factor.Details {
		details[detail.Key] = detail.Value
	}

	return details
}

func displaySeverity(severity string) string {
	normalized := normalizeSeverity(severity)
	if normalized == "" {
		return "unknown severity"
	}

	return normalized
}

func formatScore(score float64) string {
	return strconv.FormatFloat(score, 'f', 1, 64)
}

func formatValue(value float64) string {
	return strconv.FormatFloat(value, 'f', 2, 64)
}

// formatProbability renders a 0..1 probability as a percentage without
// implying more precision than the source has.
func formatProbability(value float64) string {
	percent := value * 100
	if percent > 0 && percent < 1 {
		return "<1%"
	}

	return strconv.FormatFloat(percent, 'f', 1, 64) + "%"
}
