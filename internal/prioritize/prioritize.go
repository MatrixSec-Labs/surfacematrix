// SPDX-License-Identifier: Apache-2.0

// Package prioritize ranks exposures by how exploitable they actually are,
// not by how many CVEs a scanner counted.
//
// The model has two layers. Hard rules place a finding in a tier: a known
// exploited vulnerability on something an attacker can reach outranks a high
// CVSS score on something they cannot, structurally, without depending on
// weight tuning. A weighted score then orders findings inside their tier.
// Every factor keeps its raw inputs so a score can be recomputed, audited and
// explained.
package prioritize

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize/feeds"
)

// Tier is the hard-rule priority band. Tiers are compared before scores, so a
// reachable known-exploited exposure can never be outranked by an unreachable
// one with a higher score.
type Tier int

const (
	// TierP0 is a known exploited vulnerability on a reachable service.
	TierP0 Tier = iota
	// TierP1 is a known exploited vulnerability that is not reachable, or a
	// high exploitation probability on something reachable.
	TierP1
	// TierP2 is a notable exploitation probability, or a reachable exposure
	// rated high or critical.
	TierP2
	// TierP3 is everything else.
	TierP3
)

// String returns the printable tier label.
func (tier Tier) String() string {
	switch tier {
	case TierP0:
		return "P0"
	case TierP1:
		return "P1"
	case TierP2:
		return "P2"
	default:
		return "P3"
	}
}

// Factor names, in the order they appear in a RiskScore.
const (
	FactorExploitability      = "exploitability"
	FactorExposure            = "exposure"
	FactorBusinessCriticality = "business_criticality"
	FactorAttackPath          = "attack_path"
)

// Bases record which evidence decided a factor's value, so an explanation can
// name it rather than guess.
const (
	BasisKEV           = "kev"
	BasisEPSS          = "epss"
	BasisTemplateMatch = "template-match"
	BasisSeverity      = "severity"
	BasisUnknown       = "unknown"

	BasisWebReachable  = "web-reachable"
	BasisPortReachable = "port-reachable"
	BasisAssetHasPorts = "asset-has-open-ports"
	BasisNoObservation = "no-observed-service"

	BasisNoBusinessContext = "no-business-context"
	BasisNoAttackPathData  = "no-attack-path-data"

	BasisVerifiedExploitable    = "verified-exploitable"
	BasisVerifiedNotExploitable = "verified-not-exploitable"
)

// Verification states, mirroring data-model v0.3.
const (
	VerificationUnverified     = "unverified"
	VerificationExploitable    = "verified_exploitable"
	VerificationNotExploitable = "verified_not_exploitable"
)

// Verification is a verifier's verdict on whether an exposure is exploitable
// in this environment.
//
// This is the difference between a catalogue saying an exploit exists
// somewhere and somebody having reproduced it here. ReplayID points at the
// verifier's audited record: the claim is checkable without this repository
// holding an exploit, a credential or any evidence in the clear.
type Verification struct {
	State      string
	VerifiedBy string
	ReplayID   string
	VerifiedAt time.Time
}

// Verified reports whether this verdict carries evidence either way.
func (verification Verification) Verified() bool {
	return verification.State == VerificationExploitable ||
		verification.State == VerificationNotExploitable
}

// Detail is one raw input preserved behind a factor value.
type Detail struct {
	Key   string
	Value string
}

// Factor is one scoring dimension: its normalized value, the weight applied,
// what it contributed, and the raw evidence behind it.
//
// Available reports whether real data backed the value. An unavailable factor
// uses a documented neutral default instead of being dropped, so scores stay
// comparable across scans as data sources come online.
type Factor struct {
	Name         string
	Value        float64
	Weight       float64
	Contribution float64
	Available    bool
	Basis        string
	Details      []Detail
}

// RiskScore is the explainable ranking of one finding.
type RiskScore struct {
	DedupKey  string
	Tier      Tier
	Score     float64
	Factors   []Factor
	KEV       bool
	EPSS      float64
	HasEPSS   bool
	Reachable bool
	Shadow    bool
	// Verification is the verifier's verdict that decided the tier, when
	// there was one. Kept on the score so an explanation, an audit and a
	// recomputation all see the same evidence.
	Verification Verification
}

// Factor returns a scoring factor by name.
func (score RiskScore) Factor(name string) (Factor, bool) {
	for _, factor := range score.Factors {
		if factor.Name == name {
			return factor, true
		}
	}

	return Factor{}, false
}

// ScoredFinding pairs a graph finding with its risk score and the
// deterministic rationale for that score.
type ScoredFinding struct {
	Record      graph.FindingRecord
	Risk        RiskScore
	Explanation Explanation
}

// Weights are the per-factor weights of the in-tier score. They are
// normalized to sum to one, so the score always lands in 0..100 whatever
// scale an operator configures them on.
type Weights struct {
	Exploitability      float64
	Exposure            float64
	BusinessCriticality float64
	AttackPath          float64
}

// DefaultWeights favours exploitability and reachability, which is the whole
// point of the model: what an attacker can use and get to.
func DefaultWeights() Weights {
	return Weights{
		Exploitability:      0.50,
		Exposure:            0.30,
		BusinessCriticality: 0.15,
		AttackPath:          0.05,
	}
}

func (weights Weights) sum() float64 {
	return weights.Exploitability + weights.Exposure +
		weights.BusinessCriticality + weights.AttackPath
}

// normalized scales the weights to sum to one, falling back to the defaults
// when the configuration is unusable.
func (weights Weights) normalized() Weights {
	if weights.Exploitability < 0 || weights.Exposure < 0 ||
		weights.BusinessCriticality < 0 || weights.AttackPath < 0 {
		return DefaultWeights()
	}

	total := weights.sum()
	if total <= 0 {
		return DefaultWeights()
	}

	return Weights{
		Exploitability:      weights.Exploitability / total,
		Exposure:            weights.Exposure / total,
		BusinessCriticality: weights.BusinessCriticality / total,
		AttackPath:          weights.AttackPath / total,
	}
}

// Threshold defaults for the tier rules.
const (
	// DefaultEPSSHigh is the exploitation probability that promotes a
	// reachable finding to P1.
	DefaultEPSSHigh = 0.5
	// DefaultEPSSNotable is the probability that makes a finding P2.
	DefaultEPSSNotable = 0.1
	// DefaultBusinessCriticality is the neutral value used until asset
	// ownership and business context exist (v1).
	DefaultBusinessCriticality = 0.5
)

// Config configures the ranking engine. The zero value is usable: it ranks
// without feeds, on default weights and thresholds.
type Config struct {
	Feeds               *feeds.Feeds
	Weights             Weights
	EPSSHigh            float64
	EPSSNotable         float64
	BusinessCriticality float64
}

// Engine ranks findings.
type Engine struct {
	feeds               *feeds.Feeds
	weights             Weights
	epssHigh            float64
	epssNotable         float64
	businessCriticality float64
}

// New builds a ranking engine, filling in defaults for unset configuration.
// A nil feed set is valid: the engine degrades to severity and exposure and
// says so in the factors.
func New(config Config) *Engine {
	epssHigh := config.EPSSHigh
	if epssHigh <= 0 {
		epssHigh = DefaultEPSSHigh
	}
	epssNotable := config.EPSSNotable
	if epssNotable <= 0 {
		epssNotable = DefaultEPSSNotable
	}
	business := config.BusinessCriticality
	if business <= 0 {
		business = DefaultBusinessCriticality
	}

	return &Engine{
		feeds:               config.Feeds,
		weights:             config.Weights.normalized(),
		epssHigh:            epssHigh,
		epssNotable:         epssNotable,
		businessCriticality: business,
	}
}

// Weights returns the normalized weights in use.
func (engine *Engine) Weights() Weights {
	return engine.weights
}

// Input is the slice of the graph the engine needs to judge exposure.
type Input struct {
	Findings []graph.FindingRecord
	Services []graph.ServiceRecord
	// RequestedAssets are the assets the operator asked to scan. Anything
	// else the scan found is treated as shadow inventory.
	RequestedAssets []string
	// Verifications are verifier verdicts by dedup_key, as persisted by
	// whoever did the verifying. A scan produces findings; it does not
	// verify them, so this evidence arrives from outside the scan.
	Verifications map[string]Verification
}

// Rank scores every finding and returns them ordered by tier, then by score
// descending, then by dedup_key so the order is reproducible.
func (engine *Engine) Rank(input Input) []ScoredFinding {
	context := newExposureContext(input)
	scored := make([]ScoredFinding, 0, len(input.Findings))
	for _, record := range input.Findings {
		risk := engine.score(record, context)
		scored = append(scored, ScoredFinding{
			Record: record,
			Risk:   risk,
			Explanation: engine.explain(risk, scoredFindingContext{
				assetValue: record.Finding.AssetValue,
				severity:   record.Finding.Severity,
			}),
		})
	}

	sort.SliceStable(scored, func(first, second int) bool {
		left, right := scored[first].Risk, scored[second].Risk
		if left.Tier != right.Tier {
			return left.Tier < right.Tier
		}
		if left.Score != right.Score {
			return left.Score > right.Score
		}

		return left.DedupKey < right.DedupKey
	})

	return scored
}

func (engine *Engine) score(record graph.FindingRecord, context exposureContext) RiskScore {
	verification := context.verificationFor(record.DedupKey)
	exploitability := engine.exploitabilityFactor(record.Finding, verification)
	exposure := engine.exposureFactor(record.Finding, context)
	business := engine.businessFactor()
	attackPath := engine.attackPathFactor()

	score := RiskScore{
		DedupKey:     record.DedupKey,
		Factors:      []Factor{exploitability, exposure, business, attackPath},
		Reachable:    isReachable(exposure),
		Shadow:       context.isShadow(record.Finding.AssetValue),
		Verification: verification,
	}

	if _, ok := engine.feeds.KEV(record.Finding.CVE); ok {
		score.KEV = true
	}
	if epss, ok := engine.feeds.EPSS(record.Finding.CVE); ok {
		score.EPSS = epss.Score
		score.HasEPSS = true
	}

	total := 0.0
	for index := range score.Factors {
		total += score.Factors[index].Contribution
	}
	score.Score = round1(total)
	score.Tier = engine.tier(score, record.Finding)

	return score
}

// tier applies the hard rules. Reachability is what separates "an attacker
// can use this today" from "an attacker would have to get inside first".
//
// A verifier's verdict comes first and overrides every heuristic below it,
// in both directions. KEV, EPSS and severity are all predictions about
// whether something can be exploited; a verification is a report that
// somebody tried it here. Evidence outranks prediction, including when the
// evidence is negative: a KEV-listed, reachable, CVSS-critical exposure that
// was verified not exploitable in this environment is exactly the noise this
// product exists to stop an operator from chasing.
func (engine *Engine) tier(score RiskScore, finding graph.Finding) Tier {
	switch score.Verification.State {
	case VerificationExploitable:
		return TierP0
	case VerificationNotExploitable:
		return TierP3
	}

	switch {
	case score.KEV && score.Reachable:
		return TierP0
	case score.KEV:
		return TierP1
	case score.HasEPSS && score.EPSS >= engine.epssHigh && score.Reachable:
		return TierP1
	case score.HasEPSS && score.EPSS >= engine.epssNotable:
		return TierP2
	case score.Reachable && isSevere(finding.Severity):
		return TierP2
	default:
		return TierP3
	}
}

// exploitabilityFactor answers "can this actually be exploited", preferring
// evidence of real-world exploitation over predicted probability, a working
// check over a rating, and a rating over nothing.
func (engine *Engine) exploitabilityFactor(
	finding graph.Finding,
	verification Verification,
) Factor {
	factor := Factor{
		Name:   FactorExploitability,
		Weight: engine.weights.Exploitability,
		Basis:  BasisUnknown,
	}

	// A verdict from somebody who tried it is the strongest evidence there
	// is, so it settles this factor rather than being averaged with guesses
	// about the same question. Leaving the factor on KEV while the tier said
	// "verified not exploitable" would put a contradiction in the score.
	if verification.Verified() {
		factor.Available = true
		factor.Value = 0
		factor.Basis = BasisVerifiedNotExploitable
		if verification.State == VerificationExploitable {
			factor.Value = 1.0
			factor.Basis = BasisVerifiedExploitable
		}
		factor.Details = append(factor.Details,
			Detail{Key: "verified_by", Value: verification.VerifiedBy},
			Detail{Key: "replay_id", Value: verification.ReplayID},
		)
		if !verification.VerifiedAt.IsZero() {
			factor.Details = append(factor.Details, Detail{
				Key:   "verified_at",
				Value: verification.VerifiedAt.UTC().Format(time.RFC3339),
			})
		}

		return factor
	}

	if entry, ok := engine.feeds.KEV(finding.CVE); ok {
		factor.Value = 1.0
		factor.Available = true
		factor.Basis = BasisKEV
		factor.Details = append(factor.Details,
			Detail{Key: "cve", Value: feeds.NormalizeCVE(finding.CVE)},
			Detail{Key: "kev_known_ransomware", Value: strconv.FormatBool(entry.KnownRansomware)},
		)
		if !entry.DateAdded.IsZero() {
			factor.Details = append(factor.Details, Detail{
				Key:   "kev_date_added",
				Value: entry.DateAdded.Format("2006-01-02"),
			})
		}

		return engine.finish(factor)
	}

	if epss, ok := engine.feeds.EPSS(finding.CVE); ok {
		// Any CVE with a probability model floors above a pure rating, and
		// scales with the probability itself.
		factor.Value = clamp(0.30 + 0.60*epss.Score)
		factor.Available = true
		factor.Basis = BasisEPSS
		factor.Details = append(factor.Details,
			Detail{Key: "cve", Value: feeds.NormalizeCVE(finding.CVE)},
			Detail{Key: "epss_score", Value: strconv.FormatFloat(epss.Score, 'f', 6, 64)},
			Detail{Key: "epss_percentile", Value: strconv.FormatFloat(epss.Percentile, 'f', 6, 64)},
		)

		return engine.finish(factor)
	}

	if template := strings.TrimSpace(finding.Template); template != "" {
		// A template matched, so a working check exists for this exposure.
		// That is weaker evidence than KEV but stronger than a rating.
		factor.Value = 0.50
		factor.Available = true
		factor.Basis = BasisTemplateMatch
		factor.Details = append(factor.Details,
			Detail{Key: "template", Value: template},
			Detail{Key: "engine", Value: finding.SourceEngine},
		)

		return engine.finish(factor)
	}

	factor.Value = severityValue(finding.Severity)
	factor.Basis = BasisSeverity
	factor.Available = normalizeSeverity(finding.Severity) != ""
	factor.Details = append(factor.Details, Detail{
		Key:   "severity_raw",
		Value: finding.Severity,
	})

	return engine.finish(factor)
}

// exposureFactor answers "can an attacker reach it", using what the scan
// observed rather than what a CVE record claims.
func (engine *Engine) exposureFactor(finding graph.Finding, context exposureContext) Factor {
	factor := Factor{
		Name:   FactorExposure,
		Weight: engine.weights.Exposure,
		Basis:  BasisNoObservation,
		Value:  0.20,
	}

	if service, ok := context.serviceFor(finding); ok {
		factor.Available = true
		factor.Details = append(factor.Details, Detail{
			Key:   "service",
			Value: graph.ServiceIdentity(service),
		})
		if service.HTTP != nil && (service.HTTP.URL != "" || service.HTTP.StatusCode > 0) {
			factor.Value = 1.0
			factor.Basis = BasisWebReachable
			if service.HTTP.StatusCode > 0 {
				factor.Details = append(factor.Details, Detail{
					Key:   "http_status",
					Value: strconv.Itoa(service.HTTP.StatusCode),
				})
			}
		} else {
			factor.Value = 0.80
			factor.Basis = BasisPortReachable
		}
	} else if context.hasServices(finding.AssetValue) {
		factor.Value = 0.50
		factor.Available = true
		factor.Basis = BasisAssetHasPorts
	}

	if context.isShadow(finding.AssetValue) {
		// Inventory nobody asked for is inventory nobody is watching.
		factor.Value = clamp(factor.Value + 0.10)
		factor.Details = append(factor.Details, Detail{Key: "shadow_asset", Value: "true"})
	}

	return engine.finish(factor)
}

// businessFactor is a documented neutral until asset ownership and business
// context land (v1). It is never silently treated as real data.
func (engine *Engine) businessFactor() Factor {
	return engine.finish(Factor{
		Name:      FactorBusinessCriticality,
		Weight:    engine.weights.BusinessCriticality,
		Value:     engine.businessCriticality,
		Available: false,
		Basis:     BasisNoBusinessContext,
		Details: []Detail{{
			Key:   "neutral_default",
			Value: strconv.FormatFloat(engine.businessCriticality, 'f', 2, 64),
		}},
	})
}

// attackPathFactor stays zero until attack-path analysis exists (v1): an
// unknown path is not a path, so it adds nothing rather than inventing a
// proxy signal.
func (engine *Engine) attackPathFactor() Factor {
	return engine.finish(Factor{
		Name:      FactorAttackPath,
		Weight:    engine.weights.AttackPath,
		Value:     0,
		Available: false,
		Basis:     BasisNoAttackPathData,
	})
}

func (engine *Engine) finish(factor Factor) Factor {
	factor.Value = clamp(factor.Value)
	factor.Contribution = round2(100 * factor.Weight * factor.Value)

	return factor
}

// exposureContext indexes the graph so exposure lookups stay cheap.
type exposureContext struct {
	byAssetAndPort map[string]graph.Service
	byAsset        map[string][]graph.Service
	requested      map[string]struct{}
	verifications  map[string]Verification
}

func newExposureContext(input Input) exposureContext {
	context := exposureContext{
		byAssetAndPort: make(map[string]graph.Service),
		byAsset:        make(map[string][]graph.Service),
		requested:      make(map[string]struct{}, len(input.RequestedAssets)),
		verifications:  input.Verifications,
	}

	for _, record := range input.Services {
		asset := normalize(record.Service.AssetValue)
		key := asset + "|" + strconv.FormatUint(uint64(record.Service.Port), 10)
		existing, exists := context.byAssetAndPort[key]
		if !exists || richer(record.Service, existing) {
			context.byAssetAndPort[key] = record.Service
		}
		context.byAsset[asset] = append(context.byAsset[asset], record.Service)
	}
	for _, asset := range input.RequestedAssets {
		context.requested[normalize(asset)] = struct{}{}
	}

	return context
}

// verificationFor returns the verdict recorded for a finding, if any. A
// verdict that says "unverified" is treated as no verdict: it reports that
// nobody looked, which is what its absence already says.
func (context exposureContext) verificationFor(dedupKey string) Verification {
	verification, found := context.verifications[dedupKey]
	if !found || !verification.Verified() {
		return Verification{}
	}

	return verification
}

// serviceFor resolves the service a finding sits on. A finding without a port
// resolves only when the asset runs exactly one service, so reachability is
// never assumed from an unrelated port.
func (context exposureContext) serviceFor(finding graph.Finding) (graph.Service, bool) {
	asset := normalize(finding.AssetValue)
	if finding.Port != 0 {
		service, ok := context.byAssetAndPort[asset+"|"+strconv.FormatUint(uint64(finding.Port), 10)]

		return service, ok
	}

	services := context.byAsset[asset]
	if len(services) == 1 {
		return services[0], true
	}

	return graph.Service{}, false
}

func (context exposureContext) hasServices(assetValue string) bool {
	return len(context.byAsset[normalize(assetValue)]) > 0
}

// isShadow reports whether an asset was discovered rather than requested. With
// no requested list, nothing is treated as shadow.
func (context exposureContext) isShadow(assetValue string) bool {
	if len(context.requested) == 0 {
		return false
	}
	_, requested := context.requested[normalize(assetValue)]

	return !requested
}

// richer prefers the service report carrying web metadata.
func richer(candidate, existing graph.Service) bool {
	return candidate.HTTP != nil && existing.HTTP == nil
}

func isReachable(exposure Factor) bool {
	return exposure.Basis == BasisWebReachable || exposure.Basis == BasisPortReachable
}

// severityValue maps an engine severity rating onto the exploitability scale.
// Ratings stay structurally below evidence: the best rating is worth less
// than a matched template, let alone a KEV entry.
func severityValue(severity string) float64 {
	switch normalizeSeverity(severity) {
	case "critical":
		return 0.40
	case "high":
		return 0.30
	case "medium":
		return 0.20
	case "low":
		return 0.10
	case "info":
		return 0.05
	default:
		return 0.05
	}
}

func isSevere(severity string) bool {
	switch normalizeSeverity(severity) {
	case "critical", "high":
		return true
	default:
		return false
	}
}

func normalizeSeverity(severity string) string {
	return strings.ToLower(strings.TrimSpace(severity))
}

func normalize(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func clamp(value float64) float64 {
	if value < 0 {
		return 0
	}
	if value > 1 {
		return 1
	}

	return value
}

func round1(value float64) float64 {
	return math.Round(value*10) / 10
}

func round2(value float64) float64 {
	return math.Round(value*100) / 100
}
