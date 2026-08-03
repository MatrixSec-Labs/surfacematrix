// SPDX-License-Identifier: Apache-2.0

package cvematch

import (
	"sort"
	"strconv"
	"strings"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

// SourceEngine labels findings produced here, so an operator reading a
// finding can tell "a check ran and matched" from "a banner said so".
const SourceEngine = "version-match"

// Fingerprint is one product and version a service announced about itself.
type Fingerprint struct {
	Product string
	Version string
	// Origin is where the claim came from: the Server header, or technology
	// detection. It ends up in the finding, because the two are not equally
	// trustworthy and the operator is the one who has to judge.
	Origin string
}

// Origins of a fingerprint.
const (
	OriginServerHeader = "server-header"
	OriginTechDetect   = "tech-detect"
)

// Matcher applies a ruleset to observed services.
type Matcher struct {
	ruleset Ruleset
}

// NewMatcher builds a matcher for a ruleset.
func NewMatcher(ruleset Ruleset) *Matcher {
	return &Matcher{ruleset: ruleset}
}

// Source returns where the rules came from.
func (matcher *Matcher) Source() string { return matcher.ruleset.Source }

// Rules returns how many rules are loaded.
func (matcher *Matcher) Rules() int { return len(matcher.ruleset.Rules) }

// Findings returns one finding per (service, rule) match.
//
// Deduplication is by the graph's own identity rules, so a product matched by
// both the Server header and technology detection produces one finding rather
// than two.
func (matcher *Matcher) Findings(services []graph.ServiceRecord) []graph.Finding {
	if matcher == nil || len(matcher.ruleset.Rules) == 0 {
		return nil
	}

	seen := make(map[string]struct{})
	findings := make([]graph.Finding, 0)

	for _, record := range services {
		service := record.Service
		for _, fingerprint := range FingerprintsOf(service) {
			observed, ok := parseVersion(fingerprint.Version)
			if !ok {
				// A product with no version says nothing about which
				// advisories apply, and guessing would be worse than silence.
				continue
			}

			for _, rule := range matcher.ruleset.Rules {
				if !rule.matches(fingerprint.Product, observed) {
					continue
				}

				// One finding per service and CVE. The same product is
				// often announced twice — a Server header and a detected
				// technology — and reporting the same vulnerability once per
				// place it was mentioned would be noise dressed as coverage.
				// Fingerprints are read in a fixed order, so which mention
				// gets reported is deterministic rather than incidental.
				finding := findingFor(service, fingerprint, rule)
				key := finding.AssetValue + "|" +
					strconv.Itoa(int(finding.Port)) + "|" + finding.CVE
				if _, duplicate := seen[key]; duplicate {
					continue
				}
				seen[key] = struct{}{}
				findings = append(findings, finding)
			}
		}
	}

	sort.SliceStable(findings, func(first, second int) bool {
		if findings[first].AssetValue != findings[second].AssetValue {
			return findings[first].AssetValue < findings[second].AssetValue
		}

		return findings[first].CVE < findings[second].CVE
	})

	return findings
}

func findingFor(service graph.Service, fingerprint Fingerprint, rule Rule) graph.Finding {
	title := rule.Title
	if title == "" {
		title = rule.Product + " " + rule.CVE
	}

	product := rule.Product
	if product == "" {
		product = fingerprint.Product
	}

	matchedAt := service.AssetValue
	if service.HTTP != nil && service.HTTP.URL != "" {
		matchedAt = service.HTTP.URL
	}

	return graph.Finding{
		AssetValue: service.AssetValue,
		Kind:       graph.FindingKindCVE,
		CVE:        strings.ToUpper(strings.TrimSpace(rule.CVE)),
		Port:       service.Port,
		Title: title + " (" + product + " " + fingerprint.Version +
			", from the " + originLabel(fingerprint.Origin) + ")",
		Severity:     rule.Severity,
		SourceEngine: SourceEngine,
		MatchedAt:    matchedAt,
	}
}

func originLabel(origin string) string {
	switch origin {
	case OriginServerHeader:
		return "Server header"
	case OriginTechDetect:
		return "detected technology"
	default:
		return "service fingerprint"
	}
}

// FingerprintsOf reads every product and version a service announced.
func FingerprintsOf(service graph.Service) []Fingerprint {
	if service.HTTP == nil {
		return nil
	}

	fingerprints := make([]Fingerprint, 0, 1+len(service.HTTP.Technologies))
	if product, version, ok := splitFingerprint(service.HTTP.Webserver, "/"); ok {
		fingerprints = append(fingerprints, Fingerprint{
			Product: product,
			Version: version,
			Origin:  OriginServerHeader,
		})
	}
	for _, technology := range service.HTTP.Technologies {
		if product, version, ok := splitFingerprint(technology, ":"); ok {
			fingerprints = append(fingerprints, Fingerprint{
				Product: product,
				Version: version,
				Origin:  OriginTechDetect,
			})
		}
	}

	return fingerprints
}

// splitFingerprint separates a product from its version.
//
// The two forms in play are the Server header's "nginx/1.27.5" and technology
// detection's "Apache Solr:8.11.0". Anything with no version is dropped by
// the caller, so a bare product name is returned without one rather than
// guessed at.
func splitFingerprint(value, separator string) (string, string, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", "", false
	}

	product, version, found := strings.Cut(trimmed, separator)
	if !found {
		return "", "", false
	}

	product = strings.TrimSpace(product)
	// The Server header often carries a platform note: "Apache/2.4.49 (Unix)".
	version = strings.TrimSpace(version)
	if index := strings.IndexAny(version, " \t("); index > 0 {
		version = version[:index]
	}

	if product == "" || version == "" {
		return "", "", false
	}

	return product, version, true
}
