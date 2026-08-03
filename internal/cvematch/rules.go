// SPDX-License-Identifier: Apache-2.0

package cvematch

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// RulesetVersion is the ruleset document layout this build reads.
const RulesetVersion = "0.1"

// Ruleset is a set of product-version ranges that are known to be vulnerable.
type Ruleset struct {
	SchemaVersion string `json:"schema_version"`
	// Source says where the rules came from, so an operator reading a finding
	// can tell a shipped rule from their own.
	Source string `json:"source"`
	Rules  []Rule `json:"rules"`
}

// Rule maps one product's version range onto one vulnerability.
//
// Ranges are half-open — introduced is included, fixed is excluded — because
// that is how an advisory states them and how an off-by-one gets noticed.
type Rule struct {
	// Product is the display name. Aliases are what actually gets matched,
	// because a header says "nginx" where an advisory says "NGINX Open
	// Source".
	Product string   `json:"product"`
	Aliases []string `json:"aliases"`
	CVE     string   `json:"cve"`
	// Introduced is the first affected version. Empty means "every version
	// before Fixed".
	Introduced string `json:"introduced"`
	// Fixed is the first version that is not affected. Empty means the range
	// is open-ended, which is what an unfixed or end-of-life product looks
	// like.
	Fixed    string `json:"fixed"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	// Note is the caveat an operator needs to judge the match: what the
	// version alone cannot tell them.
	Note string `json:"note"`
}

// Match is one rule matching one observed version.
type Match struct {
	Rule    Rule
	Product string
	Version string
}

// LoadRuleset reads a ruleset from a file.
func LoadRuleset(path string) (Ruleset, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Ruleset{}, fmt.Errorf("read CVE ruleset: %w", err)
	}

	var ruleset Ruleset
	if err := json.Unmarshal(raw, &ruleset); err != nil {
		return Ruleset{}, fmt.Errorf("parse CVE ruleset %q: %w", path, err)
	}
	if err := ruleset.validate(); err != nil {
		return Ruleset{}, fmt.Errorf("CVE ruleset %q: %w", path, err)
	}
	if ruleset.Source == "" {
		ruleset.Source = path
	}

	return ruleset, nil
}

func (ruleset Ruleset) validate() error {
	if ruleset.SchemaVersion != RulesetVersion {
		return fmt.Errorf(
			"is schema %q, this build reads %q",
			ruleset.SchemaVersion, RulesetVersion,
		)
	}
	if len(ruleset.Rules) == 0 {
		return fmt.Errorf("declares no rules")
	}

	for index, rule := range ruleset.Rules {
		switch {
		case strings.TrimSpace(rule.CVE) == "":
			return fmt.Errorf("rule %d has no CVE", index)
		case strings.TrimSpace(rule.Product) == "" && len(rule.Aliases) == 0:
			return fmt.Errorf("rule %d (%s) matches no product", index, rule.CVE)
		case rule.Introduced == "" && rule.Fixed == "":
			// A rule with no bounds matches every version of a product,
			// which is never what an advisory says and always a mistake in
			// the file.
			return fmt.Errorf("rule %d (%s) has no version range", index, rule.CVE)
		}

		if rule.Introduced != "" {
			if _, ok := parseVersion(rule.Introduced); !ok {
				return fmt.Errorf("rule %d (%s) has an unreadable introduced version %q",
					index, rule.CVE, rule.Introduced)
			}
		}
		if rule.Fixed != "" {
			if _, ok := parseVersion(rule.Fixed); !ok {
				return fmt.Errorf("rule %d (%s) has an unreadable fixed version %q",
					index, rule.CVE, rule.Fixed)
			}
		}
	}

	return nil
}

// matches reports whether a rule covers an observed product and version.
func (rule Rule) matches(product string, observed version) bool {
	if !rule.covers(product) {
		return false
	}

	if rule.Introduced != "" {
		introduced, ok := parseVersion(rule.Introduced)
		if !ok || !observed.atLeast(introduced) {
			return false
		}
	}
	if rule.Fixed != "" {
		fixed, ok := parseVersion(rule.Fixed)
		if !ok || !observed.below(fixed) {
			return false
		}
	}

	return true
}

// covers reports whether a rule is about this product.
//
// Matching is exact on a normalised name rather than a substring test: "nginx"
// must not match "nginx-ingress", and a rule for "solr" must not fire on
// "solrix".
func (rule Rule) covers(product string) bool {
	normalised := normaliseProduct(product)
	if normalised == "" {
		return false
	}

	if normaliseProduct(rule.Product) == normalised {
		return true
	}
	for _, alias := range rule.Aliases {
		if normaliseProduct(alias) == normalised {
			return true
		}
	}

	return false
}

func normaliseProduct(value string) string {
	lowered := strings.ToLower(strings.TrimSpace(value))
	lowered = strings.ReplaceAll(lowered, "_", " ")
	lowered = strings.ReplaceAll(lowered, "-", " ")

	return strings.Join(strings.Fields(lowered), " ")
}
