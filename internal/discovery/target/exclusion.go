// SPDX-License-Identifier: Apache-2.0

package target

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

type excludedIP struct {
	addr  netip.Addr
	value string
}

type excludedPrefix struct {
	prefix netip.Prefix
	value  string
}

// ExclusionSet contains validated targets that discovery must not scan.
type ExclusionSet struct {
	ips      []excludedIP
	prefixes []excludedPrefix
	domains  []string
}

// ExcludedTarget records a hard-blocked target and the exclusion that blocked
// it.
type ExcludedTarget struct {
	Target Target
	Reason string
}

// FilterResult separates accepted, excluded, and invalid discovery targets.
type FilterResult struct {
	Accepted []Target
	Excluded []ExcludedTarget
	Invalid  []InvalidTarget
}

// LoadExclusions loads a strict, line-oriented exclusion list.
//
// Blank lines and lines whose first non-space character is '#' are ignored.
// Every other line must be an IP address, CIDR prefix, or domain.
func LoadExclusions(r io.Reader) (*ExclusionSet, error) {
	if r == nil {
		return nil, errors.New("exclusion reader is nil")
	}

	set := &ExclusionSet{}
	scanner := bufio.NewScanner(r)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.Contains(line, "/") {
			prefix, err := netip.ParsePrefix(line)
			if err != nil {
				return nil, fmt.Errorf(
					"invalid exclusion at line %d: invalid CIDR %q: %w",
					lineNumber,
					line,
					err,
				)
			}
			set.prefixes = append(set.prefixes, excludedPrefix{
				prefix: prefix,
				value:  prefix.String(),
			})
			continue
		}

		if addr, err := netip.ParseAddr(line); err == nil {
			set.ips = append(set.ips, excludedIP{addr: addr, value: addr.String()})
			continue
		}

		host, _, err := normalizeHostname(line)
		if err != nil {
			return nil, fmt.Errorf(
				"invalid exclusion at line %d: %q is not an IP, CIDR, or domain: %w",
				lineNumber,
				line,
				err,
			)
		}
		set.domains = append(set.domains, host)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read exclusion line %d: %w", lineNumber+1, err)
	}

	return set, nil
}

// Match reports whether a target must be blocked and identifies the matching
// exclusion entry.
func (e *ExclusionSet) Match(t Target) (blocked bool, reason string) {
	if e == nil {
		return false, ""
	}

	switch t.Kind {
	case KindIP:
		addr, err := netip.ParseAddr(t.Value)
		if err != nil {
			return false, ""
		}
		for _, excluded := range e.ips {
			if addr == excluded.addr {
				return true, fmt.Sprintf("excluded by IP %s", excluded.value)
			}
		}
		for _, excluded := range e.prefixes {
			if excluded.prefix.Contains(addr) {
				return true, fmt.Sprintf("excluded by CIDR %s", excluded.value)
			}
		}
	case KindCIDR:
		prefix, err := netip.ParsePrefix(t.Value)
		if err != nil {
			return false, ""
		}
		for _, excluded := range e.prefixes {
			if prefix.Overlaps(excluded.prefix) {
				// TODO: support CIDR subtraction only if a future specification
				// can preserve the fail-closed exclusion boundary.
				return true, fmt.Sprintf("excluded by CIDR %s", excluded.value)
			}
		}
		for _, excluded := range e.ips {
			if prefix.Contains(excluded.addr) {
				return true, fmt.Sprintf("excluded by IP %s", excluded.value)
			}
		}
	case KindDomain, KindSubdomain:
		host := strings.ToLower(t.Value)
		for _, excluded := range e.domains {
			if host == excluded || strings.HasSuffix(host, "."+excluded) {
				return true, fmt.Sprintf("excluded by domain %s", excluded)
			}
		}
	case KindASN:
		// TODO: expand ASNs to prefixes through an approved, auditable source.
		return false, "ASN targets are not matched against IP/CIDR exclusions (offline limitation; TODO: expand ASN prefixes)"
	}

	return false, ""
}

// Filter hard-blocks every matched target. A blocked target is appended only
// to Excluded and can never be appended to Accepted.
func Filter(targets []Target, excl *ExclusionSet) FilterResult {
	var result FilterResult
	for _, candidate := range targets {
		blocked, reason := excl.Match(candidate)
		if blocked {
			result.Excluded = append(result.Excluded, ExcludedTarget{
				Target: candidate,
				Reason: reason,
			})
			continue
		}

		result.Accepted = append(result.Accepted, candidate)
	}

	return result
}
