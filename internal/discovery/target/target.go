// SPDX-License-Identifier: Apache-2.0

// Package target parses and filters discovery targets before they reach a
// discovery engine.
package target

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Kind identifies the syntax and discovery scope represented by a Target.
type Kind string

const (
	KindDomain    Kind = "domain"
	KindSubdomain Kind = "subdomain"
	KindIP        Kind = "ip"
	KindCIDR      Kind = "cidr"
	KindASN       Kind = "asn"
)

var (
	asnPattern           = regexp.MustCompile(`^(?i:AS)(\d+)$`)
	hostnameLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Target is a validated and normalized discovery target.
type Target struct {
	Raw   string
	Kind  Kind
	Value string
}

// InvalidTarget records an input that could not be parsed.
type InvalidTarget struct {
	Raw string
	Err error
}

// ParseTarget validates and normalizes one discovery target.
//
// Domain and subdomain classification deliberately uses label count as an M1
// heuristic. TODO: use the Public Suffix List for exact registrable-domain
// classification when adding that dependency is approved.
func ParseTarget(raw string) (Target, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return Target{}, errors.New("target is empty")
	}

	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return Target{}, fmt.Errorf("invalid CIDR %q: %w", value, err)
		}

		return Target{Raw: value, Kind: KindCIDR, Value: prefix.String()}, nil
	}

	if addr, err := netip.ParseAddr(value); err == nil {
		return Target{Raw: value, Kind: KindIP, Value: addr.String()}, nil
	}

	if matches := asnPattern.FindStringSubmatch(value); matches != nil {
		return Target{Raw: value, Kind: KindASN, Value: "AS" + matches[1]}, nil
	}
	if len(value) >= 2 &&
		strings.EqualFold(value[:2], "AS") &&
		!strings.Contains(value, ".") {
		return Target{}, fmt.Errorf(
			"invalid ASN %q: ASN must be AS followed only by digits",
			value,
		)
	}

	host, labelCount, err := normalizeHostname(value)
	if err != nil {
		return Target{}, fmt.Errorf("invalid target %q: %w", value, err)
	}

	kind := KindSubdomain
	if labelCount == 2 {
		kind = KindDomain
	}

	return Target{Raw: value, Kind: kind, Value: host}, nil
}

// ParseTargets parses all inputs, collecting invalid entries instead of
// stopping at the first error.
func ParseTargets(raws []string) (valid []Target, invalid []InvalidTarget) {
	for _, raw := range raws {
		parsed, err := ParseTarget(raw)
		if err != nil {
			invalid = append(invalid, InvalidTarget{Raw: raw, Err: err})
			continue
		}

		valid = append(valid, parsed)
	}

	return valid, invalid
}

func normalizeHostname(value string) (string, int, error) {
	host := strings.ToLower(value)
	if len(host) > 253 {
		return "", 0, fmt.Errorf("hostname is %d bytes; maximum is 253", len(host))
	}

	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", 0, errors.New("domain requires at least two labels")
	}

	for index, label := range labels {
		if label == "" {
			return "", 0, fmt.Errorf("hostname label %d is empty", index+1)
		}
		if len(label) > 63 {
			return "", 0, fmt.Errorf(
				"hostname label %q is %d bytes; maximum is 63",
				label,
				len(label),
			)
		}
		if !hostnameLabelPattern.MatchString(label) {
			return "", 0, fmt.Errorf(
				"hostname label %q must contain only letters, digits, or interior hyphens",
				label,
			)
		}
	}

	return host, len(labels), nil
}
