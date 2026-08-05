// SPDX-License-Identifier: Apache-2.0

// Package scope decides what a scan is allowed to touch.
//
// Discovery spreads by design: a subdomain search returns names nobody
// listed, a certificate names hosts belonging to somebody else, a shared
// address hosts a stranger. That is useful for inventory and dangerous for
// probing — the same reflex that finds a forgotten staging box also finds a
// third party's, and scanning that one is unauthorised access rather than
// thoroughness.
//
// So scope is a first-class input, not a filter bolted on afterwards. It says
// what an operator has authorisation for, discovery may report anything, and
// nothing outside the scope is ever probed.
//
// The model is deliberately small and fail-closed:
//
//   - example.com        exactly that host
//   - *.example.com      that host and anything under it
//   - 203.0.113.10       exactly that address
//   - 203.0.113.0/24     any address inside
//   - !dev.example.com   never, whatever else says otherwise
//
// An entry nobody wrote is not in scope. A value that cannot be parsed is not
// in scope. An exclusion always wins.
package scope

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strings"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/target"
)

// Decision is the outcome of a scope check.
type Decision struct {
	InScope bool
	// Reason names the entry that decided it, so an operator can see which
	// line of their scope let something in or kept it out.
	Reason string
}

// Scope is an authorisation boundary: what may be probed, and what may never
// be.
type Scope struct {
	hosts      []hostRule
	prefixes   []prefixRule
	addresses  []addressRule
	exclusions []rule
	// derived marks a scope inferred from the requested targets rather than
	// supplied by the operator. It changes nothing about enforcement; it
	// changes what the scan says about itself.
	derived bool
}

type rule struct {
	raw string
	// wildcard entries cover subdomains as well as the name itself.
	wildcard bool
	host     string
	addr     netip.Addr
	prefix   netip.Prefix
	kind     ruleKind
}

type ruleKind int

const (
	ruleHost ruleKind = iota
	ruleAddress
	rulePrefix
)

type hostRule struct{ rule }
type addressRule struct{ rule }
type prefixRule struct{ rule }

// IsEmpty reports whether the scope authorises nothing.
func (scope *Scope) IsEmpty() bool {
	return scope == nil ||
		(len(scope.hosts) == 0 && len(scope.prefixes) == 0 && len(scope.addresses) == 0)
}

// Derived reports whether this scope was inferred from the requested targets.
func (scope *Scope) Derived() bool {
	return scope != nil && scope.derived
}

// Entries returns the scope as text, for reporting what a scan was authorised
// to touch.
func (scope *Scope) Entries() []string {
	if scope == nil {
		return nil
	}

	entries := make([]string, 0, len(scope.hosts)+len(scope.addresses)+len(scope.prefixes))
	for _, entry := range scope.hosts {
		entries = append(entries, entry.raw)
	}
	for _, entry := range scope.addresses {
		entries = append(entries, entry.raw)
	}
	for _, entry := range scope.prefixes {
		entries = append(entries, entry.raw)
	}
	for _, entry := range scope.exclusions {
		entries = append(entries, "!"+entry.raw)
	}

	return entries
}

// ExclusionEntries returns this scope's exclusions in entry form, so
// another scope can be narrowed by them.
func (scope *Scope) ExclusionEntries() []string {
	if scope == nil {
		return []string{}
	}

	entries := make([]string, 0, len(scope.exclusions))
	for _, entry := range scope.exclusions {
		entries = append(entries, "!"+entry.raw)
	}

	return entries
}

// Parse builds a scope from entries: one per line or one per flag value.
//
// Blank lines and comments are ignored. A leading "!" marks an entry as out
// of scope, which overrides every inclusion.
func Parse(entries []string) (*Scope, error) {
	scope := &Scope{}

	for index, raw := range entries {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		excluded := false
		if strings.HasPrefix(line, "!") {
			excluded = true
			line = strings.TrimSpace(strings.TrimPrefix(line, "!"))
			if line == "" {
				return nil, fmt.Errorf("scope entry %d: %q excludes nothing", index+1, raw)
			}
		}

		parsed, err := parseEntry(line)
		if err != nil {
			return nil, fmt.Errorf("scope entry %d (%q): %w", index+1, raw, err)
		}

		if excluded {
			scope.exclusions = append(scope.exclusions, parsed)

			continue
		}
		scope.add(parsed)
	}

	return scope, nil
}

// Load reads a scope file.
func Load(reader io.Reader) (*Scope, error) {
	if reader == nil {
		return nil, errors.New("scope reader is nil")
	}

	entries := make([]string, 0, 16)
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		entries = append(entries, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read scope: %w", err)
	}

	return Parse(entries)
}

func (scope *Scope) add(parsed rule) {
	switch parsed.kind {
	case ruleHost:
		scope.hosts = append(scope.hosts, hostRule{parsed})
	case ruleAddress:
		scope.addresses = append(scope.addresses, addressRule{parsed})
	case rulePrefix:
		scope.prefixes = append(scope.prefixes, prefixRule{parsed})
	}
}

func parseEntry(line string) (rule, error) {
	lowered := strings.ToLower(line)

	if strings.Contains(lowered, "/") {
		prefix, err := netip.ParsePrefix(lowered)
		if err != nil {
			return rule{}, fmt.Errorf("not a CIDR: %w", err)
		}

		return rule{raw: prefix.String(), prefix: prefix, kind: rulePrefix}, nil
	}

	if addr, err := netip.ParseAddr(lowered); err == nil {
		return rule{raw: addr.String(), addr: addr, kind: ruleAddress}, nil
	}

	wildcard := false
	host := lowered
	if strings.HasPrefix(host, "*.") {
		wildcard = true
		host = strings.TrimPrefix(host, "*.")
	}
	host = strings.TrimSuffix(host, ".")

	if host == "" || !strings.Contains(host, ".") || strings.ContainsAny(host, " \t/*") {
		return rule{}, errors.New("not an address, CIDR, or domain")
	}

	return rule{raw: line, wildcard: wildcard, host: host, kind: ruleHost}, nil
}

// FromTargets derives a scope from what the operator asked to scan.
//
// This is what a scan without an explicit scope runs under, and it is the
// narrowest reading that still does the job: a requested domain authorises
// that domain and what is under it, because finding subdomains is the point
// of asking; an address or a range authorises exactly itself.
//
// It is not a substitute for a real scope. It cannot be, because it can only
// repeat what it was told — which is why a scan says which of the two it is
// running under.
func FromTargets(targets []target.Target) *Scope {
	scope := &Scope{derived: true}

	for _, requested := range targets {
		switch requested.Kind {
		case target.KindDomain, target.KindSubdomain:
			host := strings.ToLower(requested.Value)
			scope.hosts = append(scope.hosts, hostRule{rule{
				raw:      "*." + host,
				wildcard: true,
				host:     host,
				kind:     ruleHost,
			}})
		case target.KindIP:
			if addr, err := netip.ParseAddr(requested.Value); err == nil {
				scope.addresses = append(scope.addresses, addressRule{rule{
					raw:  addr.String(),
					addr: addr,
					kind: ruleAddress,
				}})
			}
		case target.KindCIDR:
			if prefix, err := netip.ParsePrefix(requested.Value); err == nil {
				scope.prefixes = append(scope.prefixes, prefixRule{rule{
					raw:    prefix.String(),
					prefix: prefix,
					kind:   rulePrefix,
				}})
			}
		case target.KindASN:
			// An ASN cannot be expanded to prefixes offline, so it authorises
			// nothing by itself. Saying so is better than quietly treating it
			// as permission for whatever the ASN happens to contain.
			continue
		}
	}

	return scope
}

// Allows reports whether a value may be probed.
//
// Everything is refused unless something authorises it: an empty scope
// authorises nothing, an unparsable value is refused, and an exclusion beats
// every inclusion. The reason names the entry that decided, because "out of
// scope" without saying which line is not something an operator can act on.
func (scope *Scope) Allows(value string) Decision {
	if scope == nil {
		return Decision{Reason: "no scope is configured, so nothing may be probed"}
	}

	// A range is asked about as a whole: probing 198.51.100.0/24 means
	// touching every address in it, so partial authorisation is no
	// authorisation.
	if strings.Contains(value, "/") && !strings.Contains(value, "://") {
		if _, err := netip.ParsePrefix(strings.TrimSpace(value)); err == nil {
			return scope.allowsPrefix(strings.TrimSpace(value))
		}
	}

	candidate := normalise(value)
	if candidate == "" {
		return Decision{Reason: fmt.Sprintf("%q is not a host or address", value)}
	}

	// Exclusions first: an operator who wrote one is answering a question
	// nobody should have to ask twice.
	if matched, entry := match(scope.exclusions, candidate); matched {
		return Decision{Reason: "excluded by " + entry}
	}

	rules := make([]rule, 0, len(scope.hosts)+len(scope.addresses)+len(scope.prefixes))
	for _, entry := range scope.hosts {
		rules = append(rules, entry.rule)
	}
	for _, entry := range scope.addresses {
		rules = append(rules, entry.rule)
	}
	for _, entry := range scope.prefixes {
		rules = append(rules, entry.rule)
	}

	if matched, entry := match(rules, candidate); matched {
		return Decision{InScope: true, Reason: "in scope by " + entry}
	}

	if scope.IsEmpty() {
		return Decision{Reason: "no scope is configured, so nothing may be probed"}
	}

	return Decision{Reason: "no scope entry covers it"}
}

// CoversEntry reports whether this scope authorises everything a scope
// entry would.
func (scope *Scope) CoversEntry(entry string) Decision {
	line := strings.TrimSpace(entry)
	if strings.HasPrefix(line, "!") {
		return Decision{
			InScope: true,
			Reason: fmt.Sprintf(
				"scope entry %q is an exclusion, so it only narrows the requested scope",
				entry,
			),
		}
	}

	parsed, err := parseEntry(line)
	if err != nil {
		return Decision{Reason: fmt.Sprintf("scope entry %q is not covered: %v", entry, err)}
	}
	if scope == nil {
		return Decision{Reason: fmt.Sprintf(
			"scope entry %q is not covered because no scope is configured", entry,
		)}
	}

	if parsed.kind == ruleHost && parsed.wildcard {
		// A wildcard asks for an unbounded set of names, so checking its root
		// as one host would turn exact authorisation into subtree
		// authorisation. Only another wildcard can prove the whole set.
		for _, allowed := range scope.hosts {
			if allowed.wildcard &&
				(parsed.host == allowed.host || strings.HasSuffix(parsed.host, "."+allowed.host)) {
				return Decision{
					InScope: true,
					Reason: fmt.Sprintf(
						"scope entry %q is covered by %q", entry, allowed.raw,
					),
				}
			}
		}

		return Decision{Reason: fmt.Sprintf(
			"scope entry %q is not covered by a wildcard scope entry", entry,
		)}
	}

	decision := scope.Allows(parsed.raw)
	decision.Reason = fmt.Sprintf("scope entry %q: %s", entry, decision.Reason)

	return decision
}

// AllowsTarget reports whether a parsed target may be probed.
func (scope *Scope) AllowsTarget(candidate target.Target) Decision {
	if candidate.Kind == target.KindASN {
		// Nothing offline can say which addresses an ASN covers, so nothing
		// can authorise probing them.
		return Decision{Reason: "an ASN cannot be resolved to a scope offline"}
	}

	return scope.Allows(candidate.Value)
}

// allowsPrefix requires a range to be entirely covered.
//
// Partial coverage is refused rather than trimmed: a scan of 203.0.113.0/24
// where only half is authorised would otherwise probe the other half, and an
// operator asking for a range they only partly own should hear about it.
func (scope *Scope) allowsPrefix(value string) Decision {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return Decision{Reason: fmt.Sprintf("%q is not a CIDR", value)}
	}

	for _, excluded := range scope.exclusions {
		if excluded.kind == rulePrefix && excluded.prefix.Overlaps(prefix) {
			return Decision{Reason: "excluded by " + excluded.raw}
		}
		if excluded.kind == ruleAddress && prefix.Contains(excluded.addr) {
			return Decision{Reason: "excluded by " + excluded.raw}
		}
	}

	for _, allowed := range scope.prefixes {
		if covers(allowed.prefix, prefix) {
			return Decision{InScope: true, Reason: "in scope by " + allowed.raw}
		}
	}

	return Decision{Reason: "no scope entry covers the whole range"}
}

func covers(outer, inner netip.Prefix) bool {
	return outer.Contains(inner.Addr()) && outer.Bits() <= inner.Bits()
}

func match(rules []rule, candidate string) (bool, string) {
	addr, err := netip.ParseAddr(candidate)
	isAddress := err == nil

	for _, entry := range rules {
		switch entry.kind {
		case ruleHost:
			if isAddress {
				continue
			}
			if candidate == entry.host {
				return true, entry.raw
			}
			if entry.wildcard && strings.HasSuffix(candidate, "."+entry.host) {
				return true, entry.raw
			}
		case ruleAddress:
			if isAddress && addr == entry.addr {
				return true, entry.raw
			}
		case rulePrefix:
			if isAddress && entry.prefix.Contains(addr) {
				return true, entry.raw
			}
		}
	}

	return false, ""
}

// normalise reduces anything a stage might hand over — a host, an address, a
// URL, a host:port — to the name a scope entry is written against.
//
// It is deliberately strict: whatever it cannot reduce comes back empty and
// is therefore refused. A gate that guesses is not a gate.
func normalise(value string) string {
	trimmed := strings.ToLower(strings.TrimSpace(value))
	if trimmed == "" {
		return ""
	}

	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Hostname() == "" {
			return ""
		}
		trimmed = parsed.Hostname()
	}

	trimmed = strings.TrimSuffix(trimmed, ".")

	// A bracketed IPv6 literal, with or without a port.
	if strings.HasPrefix(trimmed, "[") {
		if end := strings.Index(trimmed, "]"); end > 1 {
			trimmed = trimmed[1:end]
		}
	}

	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.String()
	}

	// host:port, but not a bare IPv6 address (which is full of colons).
	if index := strings.LastIndex(trimmed, ":"); index > 0 &&
		!strings.Contains(trimmed[:index], ":") {
		host := trimmed[:index]
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.String()
		}
		trimmed = host
	}

	if trimmed == "" || strings.ContainsAny(trimmed, " \t/") {
		return ""
	}

	return trimmed
}
