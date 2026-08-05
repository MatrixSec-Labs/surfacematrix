// SPDX-License-Identifier: Apache-2.0

package scope_test

import (
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/target"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scope"
)

func mustParse(t *testing.T, entries ...string) *scope.Scope {
	t.Helper()

	parsed, err := scope.Parse(entries)
	if err != nil {
		t.Fatalf("parse scope %v: %v", entries, err)
	}

	return parsed
}

// TestNothingIsInScopeByDefault is the property everything else rests on.
// A gate that lets something through because nobody wrote a rule about it is
// not a gate.
func TestNothingIsInScopeByDefault(t *testing.T) {
	empty := mustParse(t)

	for _, candidate := range []string{
		"example.com", "203.0.113.10", "https://example.com", "",
	} {
		decision := empty.Allows(candidate)
		if decision.InScope {
			t.Errorf("%q is in scope of an empty scope", candidate)
		}
		if decision.Reason == "" {
			t.Errorf("%q was refused with no reason", candidate)
		}
	}

	var missing *scope.Scope
	if missing.Allows("example.com").InScope {
		t.Error("a nil scope authorises something")
	}
}

func TestHostAndWildcardEntries(t *testing.T) {
	authorised := mustParse(t, "example.com", "*.acme.test")

	testCases := map[string]bool{
		// An exact entry is exactly that host.
		"example.com":     true,
		"www.example.com": false,
		"example.com.":    true,
		"EXAMPLE.com":     true,
		// A wildcard covers the name itself and anything under it, which is
		// what a bounty scope means when it writes one.
		"acme.test":             true,
		"dev.acme.test":         true,
		"a.b.c.acme.test":       true,
		"acme.test.evil.co":     false,
		"notacme.test":          false,
		"xacme.test":            false,
		"dev.acme.test.evil.co": false,
	}

	for candidate, want := range testCases {
		t.Run(candidate, func(t *testing.T) {
			if got := authorised.Allows(candidate).InScope; got != want {
				t.Errorf("Allows(%q) = %v, want %v", candidate, got, want)
			}
		})
	}
}

func TestAddressAndRangeEntries(t *testing.T) {
	authorised := mustParse(t, "203.0.113.10", "198.51.100.0/24", "2001:db8::/32")

	testCases := map[string]bool{
		"203.0.113.10":   true,
		"203.0.113.11":   false,
		"198.51.100.1":   true,
		"198.51.100.255": true,
		"198.51.101.1":   false,
		"2001:db8::1":    true,
		"2001:db9::1":    false,
	}

	for candidate, want := range testCases {
		t.Run(candidate, func(t *testing.T) {
			if got := authorised.Allows(candidate).InScope; got != want {
				t.Errorf("Allows(%q) = %v, want %v", candidate, got, want)
			}
		})
	}
}

// TestExclusionsWin: an operator who wrote "not this one" is answering a
// question nobody should have to ask twice.
func TestExclusionsWin(t *testing.T) {
	authorised := mustParse(t,
		"*.acme.test", "198.51.100.0/24",
		"!dev.acme.test", "!198.51.100.7",
	)

	for candidate, want := range map[string]bool{
		"acme.test":         true,
		"dev.acme.test":     false,
		"api.acme.test":     true,
		"198.51.100.6":      true,
		"198.51.100.7":      false,
		"sub.dev.acme.test": true, // the exclusion names one host, not a tree
	} {
		t.Run(candidate, func(t *testing.T) {
			decision := authorised.Allows(candidate)
			if decision.InScope != want {
				t.Errorf("Allows(%q) = %v (%s), want %v",
					candidate, decision.InScope, decision.Reason, want)
			}
			if !want && !strings.Contains(decision.Reason, "excluded by") &&
				candidate != "" {
				// The two refusals here are exclusions; the reason has to say
				// which one, or an operator cannot act on it.
				if candidate == "dev.acme.test" || candidate == "198.51.100.7" {
					t.Errorf("reason = %q, want the exclusion named", decision.Reason)
				}
			}
		})
	}
}

// TestExcludedSubtreeCanBeWritten shows the exclusion syntax covers a tree
// when the operator asks for one.
func TestExcludedSubtreeCanBeWritten(t *testing.T) {
	authorised := mustParse(t, "*.acme.test", "!*.dev.acme.test")

	for candidate, want := range map[string]bool{
		"api.acme.test":     true,
		"dev.acme.test":     false,
		"sub.dev.acme.test": false,
	} {
		if got := authorised.Allows(candidate).InScope; got != want {
			t.Errorf("Allows(%q) = %v, want %v", candidate, got, want)
		}
	}
}

// TestValuesArrivingInOtherShapes: stages hand over URLs and host:port pairs,
// and the gate has to recognise the host in them rather than refuse
// everything that is not a bare name.
func TestValuesArrivingInOtherShapes(t *testing.T) {
	authorised := mustParse(t, "*.acme.test", "198.51.100.0/24")

	for candidate, want := range map[string]bool{
		"https://api.acme.test":      true,
		"http://api.acme.test:8443/": true,
		"api.acme.test:443":          true,
		"198.51.100.9:5432":          true,
		"[2001:db8::1]:443":          false,
		"https://evil.example":       false,
		"not a host":                 false,
		"://broken":                  false,
	} {
		t.Run(candidate, func(t *testing.T) {
			if got := authorised.Allows(candidate).InScope; got != want {
				t.Errorf("Allows(%q) = %v, want %v", candidate, got, want)
			}
		})
	}
}

// TestDerivedScopeMatchesWhatWasAsked: a scan with no explicit scope still
// has one, and it is the narrowest reading that keeps subdomain discovery
// working.
func TestDerivedScopeMatchesWhatWasAsked(t *testing.T) {
	derived := scope.FromTargets([]target.Target{
		{Kind: target.KindDomain, Value: "acme.test"},
		{Kind: target.KindIP, Value: "203.0.113.10"},
		{Kind: target.KindCIDR, Value: "198.51.100.0/24"},
	})

	if !derived.Derived() {
		t.Error("a derived scope does not say so")
	}

	for candidate, want := range map[string]bool{
		"acme.test":         true,
		"dev.acme.test":     true,
		"acme.test.evil.co": false,
		"203.0.113.10":      true,
		"203.0.113.11":      false,
		"198.51.100.5":      true,
		"elsewhere.test":    false,
	} {
		if got := derived.Allows(candidate).InScope; got != want {
			t.Errorf("Allows(%q) = %v, want %v", candidate, got, want)
		}
	}
}

// TestAnASNAuthorisesNothing: an ASN cannot be expanded to prefixes offline,
// and treating it as permission for whatever it happens to contain is the
// kind of assumption this package exists to refuse.
func TestAnASNAuthorisesNothing(t *testing.T) {
	derived := scope.FromTargets([]target.Target{{Kind: target.KindASN, Value: "AS64496"}})

	if !derived.IsEmpty() {
		t.Errorf("an ASN produced a scope: %v", derived.Entries())
	}
	if derived.Allows("203.0.113.10").InScope {
		t.Error("an ASN authorised an address")
	}
}

// TestRangesMustBeFullyCovered: a scan of a range where only part is
// authorised must not quietly probe the rest.
func TestRangesMustBeFullyCovered(t *testing.T) {
	authorised := mustParse(t, "198.51.100.0/25")

	for candidate, want := range map[string]bool{
		"198.51.100.0/25": true,
		"198.51.100.0/26": true,
		"198.51.100.0/24": false,
		"203.0.113.0/24":  false,
	} {
		decision := authorised.AllowsTarget(target.Target{
			Kind: target.KindCIDR, Value: candidate,
		})
		if decision.InScope != want {
			t.Errorf("AllowsTarget(%q) = %v (%s), want %v",
				candidate, decision.InScope, decision.Reason, want)
		}
	}

	// And an excluded address inside a range refuses the whole range rather
	// than scanning around it.
	withHole := mustParse(t, "198.51.100.0/24", "!198.51.100.7")
	if withHole.AllowsTarget(target.Target{
		Kind: target.KindCIDR, Value: "198.51.100.0/24",
	}).InScope {
		t.Error("a range containing an excluded address was authorised whole")
	}
}

func TestParseRejectsNonsense(t *testing.T) {
	for _, entry := range []string{
		"not a host", "!", "*", "*.", "http://example.com/path", "198.51.100.0/99",
	} {
		t.Run(entry, func(t *testing.T) {
			if _, err := scope.Parse([]string{entry}); err == nil {
				t.Errorf("%q was accepted as a scope entry", entry)
			}
		})
	}
}

func TestLoadReadsAFile(t *testing.T) {
	loaded, err := scope.Load(strings.NewReader(`
# authorised by the programme
*.acme.test
198.51.100.0/24

# their partner's, which is not ours to touch
!partner.acme.test
`))
	if err != nil {
		t.Fatalf("load scope: %v", err)
	}

	if !loaded.Allows("api.acme.test").InScope {
		t.Error("an authorised host was refused")
	}
	if loaded.Allows("partner.acme.test").InScope {
		t.Error("an excluded host was authorised")
	}
	if len(loaded.Entries()) != 3 {
		t.Errorf("entries = %v, want the three that were written", loaded.Entries())
	}
}

// TestRangesAskedAboutAsValues: a port scan is handed "198.51.100.0/24", not
// a parsed target, and the gate has to read that as "may I touch every
// address in here".
func TestRangesAskedAboutAsValues(t *testing.T) {
	authorised := mustParse(t, "198.51.100.0/24")

	for candidate, want := range map[string]bool{
		"198.51.100.0/24": true,
		"198.51.100.0/25": true,
		"198.51.0.0/16":   false,
		"203.0.113.0/24":  false,
	} {
		if got := authorised.Allows(candidate).InScope; got != want {
			t.Errorf("Allows(%q) = %v, want %v", candidate, got, want)
		}
	}
}

func TestScopeCoversEntry(t *testing.T) {
	testCases := []struct {
		name        string
		authorised  []string
		entry       string
		want        bool
		reasonNames string
	}{
		{
			name:        "same wildcard",
			authorised:  []string{"*.acme.test"},
			entry:       "*.acme.test",
			want:        true,
			reasonNames: "*.acme.test",
		},
		{
			name:        "parent wildcard",
			authorised:  []string{"*.acme.test"},
			entry:       "*.dev.acme.test",
			want:        true,
			reasonNames: "*.acme.test",
		},
		{
			name:        "bare host cannot cover wildcard",
			authorised:  []string{"acme.test"},
			entry:       "*.acme.test",
			want:        false,
			reasonNames: "*.acme.test",
		},
		{
			name:        "wildcard covers bare host",
			authorised:  []string{"*.acme.test"},
			entry:       "api.acme.test",
			want:        true,
			reasonNames: "*.acme.test",
		},
		{
			name:        "larger range covers smaller",
			authorised:  []string{"198.51.100.0/24"},
			entry:       "198.51.100.0/25",
			want:        true,
			reasonNames: "198.51.100.0/24",
		},
		{
			name:        "smaller range cannot cover larger",
			authorised:  []string{"198.51.100.0/25"},
			entry:       "198.51.100.0/24",
			want:        false,
			reasonNames: "198.51.100.0/24",
		},
		{
			name:        "exclusion only narrows",
			authorised:  nil,
			entry:       "!anything",
			want:        true,
			reasonNames: "!anything",
		},
		{
			name:        "unparsable entry",
			authorised:  []string{"*.acme.test"},
			entry:       "not a scope entry",
			want:        false,
			reasonNames: "not a scope entry",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			authorised := mustParse(t, testCase.authorised...)
			decision := authorised.CoversEntry(testCase.entry)
			if decision.InScope != testCase.want {
				t.Errorf("CoversEntry(%q) = %v (%s), want %v",
					testCase.entry, decision.InScope, decision.Reason, testCase.want)
			}
			if !strings.Contains(decision.Reason, testCase.reasonNames) {
				t.Errorf("reason = %q, want it to name %q",
					decision.Reason, testCase.reasonNames)
			}
		})
	}
}

func TestExclusionEntries(t *testing.T) {
	t.Run("entries round trip through Parse", func(t *testing.T) {
		authorised := mustParse(t,
			"*.acme.test",
			"!admin.acme.test",
			"!*.dev.acme.test",
			"!198.51.100.7",
		)
		want := []string{
			"!admin.acme.test",
			"!*.dev.acme.test",
			"!198.51.100.7",
		}

		got := authorised.ExclusionEntries()
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("ExclusionEntries() = %v, want %v", got, want)
		}

		roundTripped, err := scope.Parse(got)
		if err != nil {
			t.Fatalf("parse exclusion entries: %v", err)
		}
		if entries := roundTripped.ExclusionEntries(); strings.Join(entries, ",") != strings.Join(want, ",") {
			t.Errorf("round-tripped entries = %v, want %v", entries, want)
		}
	})

	for _, testCase := range []struct {
		name  string
		scope *scope.Scope
	}{
		{name: "no exclusions", scope: mustParse(t, "*.acme.test")},
		{name: "nil scope"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			entries := testCase.scope.ExclusionEntries()
			if entries == nil || len(entries) != 0 {
				t.Errorf("ExclusionEntries() = %v, want an empty slice", entries)
			}
		})
	}
}

// TestASNTargetsAreRefused: an ASN authorises nothing, so asking to scan one
// has to be refused rather than silently treated as permission.
func TestASNTargetsAreRefused(t *testing.T) {
	authorised := mustParse(t, "198.51.100.0/24")

	decision := authorised.AllowsTarget(target.Target{
		Kind: target.KindASN, Value: "AS64496",
	})
	if decision.InScope {
		t.Error("an ASN target was authorised")
	}
	if !strings.Contains(decision.Reason, "ASN") {
		t.Errorf("reason = %q, want it to name the problem", decision.Reason)
	}
}
