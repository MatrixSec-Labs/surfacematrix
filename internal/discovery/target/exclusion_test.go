// SPDX-License-Identifier: Apache-2.0

package target

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestLoadExclusions(t *testing.T) {
	fixture := `
# exact addresses
192.0.2.10
2001:0db8:0000::10

  # prefixes
10.0.0.0/8
2001:0db8:abcd::/48

# domain matching is case-insensitive
Excluded.COM
sub.example.test
`

	set, err := LoadExclusions(strings.NewReader(fixture))
	if err != nil {
		t.Fatalf("LoadExclusions() error = %v", err)
	}

	wantIPs := []excludedIP{
		{addr: mustParseAddr(t, "192.0.2.10"), value: "192.0.2.10"},
		{addr: mustParseAddr(t, "2001:db8::10"), value: "2001:db8::10"},
	}
	if !reflect.DeepEqual(set.ips, wantIPs) {
		t.Errorf("LoadExclusions() IPs = %#v, want %#v", set.ips, wantIPs)
	}
	wantPrefixes := []excludedPrefix{
		{prefix: mustParsePrefix(t, "10.0.0.0/8"), value: "10.0.0.0/8"},
		{
			prefix: mustParsePrefix(t, "2001:db8:abcd::/48"),
			value:  "2001:db8:abcd::/48",
		},
	}
	if !reflect.DeepEqual(set.prefixes, wantPrefixes) {
		t.Errorf(
			"LoadExclusions() prefixes = %#v, want %#v",
			set.prefixes,
			wantPrefixes,
		)
	}
	wantDomains := []string{"excluded.com", "sub.example.test"}
	if !reflect.DeepEqual(set.domains, wantDomains) {
		t.Errorf(
			"LoadExclusions() domains = %#v, want %#v",
			set.domains,
			wantDomains,
		)
	}
}

func TestLoadExclusionsRejectsInvalidLines(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		wantErr []string
	}{
		{
			name:    "invalid hostname reports its line",
			fixture: "# comment\nvalid.example\nbad_name.example\n",
			wantErr: []string{"line 3", "not an IP, CIDR, or domain"},
		},
		{
			name:    "invalid CIDR reports its line",
			fixture: "\n192.0.2.0/99\n",
			wantErr: []string{"line 2", "invalid CIDR"},
		},
		{
			name:    "ASN is not a supported exclusion entry",
			fixture: "excluded.example\nAS64500\n",
			wantErr: []string{"line 2", "requires at least two labels"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := LoadExclusions(strings.NewReader(test.fixture))
			if err == nil {
				t.Fatalf("LoadExclusions() error = nil, want error")
			}
			for _, want := range test.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("LoadExclusions() error = %q, want substring %q", err, want)
				}
			}
		})
	}
}

func TestMatch(t *testing.T) {
	fixture := `
192.0.2.10
192.0.2.100
10.0.0.0/9
2001:db8:abcd::/48
Excluded.COM
sub.example.test
`
	set, err := LoadExclusions(strings.NewReader(fixture))
	if err != nil {
		t.Fatalf("LoadExclusions() error = %v", err)
	}

	tests := []struct {
		name       string
		raw        string
		wantBlock  bool
		wantReason string
	}{
		{
			name:       "IP matches exact IP",
			raw:        "192.0.2.10",
			wantBlock:  true,
			wantReason: "excluded by IP 192.0.2.10",
		},
		{
			name:       "IP at excluded CIDR network address",
			raw:        "10.0.0.0",
			wantBlock:  true,
			wantReason: "excluded by CIDR 10.0.0.0/9",
		},
		{
			name:       "IP at excluded CIDR final address",
			raw:        "10.127.255.255",
			wantBlock:  true,
			wantReason: "excluded by CIDR 10.0.0.0/9",
		},
		{
			name:      "IP outside exclusions",
			raw:       "192.0.2.11",
			wantBlock: false,
		},
		{
			name:       "CIDR partially covered by excluded CIDR is wholly blocked",
			raw:        "10.0.0.0/8",
			wantBlock:  true,
			wantReason: "excluded by CIDR 10.0.0.0/9",
		},
		{
			name:       "CIDR contained by excluded CIDR is blocked",
			raw:        "10.64.0.0/10",
			wantBlock:  true,
			wantReason: "excluded by CIDR 10.0.0.0/9",
		},
		{
			name:       "CIDR containing excluded exact IP is blocked",
			raw:        "192.0.2.64/26",
			wantBlock:  true,
			wantReason: "excluded by IP 192.0.2.100",
		},
		{
			name:       "IPv6 CIDR overlap is blocked",
			raw:        "2001:db8::/32",
			wantBlock:  true,
			wantReason: "excluded by CIDR 2001:db8:abcd::/48",
		},
		{
			name:       "domain exact match is case-insensitive",
			raw:        "EXCLUDED.COM",
			wantBlock:  true,
			wantReason: "excluded by domain excluded.com",
		},
		{
			name:       "subdomain of excluded domain is blocked",
			raw:        "deep.Sub.Excluded.COM",
			wantBlock:  true,
			wantReason: "excluded by domain excluded.com",
		},
		{
			name:      "parent domain is not blocked by excluded subdomain",
			raw:       "example.test",
			wantBlock: false,
		},
		{
			name:      "domain suffix without label boundary is not blocked",
			raw:       "notexcluded.com",
			wantBlock: false,
		},
		{
			name:       "ASN remains allowed with offline limitation",
			raw:        "AS64500",
			wantBlock:  false,
			wantReason: "not matched against IP/CIDR exclusions",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := mustParseTarget(t, test.raw)
			blocked, reason := set.Match(candidate)
			if blocked != test.wantBlock {
				t.Fatalf("Match(%q) blocked = %t, want %t", test.raw, blocked, test.wantBlock)
			}
			if test.wantReason == "" {
				if reason != "" {
					t.Errorf("Match(%q) reason = %q, want empty", test.raw, reason)
				}
				return
			}
			if !strings.Contains(reason, test.wantReason) {
				t.Errorf(
					"Match(%q) reason = %q, want substring %q",
					test.raw,
					reason,
					test.wantReason,
				)
			}
		})
	}
}

func TestFilterHardBlocksExcludedTargets(t *testing.T) {
	set, err := LoadExclusions(strings.NewReader(`
192.0.2.10
10.0.0.0/8
excluded.example
`))
	if err != nil {
		t.Fatalf("LoadExclusions() error = %v", err)
	}

	targets := []Target{
		mustParseTarget(t, "192.0.2.10"),
		mustParseTarget(t, "10.1.0.0/16"),
		mustParseTarget(t, "api.excluded.example"),
		mustParseTarget(t, "safe.example"),
		mustParseTarget(t, "AS64500"),
	}

	result := Filter(targets, set)

	wantAccepted := []Target{targets[3], targets[4]}
	if !reflect.DeepEqual(result.Accepted, wantAccepted) {
		t.Errorf("Filter() Accepted = %#v, want %#v", result.Accepted, wantAccepted)
	}
	if len(result.Excluded) != 3 {
		t.Fatalf("len(Filter() Excluded) = %d, want 3", len(result.Excluded))
	}
	wantReasons := []string{
		"excluded by IP 192.0.2.10",
		"excluded by CIDR 10.0.0.0/8",
		"excluded by domain excluded.example",
	}
	for index, excluded := range result.Excluded {
		if excluded.Target != targets[index] {
			t.Errorf(
				"Filter() Excluded[%d].Target = %#v, want %#v",
				index,
				excluded.Target,
				targets[index],
			)
		}
		if excluded.Reason != wantReasons[index] {
			t.Errorf(
				"Filter() Excluded[%d].Reason = %q, want %q",
				index,
				excluded.Reason,
				wantReasons[index],
			)
		}
		for _, accepted := range result.Accepted {
			if accepted == excluded.Target {
				t.Errorf("hard-blocked target %#v also appears in Accepted", excluded.Target)
			}
		}
	}
	if len(result.Invalid) != 0 {
		t.Errorf("len(Filter() Invalid) = %d, want 0 for pre-parsed targets", len(result.Invalid))
	}
}

func TestFilterWithNilExclusionSetAcceptsAllTargets(t *testing.T) {
	targets := []Target{
		mustParseTarget(t, "example.test"),
		mustParseTarget(t, "192.0.2.10"),
		mustParseTarget(t, "10.0.0.0/8"),
		mustParseTarget(t, "AS64500"),
	}

	result := Filter(targets, nil)

	if !reflect.DeepEqual(result.Accepted, targets) {
		t.Errorf("Filter(nil) Accepted = %#v, want %#v", result.Accepted, targets)
	}
	if len(result.Excluded) != 0 {
		t.Errorf("len(Filter(nil) Excluded) = %d, want 0", len(result.Excluded))
	}
	if len(result.Invalid) != 0 {
		t.Errorf("len(Filter(nil) Invalid) = %d, want 0", len(result.Invalid))
	}
}

func mustParseTarget(t *testing.T, raw string) Target {
	t.Helper()

	parsed, err := ParseTarget(raw)
	if err != nil {
		t.Fatalf("ParseTarget(%q) error = %v", raw, err)
	}
	return parsed
}

func mustParseAddr(t *testing.T, raw string) netip.Addr {
	t.Helper()

	addr, err := netip.ParseAddr(raw)
	if err != nil {
		t.Fatalf("netip.ParseAddr(%q) error = %v", raw, err)
	}
	return addr
}

func mustParsePrefix(t *testing.T, raw string) netip.Prefix {
	t.Helper()

	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		t.Fatalf("netip.ParsePrefix(%q) error = %v", raw, err)
	}
	return prefix
}
