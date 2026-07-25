// SPDX-License-Identifier: Apache-2.0

package target

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want Target
	}{
		{
			name: "domain is trimmed and lowercased",
			raw:  "  Example.COM  ",
			want: Target{Raw: "Example.COM", Kind: KindDomain, Value: "example.com"},
		},
		{
			name: "two-label domain permits interior hyphen",
			raw:  "matrix-sec.test",
			want: Target{Raw: "matrix-sec.test", Kind: KindDomain, Value: "matrix-sec.test"},
		},
		{
			name: "subdomain has three labels",
			raw:  "API.Example.COM",
			want: Target{Raw: "API.Example.COM", Kind: KindSubdomain, Value: "api.example.com"},
		},
		{
			name: "deep subdomain has more than three labels",
			raw:  "one.TWO.example.test",
			want: Target{
				Raw:   "one.TWO.example.test",
				Kind:  KindSubdomain,
				Value: "one.two.example.test",
			},
		},
		{
			name: "IPv4 address",
			raw:  " 192.0.2.10 ",
			want: Target{Raw: "192.0.2.10", Kind: KindIP, Value: "192.0.2.10"},
		},
		{
			name: "IPv6 address is canonicalized",
			raw:  "2001:0db8:0000:0000:0000:0000:0000:0001",
			want: Target{
				Raw:   "2001:0db8:0000:0000:0000:0000:0000:0001",
				Kind:  KindIP,
				Value: "2001:db8::1",
			},
		},
		{
			name: "IPv4 CIDR",
			raw:  "192.0.2.0/24",
			want: Target{Raw: "192.0.2.0/24", Kind: KindCIDR, Value: "192.0.2.0/24"},
		},
		{
			name: "IPv6 CIDR is canonicalized",
			raw:  " 2001:0db8:0000::/48 ",
			want: Target{
				Raw:   "2001:0db8:0000::/48",
				Kind:  KindCIDR,
				Value: "2001:db8::/48",
			},
		},
		{
			name: "uppercase ASN",
			raw:  "AS64500",
			want: Target{Raw: "AS64500", Kind: KindASN, Value: "AS64500"},
		},
		{
			name: "lowercase ASN is normalized",
			raw:  " as00123 ",
			want: Target{Raw: "as00123", Kind: KindASN, Value: "AS00123"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseTarget(test.raw)
			if err != nil {
				t.Fatalf("ParseTarget(%q) error = %v", test.raw, err)
			}
			if got != test.want {
				t.Fatalf("ParseTarget(%q) = %#v, want %#v", test.raw, got, test.want)
			}
		})
	}
}

func TestParseTargetRejectsInvalidInput(t *testing.T) {
	longLabel := strings.Repeat("a", 64) + ".example"
	longHostname := strings.Repeat("abcd.", 51) + "test"
	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "empty", raw: "", wantErr: "target is empty"},
		{name: "whitespace only", raw: " \t\n ", wantErr: "target is empty"},
		{name: "single label", raw: "localhost", wantErr: "requires at least two labels"},
		{name: "ASN suffix is not numeric", raw: "AS12x", wantErr: "followed only by digits"},
		{name: "bad CIDR length", raw: "192.0.2.0/33", wantErr: "invalid CIDR"},
		{name: "bad CIDR address", raw: "192.0.2.999/24", wantErr: "invalid CIDR"},
		{name: "empty hostname label", raw: "api..example.test", wantErr: "label 2 is empty"},
		{name: "leading hyphen", raw: "-api.example", wantErr: "interior hyphens"},
		{name: "trailing hyphen", raw: "api-.example", wantErr: "interior hyphens"},
		{name: "underscore", raw: "api_name.example", wantErr: "interior hyphens"},
		{name: "non-ASCII hostname", raw: "例子.测试", wantErr: "only letters, digits"},
		{name: "label too long", raw: longLabel, wantErr: "maximum is 63"},
		{name: "hostname too long", raw: longHostname, wantErr: "maximum is 253"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseTarget(test.raw)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf(
					"ParseTarget(%q) error = %v, want substring %q",
					test.raw,
					err,
					test.wantErr,
				)
			}
		})
	}
}

func TestParseTargetsCollectsInvalidInputs(t *testing.T) {
	raws := []string{" Example.COM ", "localhost", "192.0.2.1", "192.0.2.0/99"}

	valid, invalid := ParseTargets(raws)

	wantValid := []Target{
		{Raw: "Example.COM", Kind: KindDomain, Value: "example.com"},
		{Raw: "192.0.2.1", Kind: KindIP, Value: "192.0.2.1"},
	}
	if !reflect.DeepEqual(valid, wantValid) {
		t.Fatalf("ParseTargets() valid = %#v, want %#v", valid, wantValid)
	}
	if len(invalid) != 2 {
		t.Fatalf("len(ParseTargets() invalid) = %d, want 2", len(invalid))
	}
	if invalid[0].Raw != "localhost" ||
		invalid[0].Err == nil ||
		!strings.Contains(invalid[0].Err.Error(), "requires at least two labels") {
		t.Errorf("ParseTargets() invalid[0] = %#v, want localhost label error", invalid[0])
	}
	if invalid[1].Raw != "192.0.2.0/99" ||
		invalid[1].Err == nil ||
		!strings.Contains(invalid[1].Err.Error(), "invalid CIDR") {
		t.Errorf("ParseTargets() invalid[1] = %#v, want CIDR error", invalid[1])
	}
}
