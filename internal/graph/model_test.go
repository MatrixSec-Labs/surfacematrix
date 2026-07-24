// SPDX-License-Identifier: Apache-2.0

package graph

import "testing"

func TestRelTypeValues(t *testing.T) {
	tests := []struct {
		name    string
		relType RelType
		want    string
	}{
		{name: "subdomain of", relType: RelTypeSubdomainOf, want: "subdomain_of"},
		{name: "resolves to", relType: RelTypeResolvesTo, want: "resolves_to"},
		{name: "belongs to ASN", relType: RelTypeBelongsToASN, want: "belongs_to_asn"},
		{name: "presents certificate", relType: RelTypePresentsCert, want: "presents_cert"},
		{name: "hosts", relType: RelTypeHosts, want: "hosts"},
		{name: "runs service", relType: RelTypeRunsService, want: "runs_service"},
		{name: "exposes", relType: RelTypeExposes, want: "exposes"},
		{name: "reachable from", relType: RelTypeReachableFrom, want: "reachable_from"},
		{name: "owned by", relType: RelTypeOwnedBy, want: "owned_by"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := string(test.relType); got != test.want {
				t.Fatalf("RelType = %q, want %q", got, test.want)
			}
			if !test.relType.IsValid() {
				t.Fatalf("RelType %q is not valid", test.relType)
			}
		})
	}

	if RelType("unknown").IsValid() {
		t.Fatal("unknown RelType is valid")
	}
}

func TestFindingKindValues(t *testing.T) {
	tests := []struct {
		name string
		kind FindingKind
		want string
	}{
		{name: "cve", kind: FindingKindCVE, want: "cve"},
		{name: "misconfig", kind: FindingKindMisconfig, want: "misconfig"},
		{name: "weak_cred", kind: FindingKindWeakCred, want: "weak_cred"},
		{name: "exposed_service", kind: FindingKindExposedService, want: "exposed_service"},
		{name: "leaked_secret", kind: FindingKindLeakedSecret, want: "leaked_secret"},
		{name: "deprecated_tls", kind: FindingKindDeprecatedTLS, want: "deprecated_tls"},
		{name: "takeover", kind: FindingKindTakeover, want: "takeover"},
		{name: "info", kind: FindingKindInfo, want: "info"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := string(test.kind); got != test.want {
				t.Fatalf("FindingKind = %q, want %q", got, test.want)
			}
			if !test.kind.IsValid() {
				t.Fatalf("FindingKind %q is not valid", test.kind)
			}
		})
	}

	if FindingKind("unknown").IsValid() {
		t.Fatal("unknown FindingKind is valid")
	}
}

func TestDomainModelConstruction(t *testing.T) {
	asset := Asset{Value: "api.example.com"}
	service := Service{AssetValue: asset.Value, Protocol: "tcp", Port: 443}
	finding := Finding{
		AssetValue: asset.Value,
		Kind:       FindingKindExposedService,
		Template:   "exposed-api",
		Port:       service.Port,
	}
	relationship := AssetRelationship{
		SourceAssetValue: asset.Value,
		TargetAssetValue: "example.com",
		RelType:          RelTypeSubdomainOf,
	}

	if service.AssetValue != asset.Value || service.Port != 443 {
		t.Fatalf("service does not reference asset and port: %+v", service)
	}
	if finding.AssetValue != asset.Value || !finding.Kind.IsValid() {
		t.Fatalf("finding invariant failed: %+v", finding)
	}
	if relationship.SourceAssetValue != asset.Value || relationship.TargetAssetValue == "" || !relationship.RelType.IsValid() {
		t.Fatalf("relationship invariant failed: %+v", relationship)
	}
}
