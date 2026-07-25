// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"strings"
	"testing"
)

// populatedGraph builds a small scan result: one domain with two subdomains,
// one resolved address, two services and one finding.
func populatedGraph(t *testing.T) *Graph {
	t.Helper()

	unified := New()
	unified.AddAsset("target", Asset{Value: "example.com"})
	unified.AddAsset("subfinder", Asset{Value: "api.example.com"})
	unified.AddAsset("subfinder", Asset{Value: "eu.api.example.com"})
	unified.AddAsset("subfinder", Asset{Value: "orphan.example.org"})
	unified.AddAsset("dnsx", Asset{Value: "93.184.216.34"})
	unified.AddRelationship("dnsx", AssetRelationship{
		SourceAssetValue: "api.example.com",
		TargetAssetValue: "93.184.216.34",
		RelType:          RelTypeResolvesTo,
	})
	unified.AddService("naabu", Service{AssetValue: "api.example.com", Protocol: "tcp", Port: 8080})
	unified.AddService("httpx", Service{
		AssetValue: "api.example.com",
		Protocol:   "tcp",
		Port:       443,
		HTTP: &HTTPInfo{
			Scheme: "https",
			URL:    "https://api.example.com",
			TLS: &TLSInfo{
				Issuer:    "CN=Example CA",
				Subject:   "CN=api.example.com",
				NotBefore: "2026-01-01T00:00:00Z",
				NotAfter:  "2027-01-01T00:00:00Z",
			},
		},
	})
	unified.AddFinding("nuclei", Finding{
		AssetValue: "api.example.com",
		Kind:       FindingKindMisconfig,
		Template:   "exposed-panel",
		Port:       443,
		Title:      "Exposed admin panel",
		Severity:   "high",
	})

	return unified
}

func edgeSet(unified *Graph) map[string]RelationshipRecord {
	edges := make(map[string]RelationshipRecord)
	for _, record := range unified.RelationshipRecords() {
		edges[RelationshipKey(record.Relationship)] = record
	}

	return edges
}

func TestDeriveBuildsStructuralEdges(t *testing.T) {
	unified := populatedGraph(t)
	unified.Derive()

	findingKey := unified.FindingRecords()[0].DedupKey
	edges := edgeSet(unified)

	wantEdges := []struct {
		name string
		key  string
	}{
		{
			name: "subdomain_of to the nearest known parent",
			key:  "api.example.com|subdomain_of|example.com",
		},
		{
			name: "subdomain_of chains through the closest ancestor",
			key:  "eu.api.example.com|subdomain_of|api.example.com",
		},
		{name: "runs_service", key: "api.example.com|runs_service|api.example.com:443/tcp"},
		{name: "runs_service for the bare port", key: "api.example.com|runs_service|api.example.com:8080/tcp"},
		{
			name: "exposes links the finding to its service",
			key:  "api.example.com:443/tcp|exposes|" + findingKey,
		},
	}
	for _, want := range wantEdges {
		if _, ok := edges[want.key]; !ok {
			t.Errorf("missing edge (%s): %s", want.name, want.key)
		}
	}

	// presents_cert points at a namespaced certificate identity.
	certificateEdges := 0
	for key, record := range edges {
		if record.Relationship.RelType != RelTypePresentsCert {
			continue
		}
		certificateEdges++
		if !strings.Contains(key, "|presents_cert|cert:") {
			t.Errorf("certificate edge %q does not use the cert namespace", key)
		}
		if record.Relationship.SourceAssetValue != "api.example.com:443/tcp" {
			t.Errorf("certificate edge source = %q, want the TLS service",
				record.Relationship.SourceAssetValue)
		}
	}
	if certificateEdges != 1 {
		t.Errorf("presents_cert edges = %d, want 1", certificateEdges)
	}

	// A host with no known parent gets no subdomain edge invented for it.
	for key := range edges {
		if strings.HasPrefix(key, "orphan.example.org|subdomain_of|") {
			t.Errorf("invented a parent for an orphan host: %s", key)
		}
	}
	// The engine-reported edge is preserved and not marked derived.
	resolves, ok := edges["api.example.com|resolves_to|93.184.216.34"]
	if !ok {
		t.Fatal("the engine-reported resolves_to edge was lost")
	}
	if resolves.Derived {
		t.Error("an engine-reported edge was marked as derived")
	}
}

func TestDeriveIsIdempotent(t *testing.T) {
	unified := populatedGraph(t)

	unified.Derive()
	first := len(unified.RelationshipRecords())
	firstStats := unified.Stats()

	unified.Derive()
	second := len(unified.RelationshipRecords())

	if first != second {
		t.Fatalf("edges = %d after a second derive, want %d", second, first)
	}
	if unified.Stats().DerivedRelationships != firstStats.DerivedRelationships {
		t.Errorf("derived count changed on the second run: %d -> %d",
			firstStats.DerivedRelationships, unified.Stats().DerivedRelationships)
	}
	for _, record := range unified.RelationshipRecords() {
		if !record.Derived {
			continue
		}
		if record.Occurrences != 2 {
			t.Errorf("edge %v occurrences = %d, want the repeat counted",
				record.Relationship, record.Occurrences)
		}
	}
}

func TestDeriveCoversTheContractRelTypes(t *testing.T) {
	// Every rel_type in contracts.md is accepted by the graph; the ones the
	// milestone cannot infer are supplied by their producing engine instead.
	contractTypes := []RelType{
		RelTypeSubdomainOf,
		RelTypeResolvesTo,
		RelTypeBelongsToASN,
		RelTypePresentsCert,
		RelTypeHosts,
		RelTypeRunsService,
		RelTypeExposes,
		RelTypeReachableFrom,
		RelTypeOwnedBy,
	}

	unified := populatedGraph(t)
	unified.Derive()

	derived := make(map[RelType]bool)
	for _, record := range unified.RelationshipRecords() {
		derived[record.Relationship.RelType] = true
	}
	for _, relType := range []RelType{
		RelTypeSubdomainOf,
		RelTypeRunsService,
		RelTypeExposes,
		RelTypePresentsCert,
	} {
		if !derived[relType] {
			t.Errorf("derivation did not produce any %q edge", relType)
		}
	}

	// The remaining types are still storable, which is what keeps the graph
	// contract-complete for the engines that will supply them.
	for _, relType := range contractTypes {
		edge := AssetRelationship{
			SourceAssetValue: "example.com",
			TargetAssetValue: "AS64500",
			RelType:          relType,
		}
		if !unified.AddRelationship("test", edge) && !derived[relType] {
			t.Errorf("rel_type %q could not be stored", relType)
		}
	}
}

func TestDeriveLinksPortlessFindingToASoleService(t *testing.T) {
	unified := New()
	unified.AddService("httpx", Service{AssetValue: "example.com", Protocol: "tcp", Port: 443})
	unified.AddFinding("nuclei", Finding{
		AssetValue: "example.com",
		Kind:       FindingKindInfo,
		Template:   "tech-detect",
	})
	unified.Derive()

	key := unified.FindingRecords()[0].DedupKey
	if _, ok := edgeSet(unified)["example.com:443/tcp|exposes|"+key]; !ok {
		t.Error("a portless finding was not linked to the asset's only service")
	}
}

func TestDeriveFallsBackToTheAssetWhenNoServiceMatches(t *testing.T) {
	unified := New()
	unified.AddService("naabu", Service{AssetValue: "example.com", Protocol: "tcp", Port: 22})
	unified.AddService("naabu", Service{AssetValue: "example.com", Protocol: "tcp", Port: 25})
	unified.AddFinding("nuclei", Finding{
		AssetValue: "example.com",
		Kind:       FindingKindTakeover,
		Template:   "takeover",
		Port:       9999,
	})
	unified.Derive()

	key := unified.FindingRecords()[0].DedupKey
	edges := edgeSet(unified)
	if _, ok := edges["example.com|exposes|"+key]; !ok {
		t.Error("a finding on an unscanned port was not linked to its asset")
	}
}

func TestDeriveIgnoresAddressesForSubdomainEdges(t *testing.T) {
	unified := New()
	unified.AddAsset("target", Asset{Value: "example.com"})
	unified.AddAsset("dnsx", Asset{Value: "93.184.216.34"})
	unified.AddAsset("dnsx", Asset{Value: "2606:2800:220:1:248:1893:25c8:1946"})
	unified.Derive()

	for _, record := range unified.RelationshipRecords() {
		if record.Relationship.RelType == RelTypeSubdomainOf {
			t.Errorf("an address produced a subdomain edge: %v", record.Relationship)
		}
	}
}

func TestDeriveSkipsCertificatesWithoutFields(t *testing.T) {
	unified := New()
	unified.AddService("httpx", Service{
		AssetValue: "example.com",
		Protocol:   "tcp",
		Port:       443,
		HTTP:       &HTTPInfo{Scheme: "https", TLS: &TLSInfo{}},
	})
	unified.Derive()

	for _, record := range unified.RelationshipRecords() {
		if record.Relationship.RelType == RelTypePresentsCert {
			t.Error("an empty certificate produced an edge")
		}
	}
}
