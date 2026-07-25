// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"strings"
	"testing"
)

func TestAddAssetDeduplicatesAndNormalizes(t *testing.T) {
	unified := New()

	if !unified.AddAsset("subfinder", Asset{Value: "API.example.com"}) {
		t.Fatal("first asset was not stored")
	}
	if unified.AddAsset("dnsx", Asset{Value: "  api.example.com  "}) {
		t.Error("a normalized duplicate was stored as a new asset")
	}
	if unified.AddAsset("subfinder", Asset{Value: "   "}) {
		t.Error("an empty asset was stored")
	}

	records := unified.AssetRecords()
	if len(records) != 1 {
		t.Fatalf("assets = %d, want 1", len(records))
	}
	if records[0].Asset.Value != "api.example.com" {
		t.Errorf("asset value = %q, want the normalized form", records[0].Asset.Value)
	}
	if records[0].Occurrences != 2 {
		t.Errorf("occurrences = %d, want 2", records[0].Occurrences)
	}
	if got := strings.Join(records[0].Sources, ","); got != "subfinder,dnsx" {
		t.Errorf("sources = %q, want both reporting engines in order", got)
	}
	if stats := unified.Stats(); stats.Assets != 1 || stats.DuplicateAssets != 1 {
		t.Errorf("stats = %+v, want 1 asset and 1 duplicate", stats)
	}
}

func TestAddServiceMergesCrossEngineReports(t *testing.T) {
	unified := New()

	// The port scanner sees an open port...
	unified.AddService("naabu", Service{AssetValue: "api.example.com", Protocol: "TCP", Port: 443})
	// ...and the web probe describes the same one.
	unified.AddService("httpx", Service{
		AssetValue: "api.example.com",
		Protocol:   "tcp",
		Port:       443,
		HTTP: &HTTPInfo{
			Scheme:       "https",
			URL:          "https://api.example.com",
			StatusCode:   200,
			Title:        "API",
			Technologies: []string{"nginx"},
			TLS:          &TLSInfo{Issuer: "CN=Example CA"},
		},
	})

	records := unified.ServiceRecords()
	if len(records) != 1 {
		t.Fatalf("services = %d, want the two reports merged into 1", len(records))
	}
	merged := records[0].Service
	if merged.Protocol != "tcp" {
		t.Errorf("protocol = %q, want the normalized %q", merged.Protocol, "tcp")
	}
	if merged.HTTP == nil {
		t.Fatal("merged service lost the web metadata")
	}
	if merged.HTTP.URL != "https://api.example.com" || merged.HTTP.StatusCode != 200 {
		t.Errorf("merged HTTP = %+v, want the probe's values", merged.HTTP)
	}
	if merged.HTTP.TLS == nil {
		t.Error("merged service lost the certificate metadata")
	}
	if got := strings.Join(records[0].Sources, ","); got != "naabu,httpx" {
		t.Errorf("sources = %q, want both engines", got)
	}

	// A different port stays a different service.
	unified.AddService("naabu", Service{AssetValue: "api.example.com", Port: 8080})
	if len(unified.ServiceRecords()) != 2 {
		t.Errorf("services = %d, want a second service for the second port",
			len(unified.ServiceRecords()))
	}
}

func TestAddServiceKeepsRicherDataOnMerge(t *testing.T) {
	unified := New()
	unified.AddService("httpx", Service{
		AssetValue: "api.example.com",
		Protocol:   "tcp",
		Port:       443,
		HTTP: &HTTPInfo{
			Scheme:       "https",
			URL:          "https://api.example.com",
			StatusCode:   200,
			Title:        "API",
			Technologies: []string{"nginx"},
		},
	})
	// A later, poorer report must not erase what is already known.
	unified.AddService("httpx", Service{
		AssetValue: "api.example.com",
		Protocol:   "tcp",
		Port:       443,
		HTTP: &HTTPInfo{
			Webserver:    "nginx/1.25",
			Technologies: []string{"nginx", "php"},
		},
	})

	merged := unified.ServiceRecords()[0].Service
	if merged.HTTP.Title != "API" || merged.HTTP.StatusCode != 200 {
		t.Errorf("merged HTTP = %+v, want the earlier richer values kept", merged.HTTP)
	}
	if merged.HTTP.Webserver != "nginx/1.25" {
		t.Errorf("webserver = %q, want the later report to fill the gap", merged.HTTP.Webserver)
	}
	if got := strings.Join(merged.HTTP.Technologies, ","); got != "nginx,php" {
		t.Errorf("technologies = %q, want the union without duplicates", got)
	}
}

func TestAddFindingDeduplicatesByDedupKey(t *testing.T) {
	base := Finding{
		AssetValue: "api.example.com",
		Kind:       FindingKindCVE,
		CVE:        "CVE-2021-44228",
		Port:       443,
		Title:      "Apache Log4j2 RCE",
		Severity:   "critical",
	}
	duplicate := Finding{
		AssetValue:   "API.example.com",
		Kind:         FindingKindCVE,
		CVE:          "cve-2021-44228",
		Port:         443,
		SourceEngine: "nuclei",
		MatchedAt:    "https://api.example.com/",
	}

	unified := New()
	unified.AddFinding("nuclei", base)
	unified.AddFinding("other-engine", duplicate)

	records := unified.FindingRecords()
	if len(records) != 1 {
		t.Fatalf("findings = %d, want the cross-engine duplicate merged into 1", len(records))
	}
	if records[0].DedupKey != base.DedupKey() {
		t.Errorf("dedup key = %q, want the contract key", records[0].DedupKey)
	}
	if records[0].Occurrences != 2 {
		t.Errorf("occurrences = %d, want 2", records[0].Occurrences)
	}
	if got := strings.Join(records[0].Sources, ","); got != "nuclei,other-engine" {
		t.Errorf("sources = %q, want both engines", got)
	}
	// The merge fills gaps without overwriting what was already known.
	merged := records[0].Finding
	if merged.Title != "Apache Log4j2 RCE" || merged.Severity != "critical" {
		t.Errorf("merged finding lost data: %+v", merged)
	}
	if merged.MatchedAt != "https://api.example.com/" {
		t.Errorf("matched_at = %q, want the second report to fill the gap", merged.MatchedAt)
	}

	// A different port is a different exposure.
	other := base
	other.Port = 8443
	unified.AddFinding("nuclei", other)
	if len(unified.FindingRecords()) != 2 {
		t.Error("a finding on another port was merged away")
	}
}

func TestAddFindingRegistersItsAsset(t *testing.T) {
	unified := New()
	unified.AddFinding("nuclei", Finding{
		AssetValue: "shadow.example.com",
		Kind:       FindingKindMisconfig,
		Template:   "exposed-panel",
	})

	records := unified.AssetRecords()
	if len(records) != 1 || records[0].Asset.Value != "shadow.example.com" {
		t.Fatalf("assets = %v, want the finding's asset registered", records)
	}
	if unified.Stats().AssetsAddedByReference != 1 {
		t.Errorf("assets added by reference = %d, want 1",
			unified.Stats().AssetsAddedByReference)
	}
}

func TestAddRelationshipIsIdempotent(t *testing.T) {
	unified := New()
	edge := AssetRelationship{
		SourceAssetValue: "api.example.com",
		TargetAssetValue: "93.184.216.34",
		RelType:          RelTypeResolvesTo,
	}

	if !unified.AddRelationship("dnsx", edge) {
		t.Fatal("first edge was not stored")
	}
	for range 3 {
		if unified.AddRelationship("dnsx", edge) {
			t.Fatal("a repeated triple was stored as a new edge")
		}
	}

	records := unified.RelationshipRecords()
	if len(records) != 1 {
		t.Fatalf("edges = %d, want 1", len(records))
	}
	if records[0].Occurrences != 4 {
		t.Errorf("occurrences = %d, want 4", records[0].Occurrences)
	}

	// Direction is part of the identity.
	reversed := AssetRelationship{
		SourceAssetValue: edge.TargetAssetValue,
		TargetAssetValue: edge.SourceAssetValue,
		RelType:          RelTypeResolvesTo,
	}
	if !unified.AddRelationship("dnsx", reversed) {
		t.Error("the reversed edge was treated as a duplicate")
	}
}

func TestAddRelationshipRejectsMalformedEdges(t *testing.T) {
	testCases := []struct {
		name string
		edge AssetRelationship
	}{
		{
			name: "unknown rel type",
			edge: AssetRelationship{
				SourceAssetValue: "a.example.com",
				TargetAssetValue: "example.com",
				RelType:          RelType("points_at"),
			},
		},
		{
			name: "empty source",
			edge: AssetRelationship{TargetAssetValue: "example.com", RelType: RelTypeSubdomainOf},
		},
		{
			name: "empty target",
			edge: AssetRelationship{SourceAssetValue: "a.example.com", RelType: RelTypeSubdomainOf},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			unified := New()
			if unified.AddRelationship("dnsx", testCase.edge) {
				t.Fatal("a malformed edge was stored")
			}
			if len(unified.RelationshipRecords()) != 0 {
				t.Error("a malformed edge reached the graph")
			}
			if unified.Stats().RejectedRelationships != 1 {
				t.Errorf("rejected = %d, want 1", unified.Stats().RejectedRelationships)
			}
		})
	}
}

func TestRecordsAreCopies(t *testing.T) {
	unified := New()
	unified.AddAsset("subfinder", Asset{Value: "example.com"})

	records := unified.AssetRecords()
	records[0].Asset.Value = "tampered"

	if unified.AssetRecords()[0].Asset.Value != "example.com" {
		t.Error("mutating a returned record changed the graph")
	}
}

func TestServiceIdentity(t *testing.T) {
	for _, testCase := range []struct {
		service Service
		want    string
	}{
		{
			service: Service{AssetValue: "API.example.com", Protocol: "TCP", Port: 443},
			want:    "api.example.com:443/tcp",
		},
		{
			service: Service{AssetValue: "example.com", Port: 0},
			want:    "example.com/tcp",
		},
		{
			service: Service{AssetValue: "93.184.216.34", Protocol: "udp", Port: 53},
			want:    "93.184.216.34:53/udp",
		},
	} {
		if got := ServiceIdentity(testCase.service); got != testCase.want {
			t.Errorf("ServiceIdentity(%+v) = %q, want %q", testCase.service, got, testCase.want)
		}
	}
}
