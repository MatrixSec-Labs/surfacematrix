// SPDX-License-Identifier: Apache-2.0

package graph

// RelType identifies the relationship between two assets.
type RelType string

const (
	RelTypeSubdomainOf   RelType = "subdomain_of"
	RelTypeResolvesTo    RelType = "resolves_to"
	RelTypeBelongsToASN  RelType = "belongs_to_asn"
	RelTypePresentsCert  RelType = "presents_cert"
	RelTypeHosts         RelType = "hosts"
	RelTypeRunsService   RelType = "runs_service"
	RelTypeExposes       RelType = "exposes"
	RelTypeReachableFrom RelType = "reachable_from"
	RelTypeOwnedBy       RelType = "owned_by"
)

// IsValid reports whether the relationship type is part of the data-model contract.
func (relType RelType) IsValid() bool {
	switch relType {
	case RelTypeSubdomainOf,
		RelTypeResolvesTo,
		RelTypeBelongsToASN,
		RelTypePresentsCert,
		RelTypeHosts,
		RelTypeRunsService,
		RelTypeExposes,
		RelTypeReachableFrom,
		RelTypeOwnedBy:
		return true
	default:
		return false
	}
}

// FindingKind classifies a finding produced by a discovery engine. The values
// mirror the data-model contract's Finding.kind enum (contracts.md §1) so the
// in-memory kind maps to /v1/data findings as an identity in M3 and feeds the
// contract-defined dedup_key directly.
type FindingKind string

const (
	FindingKindCVE            FindingKind = "cve"
	FindingKindMisconfig      FindingKind = "misconfig"
	FindingKindWeakCred       FindingKind = "weak_cred"
	FindingKindExposedService FindingKind = "exposed_service"
	FindingKindLeakedSecret   FindingKind = "leaked_secret"
	FindingKindDeprecatedTLS  FindingKind = "deprecated_tls"
	FindingKindTakeover       FindingKind = "takeover"
	FindingKindInfo           FindingKind = "info"
)

// IsValid reports whether the finding kind is one of the data-model contract's
// Finding.kind enum values.
func (kind FindingKind) IsValid() bool {
	switch kind {
	case FindingKindCVE,
		FindingKindMisconfig,
		FindingKindWeakCred,
		FindingKindExposedService,
		FindingKindLeakedSecret,
		FindingKindDeprecatedTLS,
		FindingKindTakeover,
		FindingKindInfo:
		return true
	default:
		return false
	}
}

// Asset is an asset in the unified exposure graph.
type Asset struct {
	Value string
}

// Service is a network service exposed by an asset. Port zero means that no
// port was reported by the producing engine.
type Service struct {
	AssetValue string
	Protocol   string
	Port       uint16
	HTTP       *HTTPInfo // optional; populated by the httpx engine, nil otherwise
}

// Finding is an exposure or vulnerability associated with an asset. Port zero
// means that no port was reported by the producing engine.
type Finding struct {
	AssetValue   string
	Kind         FindingKind
	Template     string
	CVE          string
	Port         uint16
	Title        string // human-readable finding title (contract: title)
	Severity     string // raw engine severity, e.g. "high" (contract: severity_raw)
	SourceEngine string // producing engine, e.g. "nuclei" (contract: source_engine)
	MatchedAt    string // where the finding matched (url/host:port), evidence locus
}

// AssetRelationship is a directed edge between two assets.
type AssetRelationship struct {
	SourceAssetValue string
	TargetAssetValue string
	RelType          RelType
}
