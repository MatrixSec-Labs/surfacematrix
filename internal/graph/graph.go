// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"fmt"
	"strconv"
	"strings"
)

// SourceDerived marks records the graph created itself rather than receiving
// from an engine.
const SourceDerived = "graph"

// AssetRecord is a unique asset plus the provenance of every report of it.
type AssetRecord struct {
	Asset       Asset
	Sources     []string
	Occurrences int
}

// ServiceRecord is a unique service. Cross-engine reports of the same
// asset/protocol/port are merged into one record: the port scanner's bare port
// and the web probe's HTTP metadata describe one service, not two.
type ServiceRecord struct {
	Service     Service
	Sources     []string
	Occurrences int
}

// FindingRecord is a unique exposure, identified by the contract dedup_key.
type FindingRecord struct {
	Finding     Finding
	DedupKey    string
	Sources     []string
	Occurrences int
}

// RelationshipRecord is a unique edge. Derived reports whether the graph
// inferred the edge from its own contents instead of receiving it.
type RelationshipRecord struct {
	Relationship AssetRelationship
	Sources      []string
	Occurrences  int
	Derived      bool
}

// Stats counts what the merge collapsed, so a scan can report how much
// duplication the engines produced.
type Stats struct {
	Assets                 int
	Services               int
	Findings               int
	Relationships          int
	DuplicateAssets        int
	DuplicateServices      int
	DuplicateFindings      int
	DuplicateRelationships int
	DerivedRelationships   int
	RejectedRelationships  int
	AssetsAddedByReference int
	ServicesWithoutAnAsset int
	FindingsWithoutAnAsset int
}

// Graph is the unified in-memory exposure graph: deduplicated assets,
// services and findings plus the idempotent edges between them.
//
// Every collection keeps first-seen order, which makes the output
// deterministic without imposing a ranking the prioritization engine owns.
type Graph struct {
	assets        map[string]int
	assetList     []AssetRecord
	services      map[string]int
	serviceList   []ServiceRecord
	findings      map[string]int
	findingList   []FindingRecord
	relationships map[string]int
	edgeList      []RelationshipRecord
	stats         Stats
}

// New returns an empty graph.
func New() *Graph {
	return &Graph{
		assets:        make(map[string]int),
		services:      make(map[string]int),
		findings:      make(map[string]int),
		relationships: make(map[string]int),
	}
}

// AddAsset merges an asset reported by source. It reports whether the asset
// was new.
func (graph *Graph) AddAsset(source string, asset Asset) bool {
	value := normalizeToken(asset.Value)
	if value == "" {
		return false
	}

	if index, exists := graph.assets[value]; exists {
		graph.assetList[index].Occurrences++
		graph.assetList[index].Sources = appendSource(graph.assetList[index].Sources, source)
		graph.stats.DuplicateAssets++

		return false
	}

	asset.Value = value
	graph.assets[value] = len(graph.assetList)
	graph.assetList = append(graph.assetList, AssetRecord{
		Asset:       asset,
		Sources:     appendSource(nil, source),
		Occurrences: 1,
	})
	graph.stats.Assets++

	return true
}

// AddService merges a service reported by source. Services are identified by
// asset value, protocol and port; a repeat report enriches the stored service
// instead of adding a second one.
func (graph *Graph) AddService(source string, service Service) bool {
	service.AssetValue = normalizeToken(service.AssetValue)
	service.Protocol = normalizeProtocol(service.Protocol)
	if service.AssetValue == "" {
		graph.stats.ServicesWithoutAnAsset++

		return false
	}

	graph.referenceAsset(source, service.AssetValue)

	key := ServiceKey(service)
	if index, exists := graph.services[key]; exists {
		mergeService(&graph.serviceList[index].Service, service)
		graph.serviceList[index].Occurrences++
		graph.serviceList[index].Sources = appendSource(graph.serviceList[index].Sources, source)
		graph.stats.DuplicateServices++

		return false
	}

	graph.services[key] = len(graph.serviceList)
	graph.serviceList = append(graph.serviceList, ServiceRecord{
		Service:     service,
		Sources:     appendSource(nil, source),
		Occurrences: 1,
	})
	graph.stats.Services++

	return true
}

// AddFinding merges a finding reported by source, using the contract
// dedup_key so the same exposure reported by two engines becomes one record.
func (graph *Graph) AddFinding(source string, finding Finding) bool {
	finding.AssetValue = normalizeToken(finding.AssetValue)
	if finding.AssetValue == "" {
		graph.stats.FindingsWithoutAnAsset++

		return false
	}

	graph.referenceAsset(source, finding.AssetValue)

	key := finding.DedupKey()
	if index, exists := graph.findings[key]; exists {
		mergeFinding(&graph.findingList[index].Finding, finding)
		graph.findingList[index].Occurrences++
		graph.findingList[index].Sources = appendSource(graph.findingList[index].Sources, source)
		graph.stats.DuplicateFindings++

		return false
	}

	graph.findings[key] = len(graph.findingList)
	graph.findingList = append(graph.findingList, FindingRecord{
		Finding:     finding,
		DedupKey:    key,
		Sources:     appendSource(nil, source),
		Occurrences: 1,
	})
	graph.stats.Findings++

	return true
}

// AddRelationship upserts an edge. The (source, rel_type, target) triple is
// the identity, so repeating an edge is idempotent. An edge with an unknown
// rel_type or an empty endpoint is rejected rather than stored, because a
// malformed edge is worse than a missing one.
func (graph *Graph) AddRelationship(source string, relationship AssetRelationship) bool {
	relationship.SourceAssetValue = normalizeToken(relationship.SourceAssetValue)
	relationship.TargetAssetValue = normalizeToken(relationship.TargetAssetValue)
	if relationship.SourceAssetValue == "" ||
		relationship.TargetAssetValue == "" ||
		!relationship.RelType.IsValid() {
		graph.stats.RejectedRelationships++

		return false
	}

	key := RelationshipKey(relationship)
	if index, exists := graph.relationships[key]; exists {
		graph.edgeList[index].Occurrences++
		graph.edgeList[index].Sources = appendSource(graph.edgeList[index].Sources, source)
		if source != SourceDerived {
			// An engine confirmed an edge the graph had inferred.
			graph.edgeList[index].Derived = false
		}
		graph.stats.DuplicateRelationships++

		return false
	}

	graph.relationships[key] = len(graph.edgeList)
	graph.edgeList = append(graph.edgeList, RelationshipRecord{
		Relationship: relationship,
		Sources:      appendSource(nil, source),
		Occurrences:  1,
		Derived:      source == SourceDerived,
	})
	graph.stats.Relationships++
	if source == SourceDerived {
		graph.stats.DerivedRelationships++
	}

	return true
}

// referenceAsset makes sure an asset node exists for a value a service or
// finding refers to, so the graph never carries a dangling edge endpoint.
func (graph *Graph) referenceAsset(source, value string) {
	if _, exists := graph.assets[value]; exists {
		return
	}

	graph.AddAsset(source, Asset{Value: value})
	graph.stats.AssetsAddedByReference++
}

// Records and collections. Each returns a copy in first-seen order.

// AssetRecords returns the deduplicated assets with their provenance.
func (graph *Graph) AssetRecords() []AssetRecord {
	return append([]AssetRecord(nil), graph.assetList...)
}

// ServiceRecords returns the merged services with their provenance.
func (graph *Graph) ServiceRecords() []ServiceRecord {
	return append([]ServiceRecord(nil), graph.serviceList...)
}

// FindingRecords returns the deduplicated findings with their provenance.
func (graph *Graph) FindingRecords() []FindingRecord {
	return append([]FindingRecord(nil), graph.findingList...)
}

// RelationshipRecords returns the unique edges with their provenance.
func (graph *Graph) RelationshipRecords() []RelationshipRecord {
	return append([]RelationshipRecord(nil), graph.edgeList...)
}

// Stats returns the merge counters.
func (graph *Graph) Stats() Stats {
	return graph.stats
}

// ServiceKey is the merge identity of a service: asset value, protocol, port.
func ServiceKey(service Service) string {
	return strings.Join([]string{
		normalizeToken(service.AssetValue),
		normalizeProtocol(service.Protocol),
		strconv.FormatUint(uint64(service.Port), 10),
	}, "|")
}

// RelationshipKey is the merge identity of an edge: the directed triple.
func RelationshipKey(relationship AssetRelationship) string {
	return strings.Join([]string{
		normalizeToken(relationship.SourceAssetValue),
		string(relationship.RelType),
		normalizeToken(relationship.TargetAssetValue),
	}, "|")
}

// ServiceIdentity is the stable node identity of a service, used as an edge
// endpoint by runs_service, exposes and presents_cert.
func ServiceIdentity(service Service) string {
	asset := normalizeToken(service.AssetValue)
	protocol := normalizeProtocol(service.Protocol)
	if service.Port == 0 {
		return fmt.Sprintf("%s/%s", asset, protocol)
	}

	return fmt.Sprintf("%s:%d/%s", asset, service.Port, protocol)
}

func normalizeProtocol(protocol string) string {
	normalized := normalizeToken(protocol)
	if normalized == "" {
		return "tcp"
	}

	return normalized
}

// mergeService enriches an existing service with a later report of it. Stored
// values win; the incoming report only fills what is missing, so a cheap
// re-report cannot overwrite richer data.
func mergeService(existing *Service, incoming Service) {
	if incoming.HTTP == nil {
		return
	}
	if existing.HTTP == nil {
		existing.HTTP = incoming.HTTP

		return
	}

	mergeHTTP(existing.HTTP, incoming.HTTP)
}

func mergeHTTP(existing, incoming *HTTPInfo) {
	existing.Scheme = firstNonEmpty(existing.Scheme, incoming.Scheme)
	existing.URL = firstNonEmpty(existing.URL, incoming.URL)
	existing.Title = firstNonEmpty(existing.Title, incoming.Title)
	existing.Webserver = firstNonEmpty(existing.Webserver, incoming.Webserver)
	if existing.StatusCode == 0 {
		existing.StatusCode = incoming.StatusCode
	}
	existing.Technologies = unionStrings(existing.Technologies, incoming.Technologies)
	if existing.TLS == nil {
		existing.TLS = incoming.TLS
	}
}

// mergeFinding fills gaps in a stored finding from a later report of the same
// dedup_key.
func mergeFinding(existing *Finding, incoming Finding) {
	existing.Title = firstNonEmpty(existing.Title, incoming.Title)
	existing.Severity = firstNonEmpty(existing.Severity, incoming.Severity)
	existing.SourceEngine = firstNonEmpty(existing.SourceEngine, incoming.SourceEngine)
	existing.MatchedAt = firstNonEmpty(existing.MatchedAt, incoming.MatchedAt)
	existing.Template = firstNonEmpty(existing.Template, incoming.Template)
	existing.CVE = firstNonEmpty(existing.CVE, incoming.CVE)
	if existing.Kind == "" {
		existing.Kind = incoming.Kind
	}
}

func appendSource(sources []string, source string) []string {
	trimmed := strings.TrimSpace(source)
	if trimmed == "" {
		return sources
	}
	for _, existing := range sources {
		if existing == trimmed {
			return sources
		}
	}

	return append(sources, trimmed)
}

func unionStrings(existing, incoming []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	merged := make([]string, 0, len(existing)+len(incoming))
	for _, group := range [][]string{existing, incoming} {
		for _, value := range group {
			trimmed := strings.TrimSpace(value)
			if trimmed == "" {
				continue
			}
			if _, exists := seen[trimmed]; exists {
				continue
			}
			seen[trimmed] = struct{}{}
			merged = append(merged, trimmed)
		}
	}
	if len(merged) == 0 {
		return nil
	}

	return merged
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}

	return ""
}
