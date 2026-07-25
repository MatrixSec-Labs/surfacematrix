// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
)

// certIdentityPrefix namespaces certificate node identities so a cert can
// never collide with a hostname.
const certIdentityPrefix = "cert:"

// Derive builds the structural edges implied by the graph's own contents.
//
// It is idempotent: running it twice adds nothing, because every edge is
// upserted on its (source, rel_type, target) triple. Derivation only claims
// what the collected data actually supports:
//
//	subdomain_of  hostname -> nearest ancestor hostname present in the graph
//	runs_service  asset -> service
//	exposes       service (or its asset) -> finding
//	presents_cert service -> certificate observed on it
//
// The remaining contract rel_types are accepted through AddRelationship but
// never invented here: resolves_to comes from the DNS engine, and
// belongs_to_asn, hosts, reachable_from and owned_by need ASN, routing or
// ownership data this milestone does not collect.
func (graph *Graph) Derive() {
	graph.deriveSubdomainEdges()
	graph.deriveServiceEdges()
	graph.deriveFindingEdges()
}

// deriveSubdomainEdges links each hostname to the closest parent hostname the
// graph already knows, so the edge chain follows discovered assets rather than
// inventing intermediate domains.
func (graph *Graph) deriveSubdomainEdges() {
	for _, record := range graph.assetList {
		child := record.Asset.Value
		if !isHostname(child) {
			continue
		}

		parent, ok := graph.nearestParent(child)
		if !ok {
			continue
		}

		graph.AddRelationship(SourceDerived, AssetRelationship{
			SourceAssetValue: child,
			TargetAssetValue: parent,
			RelType:          RelTypeSubdomainOf,
		})
	}
}

// nearestParent returns the longest known suffix domain of host.
func (graph *Graph) nearestParent(host string) (string, bool) {
	labels := strings.Split(host, ".")
	for index := 1; index < len(labels)-1; index++ {
		candidate := strings.Join(labels[index:], ".")
		if _, exists := graph.assets[candidate]; exists {
			return candidate, true
		}
	}

	return "", false
}

// deriveServiceEdges links assets to the services they run and services to the
// certificates they present.
func (graph *Graph) deriveServiceEdges() {
	for _, record := range graph.serviceList {
		identity := ServiceIdentity(record.Service)
		graph.AddRelationship(SourceDerived, AssetRelationship{
			SourceAssetValue: record.Service.AssetValue,
			TargetAssetValue: identity,
			RelType:          RelTypeRunsService,
		})

		certificate, ok := certificateIdentity(record.Service)
		if !ok {
			continue
		}
		graph.AddRelationship(SourceDerived, AssetRelationship{
			SourceAssetValue: identity,
			TargetAssetValue: certificate,
			RelType:          RelTypePresentsCert,
		})
	}
}

// deriveFindingEdges links each finding to the service that exposes it,
// falling back to the asset when no service matches the finding's port.
func (graph *Graph) deriveFindingEdges() {
	for _, record := range graph.findingList {
		origin := record.Finding.AssetValue
		if service, ok := graph.serviceFor(record.Finding); ok {
			origin = ServiceIdentity(service)
		}

		graph.AddRelationship(SourceDerived, AssetRelationship{
			SourceAssetValue: origin,
			TargetAssetValue: record.DedupKey,
			RelType:          RelTypeExposes,
		})
	}
}

// serviceFor finds the service a finding was observed on. A finding without a
// port matches a service only when the asset runs exactly one.
func (graph *Graph) serviceFor(finding Finding) (Service, bool) {
	var onlyService Service
	matches := 0

	for _, record := range graph.serviceList {
		if record.Service.AssetValue != finding.AssetValue {
			continue
		}
		if finding.Port != 0 {
			if record.Service.Port == finding.Port {
				return record.Service, true
			}

			continue
		}

		onlyService = record.Service
		matches++
	}

	if finding.Port == 0 && matches == 1 {
		return onlyService, true
	}

	return Service{}, false
}

// certificateIdentity derives a stable node identity for the certificate a
// service presented. Issuer, subject and validity window together identify one
// certificate closely enough for the graph without storing the raw chain.
func certificateIdentity(service Service) (string, bool) {
	if service.HTTP == nil || service.HTTP.TLS == nil {
		return "", false
	}

	tls := service.HTTP.TLS
	fields := []string{tls.Issuer, tls.Subject, tls.NotBefore, tls.NotAfter}
	if strings.TrimSpace(strings.Join(fields, "")) == "" {
		return "", false
	}

	sum := sha256.Sum256([]byte(strings.Join(fields, "|")))

	return certIdentityPrefix + hex.EncodeToString(sum[:])[:16], true
}

// isHostname reports whether a value is a DNS name rather than an address or
// a derived node identity.
func isHostname(value string) bool {
	if value == "" ||
		strings.HasPrefix(value, certIdentityPrefix) ||
		strings.ContainsAny(value, ":/") {
		return false
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return false
	}

	return strings.Contains(value, ".")
}
