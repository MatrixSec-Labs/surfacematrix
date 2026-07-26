// SPDX-License-Identifier: Apache-2.0

package rangecheck

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ScanDocumentVersion is the scan JSON schema this package grades.
const ScanDocumentVersion = "0.2"

// ScanDocument is the part of `surfacematrix scan --json` the grader reads.
//
// Declared here rather than shared with the scanner's own encoder on purpose:
// the grader consumes the documented output the way any other consumer would,
// so a change to that output shows up as a grading failure instead of being
// silently followed.
type ScanDocument struct {
	SchemaVersion string        `json:"schema_version"`
	Assets        []ScanAsset   `json:"assets"`
	Services      []ScanService `json:"services"`
	Findings      []ScanFinding `json:"findings"`
	Stages        []ScanStage   `json:"stages"`
}

// ScanAsset is a discovered asset.
type ScanAsset struct {
	Value   string   `json:"value"`
	Sources []string `json:"sources"`
}

// ScanService is a discovered service.
type ScanService struct {
	AssetValue string `json:"asset_value"`
	Port       uint16 `json:"port"`
	HTTP       *struct {
		URL string `json:"url"`
	} `json:"http"`
}

// ScanFinding is a ranked exposure. Tier and score live under "risk" in the
// scan document, where the ranking's inputs are reported alongside them.
type ScanFinding struct {
	DedupKey   string `json:"dedup_key"`
	AssetValue string `json:"asset_value"`
	Kind       string `json:"kind"`
	Title      string `json:"title"`
	Template   string `json:"template"`
	CVE        string `json:"cve"`
	Port       uint16 `json:"port"`
	Risk       struct {
		Tier  string  `json:"tier"`
		Score float64 `json:"score"`
	} `json:"risk"`
}

// Tier is the ranking tier the scanner assigned.
func (finding ScanFinding) Tier() string { return finding.Risk.Tier }

// Score is the in-tier score the scanner assigned.
func (finding ScanFinding) Score() float64 { return finding.Risk.Score }

// ScanStage is one engine's outcome.
type ScanStage struct {
	Stage  string `json:"stage"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// ParseScan decodes a scan document.
func ParseScan(raw []byte) (ScanDocument, error) {
	var document ScanDocument
	if err := json.Unmarshal(raw, &document); err != nil {
		return ScanDocument{}, fmt.Errorf("parse scan output: %w", err)
	}
	if document.SchemaVersion != ScanDocumentVersion {
		return ScanDocument{}, fmt.Errorf(
			"scan output is schema %s, this grader reads %s",
			document.SchemaVersion, ScanDocumentVersion,
		)
	}

	return document, nil
}

// identities returns every name a scan found something under: asset values,
// host:port for each service, and the host of each probed URL.
//
// The manifest and the scanner describe the same things in different
// vocabularies — "http://dev.acme.range" against a discovered domain plus a
// probed service on port 80, "10.10.0.9:5432" against a host and a port. This
// flattens both sides to the same keys so a match means the same thing in
// each direction.
func (document ScanDocument) identities() map[string]string {
	found := map[string]string{}

	for _, asset := range document.Assets {
		found[normalise(asset.Value)] = "asset"
	}
	for _, service := range document.Services {
		host := normalise(service.AssetValue)
		found[host] = "service"
		found[host+":"+strconv.Itoa(int(service.Port))] = "service"
		if service.HTTP != nil {
			found[normalise(service.HTTP.URL)] = "web probe"
		}
	}

	return found
}

// normalise reduces a value to the key both sides can be compared on: lower
// case, no scheme, no trailing slash, no default port.
func normalise(value string) string {
	trimmed := strings.ToLower(strings.TrimSpace(value))
	if trimmed == "" {
		return ""
	}

	if strings.Contains(trimmed, "://") {
		if parsed, err := url.Parse(trimmed); err == nil && parsed.Host != "" {
			host := parsed.Hostname()
			port := parsed.Port()
			if port == "" || (parsed.Scheme == "http" && port == "80") ||
				(parsed.Scheme == "https" && port == "443") {
				return host
			}

			return host + ":" + port
		}
	}

	return strings.TrimSuffix(trimmed, "/")
}

// matchesAsset reports whether a planted asset was discovered, and how.
func (document ScanDocument) matchesAsset(asset Asset) (string, bool) {
	found := document.identities()
	key := normalise(asset.Value)

	if via, ok := found[key]; ok {
		return via, true
	}

	// A service written as host:port is also satisfied by the host being
	// found with that port open, which is the same fact stated the other way
	// around.
	if host, port, ok := splitHostPort(key); ok {
		if via, found := found[host+":"+port]; found {
			return via, true
		}
	}

	return "", false
}

func splitHostPort(value string) (string, string, bool) {
	index := strings.LastIndex(value, ":")
	if index <= 0 || index == len(value)-1 {
		return "", "", false
	}
	host, port := value[:index], value[index+1:]
	if _, err := strconv.Atoi(port); err != nil {
		return "", "", false
	}

	return host, port, true
}
