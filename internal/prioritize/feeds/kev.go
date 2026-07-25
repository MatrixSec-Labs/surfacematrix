// SPDX-License-Identifier: Apache-2.0

package feeds

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// kevDateLayout is the date format used throughout the CISA KEV catalog.
const kevDateLayout = "2006-01-02"

type kevDocument struct {
	CatalogVersion  string             `json:"catalogVersion"`
	DateReleased    string             `json:"dateReleased"`
	Vulnerabilities []kevVulnerability `json:"vulnerabilities"`
}

type kevVulnerability struct {
	CVEID             string `json:"cveID"`
	VendorProject     string `json:"vendorProject"`
	Product           string `json:"product"`
	VulnerabilityName string `json:"vulnerabilityName"`
	DateAdded         string `json:"dateAdded"`
	DueDate           string `json:"dueDate"`
	KnownRansomware   string `json:"knownRansomwareCampaignUse"`
}

// ParseKEV reads the CISA Known Exploited Vulnerabilities catalog in its
// published JSON form. Records without a CVE identifier are skipped and
// counted rather than failing the whole catalog.
func ParseKEV(reader io.Reader) (map[string]KEVEntry, parsedFeed, error) {
	var document kevDocument
	if err := json.NewDecoder(reader).Decode(&document); err != nil {
		return nil, parsedFeed{}, fmt.Errorf("decode KEV catalog: %w", err)
	}

	entries := make(map[string]KEVEntry, len(document.Vulnerabilities))
	parsed := parsedFeed{
		Version:   strings.TrimSpace(document.CatalogVersion),
		Published: parseKEVTime(document.DateReleased),
	}

	for _, vulnerability := range document.Vulnerabilities {
		cve := NormalizeCVE(vulnerability.CVEID)
		if cve == "" {
			parsed.Skipped++

			continue
		}

		entries[cve] = KEVEntry{
			CVE:               cve,
			VendorProject:     strings.TrimSpace(vulnerability.VendorProject),
			Product:           strings.TrimSpace(vulnerability.Product),
			VulnerabilityName: strings.TrimSpace(vulnerability.VulnerabilityName),
			DateAdded:         parseKEVTime(vulnerability.DateAdded),
			DueDate:           parseKEVTime(vulnerability.DueDate),
			KnownRansomware:   strings.EqualFold(strings.TrimSpace(vulnerability.KnownRansomware), "known"),
		}
	}
	parsed.Entries = len(entries)

	return entries, parsed, nil
}

// parseKEVTime accepts the catalog's plain dates and the RFC 3339 timestamps
// the release date has used, returning the zero time for anything else.
func parseKEVTime(value string) time.Time {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return time.Time{}
	}

	for _, layout := range []string{kevDateLayout, time.RFC3339} {
		if parsed, err := time.Parse(layout, trimmed); err == nil {
			return parsed.UTC()
		}
	}

	return time.Time{}
}
