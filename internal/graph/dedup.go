// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// DedupKey returns the stable identity of a finding across scans and discovery
// engines. The identity follows asset_value + kind + template/cve + port.
func (finding Finding) DedupKey() string {
	parts := []string{
		normalizeToken(finding.AssetValue),
		normalizeToken(string(finding.Kind)),
		findingIdentifier(finding),
		normalizePort(finding.Port),
	}

	canonical := make([]byte, 0)
	for _, part := range parts {
		canonical = strconv.AppendInt(canonical, int64(len(part)), 10)
		canonical = append(canonical, ':')
		canonical = append(canonical, part...)
	}

	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

func findingIdentifier(finding Finding) string {
	if cve := normalizeToken(finding.CVE); cve != "" {
		return cve
	}

	return normalizeToken(finding.Template)
}

func normalizeToken(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizePort(port uint16) string {
	if port == 0 {
		return ""
	}

	return strconv.FormatUint(uint64(port), 10)
}
