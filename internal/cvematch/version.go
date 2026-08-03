// SPDX-License-Identifier: Apache-2.0

// Package cvematch turns a service's own fingerprint into known
// vulnerabilities.
//
// Detection templates only find what somebody wrote a check for. A great many
// real exposures are visible long before that: the server announces its
// version in a header, and that version is inside a range everybody already
// knows is vulnerable. Solr 8.11.0 is Log4Shell whether or not a template
// fires.
//
// The inference is honest about what it is. A banner is a claim, not a proof:
// a distribution may have back-ported the fix and left the version string
// alone, and a proxy may be announcing somebody else's software. So findings
// from here say they came from a version match, and the ranking treats them
// as the weaker evidence they are — until a verifier settles it, which is the
// loop this feeds.
package cvematch

import (
	"strconv"
	"strings"
)

// version is a dotted release identifier, compared segment by segment.
//
// Deliberately not a semver implementation: the strings on the wire are not
// semver. "1.27.5", "8.11.0", "2.4.49 (Unix)" and "10.7" all have to compare
// sensibly, and pre-release ordering never decides whether a CVE applies.
type version struct {
	segments []int
	raw      string
}

// parseVersion reads the leading dotted-numeric run of a version string.
// Everything after it — build metadata, a distribution suffix, a platform
// note — is kept for display and ignored for comparison.
func parseVersion(raw string) (version, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return version{}, false
	}

	segments := make([]int, 0, 4)
	current := strings.Builder{}

	flush := func() bool {
		if current.Len() == 0 {
			return false
		}
		value, err := strconv.Atoi(current.String())
		current.Reset()
		if err != nil {
			return false
		}
		segments = append(segments, value)

		return true
	}

	for index := 0; index < len(trimmed); index++ {
		character := trimmed[index]
		switch {
		case character >= '0' && character <= '9':
			current.WriteByte(character)
		case character == '.':
			if !flush() {
				// A dot with no digits before it ends the numeric run.
				return finishVersion(segments, trimmed)
			}
		default:
			flush()

			return finishVersion(segments, trimmed)
		}
	}
	flush()

	return finishVersion(segments, trimmed)
}

func finishVersion(segments []int, raw string) (version, bool) {
	if len(segments) == 0 {
		return version{}, false
	}

	return version{segments: segments, raw: raw}, true
}

// compare returns -1, 0 or 1. Missing segments count as zero, so 8.11 and
// 8.11.0 are the same release.
func (left version) compare(right version) int {
	length := len(left.segments)
	if len(right.segments) > length {
		length = len(right.segments)
	}

	for index := 0; index < length; index++ {
		leftSegment, rightSegment := 0, 0
		if index < len(left.segments) {
			leftSegment = left.segments[index]
		}
		if index < len(right.segments) {
			rightSegment = right.segments[index]
		}

		switch {
		case leftSegment < rightSegment:
			return -1
		case leftSegment > rightSegment:
			return 1
		}
	}

	return 0
}

func (left version) atLeast(right version) bool { return left.compare(right) >= 0 }
func (left version) below(right version) bool   { return left.compare(right) < 0 }
