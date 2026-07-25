// SPDX-License-Identifier: Apache-2.0

package scan

// valueSet is an insertion-ordered string set. Insertion order keeps engine
// input deterministic without imposing a sort order the result must not have
// (ordering and merging of results are M2 concerns).
type valueSet struct {
	ordered []string
	seen    map[string]struct{}
}

func newValueSet() *valueSet {
	return &valueSet{seen: make(map[string]struct{})}
}

// add stores value and reports whether it was new. Empty values are ignored.
func (set *valueSet) add(value string) bool {
	if value == "" {
		return false
	}
	if _, exists := set.seen[value]; exists {
		return false
	}

	set.seen[value] = struct{}{}
	set.ordered = append(set.ordered, value)

	return true
}

// values returns a copy of the stored values in insertion order.
func (set *valueSet) values() []string {
	return append([]string(nil), set.ordered...)
}

// union concatenates groups in order, keeping the first occurrence of each
// value.
func union(groups ...[]string) []string {
	merged := newValueSet()
	for _, group := range groups {
		for _, value := range group {
			merged.add(value)
		}
	}

	return merged.ordered
}
