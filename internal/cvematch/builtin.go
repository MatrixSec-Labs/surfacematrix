// SPDX-License-Identifier: Apache-2.0

package cvematch

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

// builtinRules ships with the binary. Version matching has to work on a host
// with no network and no configuration, because the machine that most needs
// this is the one that cannot reach a feed server.
//
//go:embed rules/builtin.json
var builtinRules []byte

// Builtin returns the ruleset compiled into this build.
//
// It is deliberately small and conservative: every rule is a well-known
// vulnerability in a product that announces its version honestly, with the
// caveat an operator needs written next to it. It is a starting point, not an
// inventory of everything — point --cve-rules at a fuller ruleset when one
// matters.
func Builtin() (Ruleset, error) {
	var ruleset Ruleset
	if err := json.Unmarshal(builtinRules, &ruleset); err != nil {
		return Ruleset{}, fmt.Errorf("parse built-in CVE ruleset: %w", err)
	}
	if err := ruleset.validate(); err != nil {
		return Ruleset{}, fmt.Errorf("built-in CVE ruleset: %w", err)
	}

	return ruleset, nil
}
