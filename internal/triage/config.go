// SPDX-License-Identifier: Apache-2.0

package triage

import (
	"os"
	"strings"
)

// Environment variables. The URL points at a self-hosted matrixd; the token
// is read from the environment only, never a flag, because a bearer token in
// argv is visible in the process list.
const (
	EnvURL         = "MATRIX_AI_URL"
	EnvToken       = "MATRIX_AI_TOKEN"
	EnvProvider    = "MATRIX_AI_PROVIDER"
	EnvModel       = "MATRIX_AI_MODEL"
	EnvAllowPublic = "MATRIX_AI_ALLOW_PUBLIC"
)

// PromptVersion travels with every result so a verdict can be traced back to
// the wording that produced it.
const PromptVersion = "triage/v0.1"

// Config says where the gateway is and which model to ask.
//
// AllowPublic mirrors the operator's intent only. The gateway enforces the
// boundary itself; this flag exists so the layer can decline to send anything
// to a public provider in the first place, and can explain why it declined.
type Config struct {
	URL         string
	Token       string
	Provider    string
	Model       string
	AllowPublic bool
	// DraftCount is how many of the ranked exposures get a remediation
	// draft. Zero uses the default; a negative value turns drafting off.
	DraftCount int
}

// IsConfigured reports whether enough is set to attempt triage.
func (config Config) IsConfigured() bool {
	return config.URL != "" && config.Provider != "" && config.Model != ""
}

// Missing lists the settings that are absent, for an actionable message.
func (config Config) Missing() []string {
	absent := make([]string, 0, 3)
	if config.URL == "" {
		absent = append(absent, EnvURL)
	}
	if config.Provider == "" {
		absent = append(absent, EnvProvider)
	}
	if config.Model == "" {
		absent = append(absent, EnvModel)
	}

	return absent
}

// LoadConfig reads the configuration from the environment. Absent
// configuration is a supported state, not an error.
func LoadConfig() Config {
	return Config{
		URL:         strings.TrimSpace(os.Getenv(EnvURL)),
		Token:       strings.TrimSpace(os.Getenv(EnvToken)),
		Provider:    strings.TrimSpace(os.Getenv(EnvProvider)),
		Model:       strings.TrimSpace(os.Getenv(EnvModel)),
		AllowPublic: isAffirmative(os.Getenv(EnvAllowPublic)),
	}
}

// isAffirmative interprets an opt-in flag strictly.
//
// Only an explicit affirmative opts in. Anything else — empty, "no", "maybe",
// a typo — leaves the data-sovereignty default in place, because the failure
// mode of guessing wrong is data leaving the operator's network.
func isAffirmative(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
