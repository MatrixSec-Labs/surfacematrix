// SPDX-License-Identifier: Apache-2.0

package triage

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
)

// How many of the ranked exposures get a remediation draft. The scan hands
// findings over in ranked order, so this is "the ones worth fixing first".
const defaultDraftCount = 10

const ownershipSystemPrompt = `You are helping a defensive security team attribute assets to their likely
owners inside an organisation.

For each asset you are given, guess the team or function that most likely owns
it, from naming conventions and the services observed on it.

Rules:
- Guess a team or function, never a named person: this is inventory
  attribution, not identification of individuals.
- confidence is 0.0 to 1.0. If the name gives you nothing, say so with a low
  confidence rather than inventing a plausible team.
- Judge only the assets given. Never invent an asset.
- Reply with a JSON array and nothing else, one object per asset, each with
  keys: asset_value, owner_guess, confidence, rationale.`

const remediationSystemPrompt = `You are drafting remediation guidance for a defensive security team.

For each exposure you are given, write what the owning team should do to fix
it.

Rules:
- Remediation only. Never include exploitation steps, payloads, proof of
  concept code, or instructions for reaching the exposure.
- Be concrete and short: the configuration, patch or control to change, in a
  few sentences. If the finding is too vague to act on, say what evidence
  would be needed instead.
- Judge only the exposures given. Never invent a dedup_key.
- Reply with a JSON array and nothing else, one object per exposure, each with
  keys: dedup_key, remediation.`

// Markers of exploitation instructions rather than remediation. Deliberately
// few and unambiguous: a broad filter would strip legitimate advice ("disable
// the /admin endpoint"), and a security tool that quietly mangles its own
// remediation text would be worse than one that occasionally drops a draft.
var exploitMarkers = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bproof[- ]of[- ]concept\b`),
	regexp.MustCompile(`(?i)\bexploit (?:this|it|the)\b`),
	regexp.MustCompile(`(?i)\bto exploit\b`),
	regexp.MustCompile(`(?i)\breverse shell\b`),
	regexp.MustCompile(`(?i)\bnc\s+-e\b`),
	regexp.MustCompile(`(?i)\bunion\s+select\b`),
}

// ReadsLikeExploitation reports whether a draft reads as exploitation rather
// than remediation.
//
// The check is defence in depth, not a content policy: that belongs to the
// model and the gateway. But a defensive tool should not be the thing that
// hands someone an exploit, even when a model volunteers one.
func ReadsLikeExploitation(text string) bool {
	for _, marker := range exploitMarkers {
		if marker.MatchString(text) {
			return true
		}
	}

	return false
}

// Adviser guesses ownership and drafts remediation, through the gateway.
type Adviser struct {
	Client      Client
	Config      Config
	DraftCount  int
	Temperature float64
}

var _ Triage = Adviser{}

// Judge guesses ownership for every asset and drafts remediation for the top
// exposures, or explains the skip.
func (adviser Adviser) Judge(ctx context.Context, findings []Finding) Outcome {
	// Before the empty batch, for the same reason as in Denoiser.Judge: a
	// refusal an operator never sees is a refusal they will misread as
	// working.
	if refusal := checkProvider(ctx, adviser.Client, adviser.Config); refusal != nil {
		return *refusal
	}

	if len(findings) == 0 {
		return Outcome{}
	}

	ownership, err := adviser.guessOwnership(ctx, findings)
	if err != nil {
		return skipFor(err)
	}

	drafts, err := adviser.draftRemediation(ctx, adviser.topExposures(findings))
	if err != nil {
		return skipFor(err)
	}

	results := make([]Result, 0, len(findings))
	for _, finding := range findings {
		owner := ownership[finding.AssetValue]
		draft := drafts[finding.DedupKey]
		if owner.guess == "" && draft.text == "" {
			continue
		}

		replayID := draft.replayID
		if replayID == "" {
			replayID = owner.replayID
		}

		results = append(results, Result{
			DedupKey:            finding.DedupKey,
			OwnershipGuess:      owner.guess,
			OwnershipConfidence: owner.confidence,
			RemediationDraft:    draft.text,
			Model:               adviser.Config.Model,
			PromptVersion:       PromptVersion,
			ReplayID:            replayID,
		})
	}

	return Outcome{Results: results}
}

// topExposures is the slice of findings worth drafting for.
func (adviser Adviser) topExposures(findings []Finding) []Finding {
	count := adviser.DraftCount
	if count == 0 {
		count = defaultDraftCount
	}
	if count < 0 {
		return nil
	}

	return findings[:min(count, len(findings))]
}

type ownerGuess struct {
	guess      string
	confidence *float64
	replayID   string
}

type remediationDraft struct {
	text     string
	replayID string
}

func (adviser Adviser) guessOwnership(
	ctx context.Context,
	findings []Finding,
) (map[string]ownerGuess, error) {
	assets := distinctAssets(findings)
	if len(assets) == 0 {
		return map[string]ownerGuess{}, nil
	}

	payload := make([]map[string]string, 0, len(assets))
	for _, asset := range assets {
		payload = append(payload, map[string]string{"asset_value": asset})
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, Errorf(CodeInternal, "encode ownership request: %v", err)
	}

	response, err := adviser.Client.Chat(
		ctx,
		adviser.request(ownershipSystemPrompt, string(encoded)),
	)
	if err != nil {
		return nil, err
	}

	known := make(map[string]struct{}, len(assets))
	for _, asset := range assets {
		known[asset] = struct{}{}
	}

	guesses := make(map[string]ownerGuess, len(assets))
	for _, entry := range extractEntries(response.Content) {
		asset, _ := entry["asset_value"].(string)
		if _, wanted := known[asset]; !wanted {
			// The model must not attribute assets it was never shown.
			continue
		}

		guess, _ := entry["owner_guess"].(string)
		guess = strings.TrimSpace(guess)
		if guess == "" {
			continue
		}

		guesses[asset] = ownerGuess{
			guess:      guess,
			confidence: readConfidence(entry["confidence"]),
			replayID:   response.ReplayID,
		}
	}

	return guesses, nil
}

func (adviser Adviser) draftRemediation(
	ctx context.Context,
	findings []Finding,
) (map[string]remediationDraft, error) {
	if len(findings) == 0 {
		return map[string]remediationDraft{}, nil
	}

	response, err := adviser.Client.Chat(
		ctx,
		adviser.request(remediationSystemPrompt, renderExposures(findings)),
	)
	if err != nil {
		return nil, err
	}

	asked := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		asked[finding.DedupKey] = struct{}{}
	}

	drafts := make(map[string]remediationDraft, len(findings))
	for _, entry := range extractEntries(response.Content) {
		dedupKey, _ := entry["dedup_key"].(string)
		if _, wanted := asked[dedupKey]; !wanted {
			continue
		}

		text, _ := entry["remediation"].(string)
		text = strings.TrimSpace(text)
		if text == "" || ReadsLikeExploitation(text) {
			// Dropped rather than shown.
			continue
		}

		drafts[dedupKey] = remediationDraft{text: text, replayID: response.ReplayID}
	}

	return drafts, nil
}

func (adviser Adviser) request(system, user string) ChatRequest {
	temperature := adviser.Temperature
	if temperature <= 0 {
		temperature = defaultTemperature
	}

	return ChatRequest{
		Provider: adviser.Config.Provider,
		Model:    adviser.Config.Model,
		Messages: []Message{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		Temperature: &temperature,
	}
}

// distinctAssets lists the assets to attribute, in first-seen order.
func distinctAssets(findings []Finding) []string {
	seen := make(map[string]struct{}, len(findings))
	assets := make([]string, 0, len(findings))
	for _, finding := range findings {
		if finding.AssetValue == "" {
			continue
		}
		if _, exists := seen[finding.AssetValue]; exists {
			continue
		}
		seen[finding.AssetValue] = struct{}{}
		assets = append(assets, finding.AssetValue)
	}

	return assets
}

// renderExposures renders the exposures a draft is wanted for.
func renderExposures(findings []Finding) string {
	payload := make([]map[string]any, 0, len(findings))
	for _, finding := range findings {
		payload = append(payload, map[string]any{
			"dedup_key":    finding.DedupKey,
			"title":        finding.Title,
			"kind":         finding.Kind,
			"severity_raw": finding.SeverityRaw,
			"template_id":  finding.TemplateID,
			"cve":          finding.CVE,
			"asset_value":  finding.AssetValue,
			"tier":         finding.Tier,
			"score":        finding.Score,
		})
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		return "[]"
	}

	return string(encoded)
}
