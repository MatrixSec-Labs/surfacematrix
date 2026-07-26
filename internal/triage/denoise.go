// SPDX-License-Identifier: Apache-2.0

package triage

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
)

// Findings are judged in batches: one call per finding would be slow and
// expensive, one call for everything would lose every verdict to a single
// malformed reply.
const defaultBatchSize = 10

// A low temperature because this is a judgement over evidence, not a
// generation task; the same findings should get the same verdicts.
const defaultTemperature = 0.1

const denoiseSystemPrompt = `You are triaging output from security scanners for a defensive security team.

For each finding you are given, decide:
- false_positive_confidence: 0.0 to 1.0, how confident you are that this
  finding is NOT a real exposure (1.0 = certainly a false positive).
- is_duplicate: true if this finding restates another finding in the same
  batch, false otherwise.
- rationale: one short sentence of evidence-based reasoning.

Rules:
- Judge only the findings given. Never invent a finding or a dedup_key.
- If the evidence does not support a judgement, use a confidence near 0.5 and
  say so in the rationale. Do not guess.
- Reply with a JSON array and nothing else, one object per finding, each with
  keys: dedup_key, false_positive_confidence, is_duplicate, rationale.`

// fencedReply matches a fenced code block, which models add even when asked
// not to.
var fencedReply = regexp.MustCompile("(?s)```(?:json)?\\s*(.+?)```")

// Denoiser judges whether findings are real, through the gateway.
//
// What it does not do is act on the answer. The verdict is annotation;
// whether a finding is hidden stays the operator's decision, because a model
// that is wrong about a real exposure would otherwise remove it from the
// report — the one failure this tool must not have.
type Denoiser struct {
	Client      Client
	Config      Config
	BatchSize   int
	Temperature float64
}

var _ Triage = Denoiser{}

// Judge returns a verdict per finding, or an outcome explaining the skip.
func (denoiser Denoiser) Judge(ctx context.Context, findings []Finding) Outcome {
	// Checked before the empty batch is answered: an operator who pointed
	// triage at a public provider without opening egress, or at a gateway
	// that is down, has to hear about it on a clean scan too. Learning it
	// only on the day something is found is learning it too late.
	if refusal := checkProvider(ctx, denoiser.Client, denoiser.Config); refusal != nil {
		return *refusal
	}

	if len(findings) == 0 {
		return Outcome{}
	}

	size := denoiser.BatchSize
	if size <= 0 {
		size = defaultBatchSize
	}

	results := make([]Result, 0, len(findings))
	for start := 0; start < len(findings); start += size {
		end := min(start+size, len(findings))
		batch := findings[start:end]

		response, err := denoiser.Client.Chat(ctx, denoiser.request(batch))
		if err != nil {
			// Any gateway failure degrades to a reported skip: the scan's
			// findings are the product, and losing them because an optional
			// judgement was unavailable would be the wrong trade.
			return skipFor(err)
		}

		results = append(results, denoiser.parse(batch, response)...)
	}

	return Outcome{Results: results}
}

func (denoiser Denoiser) request(batch []Finding) ChatRequest {
	temperature := denoiser.Temperature
	if temperature <= 0 {
		temperature = defaultTemperature
	}

	return ChatRequest{
		Provider: denoiser.Config.Provider,
		Model:    denoiser.Config.Model,
		Messages: []Message{
			{Role: "system", Content: denoiseSystemPrompt},
			{Role: "user", Content: renderFindings(batch)},
		},
		Temperature: &temperature,
	}
}

// parse reads verdicts out of a reply, keeping only what was asked about.
//
// A verdict for a dedup_key that was not in the batch is dropped: the model
// must not be able to introduce judgements about findings it was never shown.
// A malformed reply yields no verdicts for that batch rather than invented
// ones.
func (denoiser Denoiser) parse(batch []Finding, response ChatResponse) []Result {
	entries := extractEntries(response.Content)
	if entries == nil {
		return nil
	}

	asked := make(map[string]struct{}, len(batch))
	for _, finding := range batch {
		asked[finding.DedupKey] = struct{}{}
	}

	results := make([]Result, 0, len(entries))
	for _, entry := range entries {
		dedupKey, _ := entry["dedup_key"].(string)
		if _, wanted := asked[dedupKey]; !wanted {
			continue
		}

		confidence := readConfidence(entry["false_positive_confidence"])
		if confidence == nil {
			continue
		}

		isDuplicate, _ := entry["is_duplicate"].(bool)
		results = append(results, Result{
			DedupKey:                dedupKey,
			IsDuplicate:             isDuplicate,
			FalsePositiveConfidence: confidence,
			Model:                   response.Model,
			PromptVersion:           PromptVersion,
			ReplayID:                response.ReplayID,
		})
	}

	return results
}

// renderFindings renders a batch as the JSON the prompt asks the model to
// judge. Only the fields declared on Finding leave the process.
func renderFindings(findings []Finding) string {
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
			"matched_at":   finding.MatchedAt,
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

// extractEntries finds the JSON array in a reply, tolerating a fenced block.
// A nil result means the reply was unusable.
func extractEntries(content string) []map[string]any {
	text := strings.TrimSpace(content)
	if fenced := fencedReply.FindStringSubmatch(text); fenced != nil {
		text = strings.TrimSpace(fenced[1])
	}

	start := strings.Index(text, "[")
	end := strings.LastIndex(text, "]")
	if start == -1 || end == -1 || end < start {
		return nil
	}

	var decoded []any
	if err := json.Unmarshal([]byte(text[start:end+1]), &decoded); err != nil {
		return nil
	}

	entries := make([]map[string]any, 0, len(decoded))
	for _, item := range decoded {
		if object, ok := item.(map[string]any); ok {
			entries = append(entries, object)
		}
	}

	return entries
}

// readConfidence reads a confidence, rejecting anything outside 0..1 rather
// than defaulting it.
func readConfidence(value any) *float64 {
	number, ok := value.(float64)
	if !ok {
		return nil
	}
	if number < 0 || number > 1 {
		return nil
	}

	return &number
}
