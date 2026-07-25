// SPDX-License-Identifier: Apache-2.0

package triage

import (
	"context"
	"fmt"
	"strings"
)

// SkipReason says why triage did not run.
//
// A skip is reported, never silent: an operator reading a scan has to be able
// to tell "the AI found nothing to flag" from "the AI never ran".
type SkipReason string

const (
	SkipNotConfigured        SkipReason = "not-configured"
	SkipPublicEgressDisabled SkipReason = "public-egress-disabled"
	SkipUnknownProvider      SkipReason = "unknown-provider"
	SkipGatewayUnavailable   SkipReason = "gateway-unavailable"
)

// refusals end a chain rather than letting the next stage try. They are
// decisions, not outages: retrying them sends requests that were refused.
func (reason SkipReason) isRefusal() bool {
	return reason == SkipPublicEgressDisabled || reason == SkipUnknownProvider
}

// Finding is the view of an exposure triage is allowed to see.
//
// A narrow view on purpose: this is the whole set of scan data that can reach
// a model, so widening it is a visible change to one struct rather than an
// accident at a call site.
type Finding struct {
	DedupKey    string
	Title       string
	Kind        string
	SeverityRaw string
	TemplateID  string
	CVE         string
	AssetValue  string
	MatchedAt   string
	Tier        string
	Score       float64
}

// Result is one finding's AI verdict. The fields mirror the data-model's
// TriageResult entity, so a verdict can be persisted unchanged once the store
// grows a surface for it.
//
// OwnershipConfidence has no home in data-model v0.1.0 or v0.2.0 (TriageResult
// carries ownership_guess and nothing for its confidence). It is reported here
// and raised with Root rather than smuggled into a field that means something
// else.
type Result struct {
	DedupKey                string
	IsDuplicate             bool
	FalsePositiveConfidence *float64
	OwnershipGuess          string
	OwnershipConfidence     *float64
	RemediationDraft        string
	Model                   string
	PromptVersion           string
	ReplayID                string
}

// IsAuditable reports whether a model-derived verdict carries the replay
// handle that makes it reviewable. A verdict nobody can review afterwards is
// worse than no verdict, so the layer drops one that claims a model but
// carries no handle.
func (result Result) IsAuditable() bool {
	derivedFromModel := result.Model != "" ||
		result.OwnershipGuess != "" ||
		result.RemediationDraft != ""

	return !derivedFromModel || result.ReplayID != ""
}

// Outcome is what a triage run produced, including the case where it produced
// nothing.
type Outcome struct {
	Results    []Result
	Skipped    bool
	SkipReason SkipReason
	Detail     string
}

// Note is a one-line explanation for the scan's summary.
func (outcome Outcome) Note() string {
	if !outcome.Skipped {
		if outcome.Detail != "" {
			return fmt.Sprintf(
				"AI triage judged %d findings (%s)",
				len(outcome.Results),
				outcome.Detail,
			)
		}

		return fmt.Sprintf("AI triage judged %d findings", len(outcome.Results))
	}

	reason := string(outcome.SkipReason)
	if reason == "" {
		reason = "unknown"
	}
	if outcome.Detail != "" {
		return fmt.Sprintf("AI triage skipped (%s): %s", reason, outcome.Detail)
	}

	return fmt.Sprintf("AI triage skipped (%s)", reason)
}

// Triage judges a batch of findings.
type Triage interface {
	Judge(ctx context.Context, findings []Finding) Outcome
}

// Disabled is triage that never calls a model.
//
// This is the default, and it is also the failure mode: when the gateway is
// not configured, refuses public egress, or is unreachable, the layer degrades
// to this and the scan keeps its findings exactly as they were.
type Disabled struct {
	Reason SkipReason
	Detail string
}

var _ Triage = Disabled{}

// Judge skips every finding, saying why.
func (disabled Disabled) Judge(context.Context, []Finding) Outcome {
	reason := disabled.Reason
	if reason == "" {
		reason = SkipNotConfigured
	}

	return Outcome{Skipped: true, SkipReason: reason, Detail: disabled.Detail}
}

// Options configures a triage layer. A nil NewClient uses the SDK-backed
// gateway client; tests inject their own so no test needs a gateway.
type Options struct {
	Config    Config
	NewClient func(Config) (Client, error)
}

// New builds the triage layer for a configuration.
//
// Choosing here rather than at every call site keeps one answer to "is triage
// on", and keeps the degraded path on the same code the configured path falls
// back to.
func New(options Options) Triage {
	config := options.Config
	if !config.IsConfigured() {
		return Disabled{
			Reason: SkipNotConfigured,
			Detail: "set " + strings.Join(config.Missing(), ", "),
		}
	}

	newClient := options.NewClient
	if newClient == nil {
		newClient = NewSDKClient
	}

	client, err := newClient(config)
	if err != nil {
		return Disabled{Reason: SkipGatewayUnavailable, Detail: err.Error()}
	}

	return Chain{
		Stages: []Triage{
			Denoiser{Client: client, Config: config},
			Adviser{Client: client, Config: config, DraftCount: config.DraftCount},
		},
	}
}

// Chain runs several stages and merges their verdicts per finding.
//
// Merging rather than replacing means a stage that skips does not erase what
// another produced: denoising can be unavailable while drafting works.
type Chain struct {
	Stages []Triage
}

var _ Triage = Chain{}

// Judge runs every stage, stopping early at a refusal.
func (chain Chain) Judge(ctx context.Context, findings []Finding) Outcome {
	merged := make(map[string]Result)
	order := make([]string, 0, len(findings))
	skips := make([]Outcome, 0, len(chain.Stages))

	for _, stage := range chain.Stages {
		outcome := stage.Judge(ctx, findings)
		if outcome.Skipped {
			skips = append(skips, outcome)
			if outcome.SkipReason.isRefusal() {
				// A later stage re-attempting what was just refused would
				// turn one refusal into several requests, which is the
				// opposite of passing it through — and for a public-egress
				// refusal it would mean more attempts to send data the
				// operator forbade.
				break
			}

			continue
		}

		for _, result := range outcome.Results {
			existing, seen := merged[result.DedupKey]
			if !seen {
				order = append(order, result.DedupKey)
				merged[result.DedupKey] = result

				continue
			}
			merged[result.DedupKey] = mergeResults(existing, result)
		}
	}

	if len(merged) == 0 && len(skips) > 0 {
		return skips[0]
	}

	results := make([]Result, 0, len(order))
	for _, key := range order {
		results = append(results, merged[key])
	}

	outcome := Outcome{Results: results}
	if len(skips) > 0 {
		outcome.Detail = "partial: " + skips[0].Note()
	}

	return outcome
}

// mergeResults combines two verdicts for one finding, keeping what each
// supplied.
func mergeResults(existing, incoming Result) Result {
	merged := existing
	merged.IsDuplicate = existing.IsDuplicate || incoming.IsDuplicate
	if merged.FalsePositiveConfidence == nil {
		merged.FalsePositiveConfidence = incoming.FalsePositiveConfidence
	}
	if merged.OwnershipGuess == "" {
		merged.OwnershipGuess = incoming.OwnershipGuess
	}
	if merged.OwnershipConfidence == nil {
		merged.OwnershipConfidence = incoming.OwnershipConfidence
	}
	if merged.RemediationDraft == "" {
		merged.RemediationDraft = incoming.RemediationDraft
	}
	if merged.Model == "" {
		merged.Model = incoming.Model
	}
	if merged.PromptVersion == "" {
		merged.PromptVersion = incoming.PromptVersion
	}
	if merged.ReplayID == "" {
		merged.ReplayID = incoming.ReplayID
	}

	return merged
}

// checkProvider declines to send anything to a public provider unless the
// operator enabled it.
//
// The gateway enforces this too. Checking here means findings are never put on
// the wire to be refused, and the reason the operator sees names their own
// setting rather than an HTTP status. Every stage that can send goes through
// this: a stage that forgot to would send findings the configuration says must
// not leave.
func checkProvider(ctx context.Context, client Client, config Config) *Outcome {
	if config.AllowPublic {
		return nil
	}

	providers, err := client.Providers(ctx)
	if err != nil {
		outcome := skipFor(err)

		return &outcome
	}

	for _, provider := range providers {
		if provider.Name != config.Provider {
			continue
		}
		if !provider.Public {
			return nil
		}

		return &Outcome{
			Skipped:    true,
			SkipReason: SkipPublicEgressDisabled,
			Detail: fmt.Sprintf(
				"provider %q is public and %s is not set, so no finding was sent",
				provider.Name,
				EnvAllowPublic,
			),
		}
	}

	return &Outcome{
		Skipped:    true,
		SkipReason: SkipUnknownProvider,
		Detail:     fmt.Sprintf("the gateway has no provider named %q", config.Provider),
	}
}

// skipFor maps a gateway failure onto a reported skip.
func skipFor(err error) Outcome {
	reason := SkipGatewayUnavailable
	switch codeOf(err) {
	case CodePublicEgressDisabled:
		reason = SkipPublicEgressDisabled
	case CodeUnknownProvider:
		reason = SkipUnknownProvider
	}

	detail := err.Error()
	var gatewayError *Error
	if asGatewayError(err, &gatewayError) && gatewayError.Message != "" {
		detail = gatewayError.Message
	}

	return Outcome{Skipped: true, SkipReason: reason, Detail: detail}
}
