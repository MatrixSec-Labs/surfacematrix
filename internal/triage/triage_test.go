// SPDX-License-Identifier: Apache-2.0

package triage_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

var (
	localConfig = triage.Config{
		URL:      "http://matrixd:8080",
		Provider: "local",
		Model:    "llama3.1",
	}
	publicConfig = triage.Config{
		URL:      "http://matrixd:8080",
		Provider: "openai",
		Model:    "gpt-4o-mini",
	}
)

// scriptedGateway answers with whatever a test scripted, and records what it
// was asked. The gateway is an interface, so no test needs one to exist.
type scriptedGateway struct {
	replies        []string
	providers      []triage.Provider
	chatError      error
	providersError error

	requests []triage.ChatRequest
}

func newGateway(replies ...string) *scriptedGateway {
	return &scriptedGateway{
		replies: replies,
		providers: []triage.Provider{
			{Name: "local", Public: false},
			{Name: "openai", Public: true},
		},
	}
}

func (gateway *scriptedGateway) Providers(context.Context) ([]triage.Provider, error) {
	if gateway.providersError != nil {
		return nil, gateway.providersError
	}

	return gateway.providers, nil
}

func (gateway *scriptedGateway) Chat(
	_ context.Context,
	request triage.ChatRequest,
) (triage.ChatResponse, error) {
	gateway.requests = append(gateway.requests, request)
	if gateway.chatError != nil {
		return triage.ChatResponse{}, gateway.chatError
	}

	content := "[]"
	if len(gateway.replies) > 0 {
		content = gateway.replies[0]
		gateway.replies = gateway.replies[1:]
	}

	return triage.ChatResponse{
		Provider: request.Provider,
		Model:    request.Model,
		Content:  content,
		ReplayID: "rpl_1",
		Usage:    triage.Usage{PromptTokens: 10, CompletionTokens: 5},
	}, nil
}

func findings(keys ...string) []triage.Finding {
	built := make([]triage.Finding, 0, len(keys))
	for _, key := range keys {
		built = append(built, triage.Finding{
			DedupKey:   key,
			Title:      "finding " + key,
			AssetValue: "api.example.com",
		})
	}

	return built
}

func verdicts(entries ...any) string {
	encoded, err := json.Marshal(entries)
	if err != nil {
		panic(err)
	}

	return string(encoded)
}

func verdict(key string, confidence float64) map[string]any {
	return map[string]any{
		"dedup_key":                 key,
		"false_positive_confidence": confidence,
		"is_duplicate":              false,
		"rationale":                 "because",
	}
}

func TestConfig(t *testing.T) {
	t.Run("absent configuration is not an error", func(t *testing.T) {
		config := triage.Config{}

		if config.IsConfigured() {
			t.Error("an empty configuration reports as configured")
		}
		want := []string{triage.EnvURL, triage.EnvProvider, triage.EnvModel}
		if strings.Join(config.Missing(), ",") != strings.Join(want, ",") {
			t.Errorf("missing = %v, want %v", config.Missing(), want)
		}
	})

	t.Run("public egress opt-in is explicit", func(t *testing.T) {
		for _, value := range []string{"1", "true", "TRUE", "yes", "on"} {
			t.Setenv(triage.EnvAllowPublic, value)
			if !triage.LoadConfig().AllowPublic {
				t.Errorf("%q did not opt in", value)
			}
		}

		// Guessing wrong here means data leaving the operator's network, so
		// only an explicit affirmative counts.
		for _, value := range []string{"", "0", "false", "no", "maybe", "sure", "tru"} {
			t.Setenv(triage.EnvAllowPublic, value)
			if triage.LoadConfig().AllowPublic {
				t.Errorf("%q opted in, want the local-only default kept", value)
			}
		}
	})
}

func TestDenoiser(t *testing.T) {
	ctx := context.Background()

	t.Run("verdicts carry the replay id and prompt version", func(t *testing.T) {
		gateway := newGateway(verdicts(verdict("a", 0.9), verdict("b", 0.1)))

		outcome := triage.Denoiser{Client: gateway, Config: localConfig}.
			Judge(ctx, findings("a", "b"))

		if outcome.Skipped || len(outcome.Results) != 2 {
			t.Fatalf("outcome = %+v, want two verdicts", outcome)
		}
		for _, result := range outcome.Results {
			// Without these a verdict cannot be audited or reproduced later.
			if result.ReplayID == "" || result.PromptVersion != triage.PromptVersion {
				t.Errorf("result = %+v, want a replay id and prompt version", result)
			}
			if !result.IsAuditable() {
				t.Errorf("result = %+v, want it auditable", result)
			}
		}
	})

	t.Run("findings are batched", func(t *testing.T) {
		gateway := newGateway(
			verdicts(verdict("a", 0.1), verdict("b", 0.1)),
			verdicts(verdict("c", 0.1)),
		)

		outcome := triage.Denoiser{Client: gateway, Config: localConfig, BatchSize: 2}.
			Judge(ctx, findings("a", "b", "c"))

		if len(gateway.requests) != 2 {
			t.Errorf("requests = %d, want 2 batches", len(gateway.requests))
		}
		if len(outcome.Results) != 3 {
			t.Errorf("results = %d, want 3", len(outcome.Results))
		}
	})

	t.Run("only the declared fields leave the process", func(t *testing.T) {
		gateway := newGateway(verdicts(verdict("a", 0.5)))

		triage.Denoiser{Client: gateway, Config: localConfig}.Judge(ctx, findings("a"))

		var sent []map[string]any
		if err := json.Unmarshal(
			[]byte(gateway.requests[0].Messages[1].Content),
			&sent,
		); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		want := []string{
			"asset_value", "cve", "dedup_key", "kind", "matched_at",
			"score", "severity_raw", "template_id", "tier", "title",
		}
		got := make([]string, 0, len(sent[0]))
		for key := range sent[0] {
			got = append(got, key)
		}
		if len(got) != len(want) {
			t.Errorf("sent fields = %v, want exactly %v", got, want)
		}
	})

	t.Run("a verdict for an unasked finding is dropped", func(t *testing.T) {
		// The model must not introduce judgements about findings it was
		// never shown.
		gateway := newGateway(verdicts(verdict("a", 0.9), verdict("smuggled", 0.99)))

		outcome := triage.Denoiser{Client: gateway, Config: localConfig}.
			Judge(ctx, findings("a"))

		if len(outcome.Results) != 1 || outcome.Results[0].DedupKey != "a" {
			t.Errorf("results = %+v, want only the finding that was sent", outcome.Results)
		}
	})

	t.Run("a malformed reply yields no verdicts rather than invented ones", func(t *testing.T) {
		for _, reply := range []string{"not json at all", `{"dedup_key": "a"}`, "[", ""} {
			gateway := newGateway(reply)

			outcome := triage.Denoiser{Client: gateway, Config: localConfig}.
				Judge(ctx, findings("a"))

			if outcome.Skipped || len(outcome.Results) != 0 {
				t.Errorf("reply %q produced %+v, want no verdicts", reply, outcome)
			}
		}
	})

	t.Run("a fenced reply is still read", func(t *testing.T) {
		gateway := newGateway("Here you go:\n```json\n" + verdicts(verdict("a", 0.7)) + "\n```")

		outcome := triage.Denoiser{Client: gateway, Config: localConfig}.
			Judge(ctx, findings("a"))

		if len(outcome.Results) != 1 || *outcome.Results[0].FalsePositiveConfidence != 0.7 {
			t.Errorf("results = %+v, want the fenced verdict read", outcome.Results)
		}
	})

	t.Run("an unusable confidence is dropped", func(t *testing.T) {
		for _, value := range []any{-0.1, 1.2, "high", nil, true} {
			gateway := newGateway(verdicts(map[string]any{
				"dedup_key":                 "a",
				"false_positive_confidence": value,
			}))

			outcome := triage.Denoiser{Client: gateway, Config: localConfig}.
				Judge(ctx, findings("a"))

			if len(outcome.Results) != 0 {
				t.Errorf("confidence %v was accepted", value)
			}
		}
	})

	t.Run("no findings means no call", func(t *testing.T) {
		gateway := newGateway()

		outcome := triage.Denoiser{Client: gateway, Config: localConfig}.Judge(ctx, nil)

		if len(gateway.requests) != 0 || len(outcome.Results) != 0 {
			t.Errorf("gateway was called for an empty scan: %+v", gateway.requests)
		}
	})
}

func TestDataSovereignty(t *testing.T) {
	ctx := context.Background()

	t.Run("a public provider is refused before anything is sent", func(t *testing.T) {
		gateway := newGateway(verdicts(verdict("a", 0.9)))

		outcome := triage.Denoiser{Client: gateway, Config: publicConfig}.
			Judge(ctx, findings("a"))

		if !outcome.Skipped || outcome.SkipReason != triage.SkipPublicEgressDisabled {
			t.Fatalf("outcome = %+v, want a public-egress skip", outcome)
		}
		// The point of checking locally: nothing was put on the wire.
		if len(gateway.requests) != 0 {
			t.Errorf("requests = %d, want none", len(gateway.requests))
		}
		if !strings.Contains(outcome.Detail, triage.EnvAllowPublic) {
			t.Errorf("detail = %q, want it to name the operator's own setting", outcome.Detail)
		}
	})

	t.Run("an enabled public provider is allowed", func(t *testing.T) {
		gateway := newGateway(verdicts(verdict("a", 0.9)))
		config := publicConfig
		config.AllowPublic = true

		outcome := triage.Denoiser{Client: gateway, Config: config}.Judge(ctx, findings("a"))

		if outcome.Skipped || len(gateway.requests) != 1 {
			t.Errorf("outcome = %+v, requests = %d, want one call", outcome, len(gateway.requests))
		}
	})

	t.Run("a gateway refusal is passed through, not retried", func(t *testing.T) {
		gateway := newGateway()
		gateway.chatError = triage.Errorf(
			triage.CodePublicEgressDisabled,
			"public egress is off",
		)
		config := publicConfig
		config.AllowPublic = true

		outcome := triage.Denoiser{Client: gateway, Config: config}.Judge(ctx, findings("a"))

		if outcome.SkipReason != triage.SkipPublicEgressDisabled {
			t.Errorf("skip reason = %q, want the refusal preserved", outcome.SkipReason)
		}
		if len(gateway.requests) != 1 {
			t.Errorf("requests = %d, want exactly one attempt", len(gateway.requests))
		}
	})

	t.Run("an unknown provider is named", func(t *testing.T) {
		gateway := newGateway()
		gateway.providers = []triage.Provider{{Name: "other"}}

		outcome := triage.Denoiser{Client: gateway, Config: localConfig}.
			Judge(ctx, findings("a"))

		if outcome.SkipReason != triage.SkipUnknownProvider ||
			!strings.Contains(outcome.Detail, "local") {
			t.Errorf("outcome = %+v, want the missing provider named", outcome)
		}
	})

	t.Run("an unreachable gateway degrades instead of failing the scan", func(t *testing.T) {
		gateway := newGateway()
		gateway.providersError = triage.Errorf(triage.CodeInternal, "connection refused")

		outcome := triage.Denoiser{Client: gateway, Config: localConfig}.
			Judge(ctx, findings("a"))

		if !outcome.Skipped || outcome.SkipReason != triage.SkipGatewayUnavailable {
			t.Errorf("outcome = %+v, want a reported skip", outcome)
		}
	})

	// A scan that finds nothing is the common case for a well-kept perimeter,
	// and it is exactly when a misconfiguration goes unnoticed: reporting
	// "judged 0 findings" would tell an operator their egress settings work
	// when they have never been exercised.
	t.Run("a misconfiguration is reported even when there is nothing to judge",
		func(t *testing.T) {
			cases := map[string]struct {
				gateway func() *scriptedGateway
				config  triage.Config
				want    triage.SkipReason
			}{
				"public provider without the opt-in": {
					gateway: func() *scriptedGateway { return newGateway() },
					config:  publicConfig,
					want:    triage.SkipPublicEgressDisabled,
				},
				"gateway down": {
					gateway: func() *scriptedGateway {
						gateway := newGateway()
						gateway.providersError = triage.Errorf(
							triage.CodeInternal, "connection refused")

						return gateway
					},
					config: localConfig,
					want:   triage.SkipGatewayUnavailable,
				},
			}

			for name, testCase := range cases {
				t.Run(name, func(t *testing.T) {
					for stage, judge := range map[string]triage.Triage{
						"denoiser": triage.Denoiser{
							Client: testCase.gateway(), Config: testCase.config,
						},
						"adviser": triage.Adviser{
							Client: testCase.gateway(), Config: testCase.config,
						},
					} {
						outcome := judge.Judge(ctx, nil)
						if !outcome.Skipped || outcome.SkipReason != testCase.want {
							t.Errorf("%s: outcome = %+v, want a %q skip",
								stage, outcome, testCase.want)
						}
					}
				})
			}
		})
}

func TestNew(t *testing.T) {
	t.Run("an unconfigured gateway skips and says what is missing", func(t *testing.T) {
		outcome := triage.New(triage.Options{}).Judge(context.Background(), findings("a"))

		if !outcome.Skipped || outcome.SkipReason != triage.SkipNotConfigured {
			t.Fatalf("outcome = %+v, want a not-configured skip", outcome)
		}
		if !strings.Contains(outcome.Detail, triage.EnvURL) {
			t.Errorf("detail = %q, want the missing settings named", outcome.Detail)
		}
	})

	t.Run("a client that cannot be built degrades", func(t *testing.T) {
		layer := triage.New(triage.Options{
			Config: localConfig,
			NewClient: func(triage.Config) (triage.Client, error) {
				return nil, triage.Errorf(triage.CodeInternal, "no client here")
			},
		})

		outcome := layer.Judge(context.Background(), findings("a"))

		if !outcome.Skipped || outcome.SkipReason != triage.SkipGatewayUnavailable {
			t.Errorf("outcome = %+v, want a gateway-unavailable skip", outcome)
		}
	})

	t.Run("a configured gateway judges", func(t *testing.T) {
		gateway := newGateway(
			verdicts(verdict("a", 0.2)),
			verdicts(map[string]any{
				"asset_value": "api.example.com",
				"owner_guess": "platform team",
				"confidence":  0.6,
				"rationale":   "naming",
			}),
			verdicts(map[string]any{"dedup_key": "a", "remediation": "restrict the panel"}),
		)
		layer := triage.New(triage.Options{
			Config:    localConfig,
			NewClient: func(triage.Config) (triage.Client, error) { return gateway, nil },
		})

		outcome := layer.Judge(context.Background(), findings("a"))

		if outcome.Skipped || len(outcome.Results) != 1 {
			t.Fatalf("outcome = %+v, want one merged verdict", outcome)
		}
		result := outcome.Results[0]
		if result.FalsePositiveConfidence == nil ||
			result.OwnershipGuess == "" ||
			result.RemediationDraft == "" {
			t.Errorf("result = %+v, want both stages merged", result)
		}
	})
}

func TestOutcomeNote(t *testing.T) {
	skipped := triage.Disabled{
		Reason: triage.SkipGatewayUnavailable,
		Detail: "connection refused",
	}.Judge(context.Background(), nil)

	note := skipped.Note()
	for _, want := range []string{"skipped", "gateway-unavailable", "connection refused"} {
		if !strings.Contains(note, want) {
			t.Errorf("note = %q, want it to contain %q", note, want)
		}
	}
}
