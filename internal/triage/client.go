// SPDX-License-Identifier: Apache-2.0

package triage

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/MatrixSec-Labs/matrix-sdk/go/aigw"
	"github.com/MatrixSec-Labs/matrix-sdk/go/apierr"
)

// defaultTimeout bounds one gateway call.
const defaultTimeout = 60 * time.Second

// SDKClient is the Matrix SDK's AI Gateway client wearing this package's
// interface.
//
// This is the only file that imports the SDK, and the only place a finding
// can leave the process. A test enforces both, because a second call site
// would be easy to add and hard to notice in review.
type SDKClient struct {
	client *aigw.Client
}

var _ Client = (*SDKClient)(nil)

// NewSDKClient builds a gateway client for a configuration.
func NewSDKClient(config Config) (Client, error) {
	baseURL := strings.TrimSpace(config.URL)
	if baseURL == "" {
		return nil, Errorf(CodeInvalidRequest, "gateway URL is required")
	}

	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, Errorf(CodeInvalidRequest, "gateway URL %q is not a URL: %v", baseURL, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, Errorf(
			CodeInvalidRequest,
			"gateway URL %q must use http or https, not %q",
			baseURL,
			parsed.Scheme,
		)
	}

	options := []aigw.Option{aigw.WithHTTPClient(&http.Client{Timeout: defaultTimeout})}
	if config.Token != "" {
		options = append(options, aigw.WithToken(config.Token))
	}

	return &SDKClient{client: aigw.New(baseURL, options...)}, nil
}

// Providers lists the gateway's configured providers.
func (sdk *SDKClient) Providers(ctx context.Context) ([]Provider, error) {
	providers, err := sdk.client.Providers(ctx)
	if err != nil {
		return nil, mapError("list providers", err)
	}

	converted := make([]Provider, 0, len(providers))
	for _, provider := range providers {
		converted = append(converted, Provider{Name: provider.Name, Public: provider.Public})
	}

	return converted, nil
}

// Chat runs one chat completion through the gateway.
func (sdk *SDKClient) Chat(ctx context.Context, request ChatRequest) (ChatResponse, error) {
	// Validated here so a malformed request reports the contract's code
	// rather than whatever the SDK's own client-side check raises, which
	// carries no code and would surface as an internal failure. Same rule the
	// store follows: what the caller got wrong reads the same online and off.
	if err := validateChat(request); err != nil {
		return ChatResponse{}, err
	}

	messages := make([]aigw.Message, 0, len(request.Messages))
	for _, message := range request.Messages {
		messages = append(messages, aigw.Message{Role: message.Role, Content: message.Content})
	}

	response, err := sdk.client.Chat(ctx, aigw.ChatRequest{
		Provider:    request.Provider,
		Model:       request.Model,
		Messages:    messages,
		Temperature: request.Temperature,
		MaxTokens:   request.MaxTokens,
	})
	if err != nil {
		return ChatResponse{}, mapError("chat", err)
	}

	return ChatResponse{
		Provider: response.Provider,
		Model:    response.Model,
		Content:  response.Content,
		ReplayID: response.ReplayID,
		Usage: Usage{
			PromptTokens:     response.Usage.PromptTokens,
			CompletionTokens: response.Usage.CompletionTokens,
		},
	}, nil
}

// validateChat checks what the contract requires of a chat request.
func validateChat(request ChatRequest) error {
	switch {
	case strings.TrimSpace(request.Provider) == "":
		return Errorf(CodeInvalidRequest, "provider is required")
	case strings.TrimSpace(request.Model) == "":
		return Errorf(CodeInvalidRequest, "model is required")
	case len(request.Messages) == 0:
		return Errorf(CodeInvalidRequest, "messages must not be empty")
	}

	for _, message := range request.Messages {
		switch message.Role {
		case "system", "user", "assistant":
		default:
			return Errorf(
				CodeInvalidRequest,
				"message role %q is not system, user or assistant",
				message.Role,
			)
		}
	}

	return nil
}

// mapError translates an SDK failure into this package's error.
//
// The contract's codes map one to one. Authentication failures have no
// ai-gateway code — they belong to the shared transport model — so they
// surface as internal with the original code and status kept in the message,
// which is what an operator needs in order to fix them.
func mapError(operation string, err error) error {
	if err == nil {
		return nil
	}

	var apiError *apierr.APIError
	if errors.As(err, &apiError) {
		return &Error{
			Code:    contractCode(apiError.Code),
			Message: operation + ": " + apiError.Error(),
			Err:     err,
		}
	}

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &Error{
			Code:    CodeInternal,
			Message: operation + " was interrupted",
			Err:     err,
		}
	}

	return &Error{Code: CodeInternal, Message: operation + " failed", Err: err}
}

func contractCode(code string) string {
	switch code {
	case apierr.CodeInvalidRequest:
		return CodeInvalidRequest
	case apierr.CodeNotFound, aigw.CodeUnknownProvider:
		return CodeUnknownProvider
	case aigw.CodePublicEgressDisabled:
		return CodePublicEgressDisabled
	default:
		return CodeInternal
	}
}

// asGatewayError is errors.As for this package's error, kept here so
// gateway.go does not need the import.
func asGatewayError(err error, target **Error) bool {
	return errors.As(err, target)
}
