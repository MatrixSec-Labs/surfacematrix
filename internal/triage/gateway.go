// SPDX-License-Identifier: Apache-2.0

// Package triage is the AI layer: it denoises engine output, judges
// false-positive confidence, guesses ownership and drafts remediation.
//
// Every model call goes through the Matrix AI Gateway. This package declares
// the gateway as an interface and one adapter implements it, so the single
// place where a finding can leave the process stays one reviewable file — and
// a test enforces exactly that.
//
// Triage is optional by construction. With no gateway configured the scan's
// findings pass through untouched and say so: a security tool that reported
// less when its optional AI was unreachable would be worse than one that
// never had it.
package triage

import (
	"context"
	"errors"
	"fmt"
)

// Contract error codes from ai-gateway v0.1.0.
const (
	CodeInvalidRequest       = "invalid_request"
	CodeUnknownProvider      = "unknown_provider"
	CodePublicEgressDisabled = "public_egress_disabled"
	CodeInternal             = "internal"
)

// Provider is a configured BYO-model provider.
type Provider struct {
	Name   string
	Public bool
}

// Message is one chat message; role is system, user or assistant.
type Message struct {
	Role    string
	Content string
}

// Usage is best-effort token accounting; the contract allows zeros.
type Usage struct {
	PromptTokens     int
	CompletionTokens int
}

// ChatRequest is a non-streaming chat completion request.
type ChatRequest struct {
	Provider    string
	Model       string
	Messages    []Message
	Temperature *float64
	MaxTokens   *int
}

// ChatResponse is a chat completion.
//
// ReplayID is the audit handle: it is what makes a model-derived verdict
// reviewable afterwards, so it is carried into every triage result rather
// than logged and forgotten.
type ChatResponse struct {
	Provider string
	Model    string
	Content  string
	ReplayID string
	Usage    Usage
}

// Error is a gateway failure carrying the contract's error code.
//
// A public_egress_disabled refusal travels through this type unchanged. It is
// a decision the operator made, not a fault to route around.
type Error struct {
	Code    string
	Message string
	Err     error
}

// Error implements error.
func (gatewayError *Error) Error() string {
	if gatewayError.Err != nil {
		return fmt.Sprintf("%s: %s: %v", gatewayError.Code, gatewayError.Message, gatewayError.Err)
	}

	return fmt.Sprintf("%s: %s", gatewayError.Code, gatewayError.Message)
}

// Unwrap exposes the underlying cause.
func (gatewayError *Error) Unwrap() error {
	return gatewayError.Err
}

// Errorf builds a gateway error with the given code.
func Errorf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// IsPublicEgressDisabled reports whether the gateway refused public egress.
func IsPublicEgressDisabled(err error) bool {
	return codeOf(err) == CodePublicEgressDisabled
}

func codeOf(err error) string {
	var gatewayError *Error
	if errors.As(err, &gatewayError) {
		return gatewayError.Code
	}

	return ""
}

// Client is the slice of ai-gateway v0.1.0 the triage layer uses.
type Client interface {
	Providers(ctx context.Context) ([]Provider, error)
	Chat(ctx context.Context, request ChatRequest) (ChatResponse, error)
}
