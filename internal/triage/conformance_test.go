// SPDX-License-Identifier: Apache-2.0

package triage_test

import (
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

// The vendored vectors, byte-identical to MatrixSec-Labs/handbook
// contracts/ai-gateway/conformance.json at blob 19073bf.
const (
	vectorsPath     = "testdata/ai-gateway-conformance.json"
	vectorsContract = "ai-gateway"
	vectorsVersion  = "0.1.0"
)

// contractStatus is the contract's code-to-HTTP table.
var contractStatus = map[string]int{
	triage.CodeInvalidRequest:       400,
	triage.CodePublicEgressDisabled: 403,
	triage.CodeUnknownProvider:      404,
}

type conformanceDocument struct {
	Contract   string `json:"contract"`
	Version    string `json:"version"`
	TestConfig struct {
		Providers []struct {
			Name   string `json:"name"`
			Public bool   `json:"public"`
		} `json:"providers"`
		AllowPublic bool `json:"allow_public"`
		StubChat    struct {
			Content string `json:"content"`
		} `json:"stub_chat"`
	} `json:"test_config"`
	Cases []struct {
		Name    string `json:"name"`
		Request struct {
			Method string         `json:"method"`
			Path   string         `json:"path"`
			Body   map[string]any `json:"body"`
		} `json:"request"`
		Expect struct {
			Status int            `json:"status"`
			Body   map[string]any `json:"body"`
		} `json:"expect"`
	} `json:"cases"`
}

func loadVectors(t *testing.T) conformanceDocument {
	t.Helper()

	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("read conformance vectors: %v", err)
	}

	var document conformanceDocument
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("parse conformance vectors: %v", err)
	}

	return document
}

// stubGateway serves /v1/ai the way the contract says to, configured from the
// fixture's own test_config so the vectors stay the source of truth.
//
// It records every request, which is what lets a test assert that nothing was
// sent at all: for data leaving an operator's network, "refused" and "never
// attempted" are different guarantees, and this layer promises the second.
type stubGateway struct {
	server *httptest.Server

	mutex    sync.Mutex
	requests []map[string]any
	paths    []string
	auth     []string
}

func newStubGateway(t *testing.T, document conformanceDocument) *stubGateway {
	t.Helper()

	stub := &stubGateway{}
	providers := document.TestConfig.Providers
	allowPublic := document.TestConfig.AllowPublic
	reply := document.TestConfig.StubChat.Content

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ai/providers", func(writer http.ResponseWriter, request *http.Request) {
		stub.record(request, nil)
		writeJSON(writer, 200, map[string]any{"providers": providers})
	})
	mux.HandleFunc("POST /v1/ai/chat", func(writer http.ResponseWriter, request *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(request.Body).Decode(&body)
		stub.record(request, body)

		name, _ := body["provider"].(string)
		var found *struct {
			Name   string `json:"name"`
			Public bool   `json:"public"`
		}
		for index := range providers {
			if providers[index].Name == name {
				found = &providers[index]

				break
			}
		}

		switch {
		case found == nil:
			writeError(writer, 404, triage.CodeUnknownProvider, "no such provider")
		case found.Public && !allowPublic:
			writeError(writer, 403, triage.CodePublicEgressDisabled, "public providers are disabled")
		default:
			messages, _ := body["messages"].([]any)
			if len(messages) == 0 {
				writeError(writer, 400, triage.CodeInvalidRequest, "messages must not be empty")

				return
			}
			model, _ := body["model"].(string)
			writeJSON(writer, 200, map[string]any{
				"provider":  found.Name,
				"model":     model,
				"content":   reply,
				"usage":     map[string]int{"prompt_tokens": 0, "completion_tokens": 0},
				"replay_id": "rpl_stub",
			})
		}
	})

	stub.server = httptest.NewServer(mux)
	t.Cleanup(stub.server.Close)

	return stub
}

func (stub *stubGateway) record(request *http.Request, body map[string]any) {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()

	stub.paths = append(stub.paths, request.URL.Path)
	stub.auth = append(stub.auth, request.Header.Get("Authorization"))
	if body != nil {
		stub.requests = append(stub.requests, body)
	}
}

func (stub *stubGateway) chatRequests() []map[string]any {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()

	return append([]map[string]any(nil), stub.requests...)
}

func (stub *stubGateway) config(provider, model string) triage.Config {
	return triage.Config{URL: stub.server.URL, Provider: provider, Model: model}
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}

func writeError(writer http.ResponseWriter, status int, code, message string) {
	writeJSON(writer, status, map[string]any{
		"error": map[string]string{"code": code, "message": message},
	})
}

// matchesPartially implements the fixture's partial deep match.
func matchesPartially(expected, actual any) bool {
	switch want := expected.(type) {
	case string:
		if want == "<any>" {
			return actual != nil
		}

		return actual == any(want)
	case map[string]any:
		object, ok := actual.(map[string]any)
		if !ok {
			return false
		}
		for key, value := range want {
			child, exists := object[key]
			if !exists || !matchesPartially(value, child) {
				return false
			}
		}

		return true
	case []any:
		list, ok := actual.([]any)
		if !ok || len(list) != len(want) {
			return false
		}
		for index, value := range want {
			if !matchesPartially(value, list[index]) {
				return false
			}
		}

		return true
	default:
		return expected == actual
	}
}

func caseNamed(t *testing.T, document conformanceDocument, name string) map[string]any {
	t.Helper()

	for _, entry := range document.Cases {
		if entry.Name == name {
			return map[string]any{"request": entry.Request.Body, "expect": entry.Expect.Body,
				"status": entry.Expect.Status}
		}
	}

	t.Fatalf("the vendored vectors have no case named %q", name)

	return nil
}

// TestVendoredVectorsArePinned fails when a re-vendor moves the contract
// forward without anyone noticing.
func TestVendoredVectorsArePinned(t *testing.T) {
	document := loadVectors(t)

	if document.Contract != vectorsContract || document.Version != vectorsVersion {
		t.Errorf("vectors are for %s %s, want %s %s",
			document.Contract, document.Version, vectorsContract, vectorsVersion)
	}
	if len(document.Cases) != 5 {
		t.Errorf("cases = %d, want the contract's 5", len(document.Cases))
	}
}

// TestConformance replays the handbook's ai-gateway cases through the seam
// this repository owns: the real SDK client and this package's adapter.
func TestConformance(t *testing.T) {
	document := loadVectors(t)
	ctx := context.Background()

	t.Run("providers_ok", func(t *testing.T) {
		stub := newStubGateway(t, document)
		client := mustClient(t, stub.config("local", "stub"))

		providers, err := client.Providers(ctx)
		if err != nil {
			t.Fatalf("list providers: %v", err)
		}

		listed := make([]any, 0, len(providers))
		for _, provider := range providers {
			listed = append(listed, map[string]any{
				"name": provider.Name, "public": provider.Public,
			})
		}
		expected := caseNamed(t, document, "providers_ok")["expect"]
		if !matchesPartially(expected, map[string]any{"providers": listed}) {
			t.Errorf("providers = %v, want %v", listed, expected)
		}
	})

	t.Run("chat_local_ok", func(t *testing.T) {
		stub := newStubGateway(t, document)
		client := mustClient(t, stub.config("local", "stub"))
		entry := caseNamed(t, document, "chat_local_ok")

		response, err := client.Chat(ctx, chatRequestFrom(entry["request"]))
		if err != nil {
			t.Fatalf("chat: %v", err)
		}

		actual := map[string]any{
			"provider":  response.Provider,
			"model":     response.Model,
			"content":   response.Content,
			"replay_id": response.ReplayID,
		}
		if !matchesPartially(entry["expect"], actual) {
			t.Errorf("response = %v, want %v", actual, entry["expect"])
		}
		// The audit handle has to survive the adapter, or a verdict derived
		// from this reply cannot be reviewed later.
		if response.ReplayID == "" {
			t.Error("the replay id was lost in translation")
		}
	})

	errorCases := map[string]string{
		"chat_public_blocked":   triage.CodePublicEgressDisabled,
		"chat_unknown_provider": triage.CodeUnknownProvider,
		"chat_missing_messages": triage.CodeInvalidRequest,
	}
	for name, wantCode := range errorCases {
		t.Run(name, func(t *testing.T) {
			stub := newStubGateway(t, document)
			client := mustClient(t, stub.config("local", "stub"))
			entry := caseNamed(t, document, name)

			_, err := client.Chat(ctx, chatRequestFrom(entry["request"]))
			if err == nil {
				t.Fatal("chat succeeded, want the contract's error")
			}

			var gatewayError *triage.Error
			if !errors.As(err, &gatewayError) {
				t.Fatalf("error = %v, want a gateway error", err)
			}
			if gatewayError.Code != wantCode {
				t.Errorf("code = %q, want %q", gatewayError.Code, wantCode)
			}
			// A code mapped to the wrong status would still pass a body check
			// and still be wrong.
			if status, _ := entry["status"].(int); status != contractStatus[wantCode] {
				t.Errorf("fixture status = %d, want the contract's %d for %q",
					status, contractStatus[wantCode], wantCode)
			}
		})
	}

	t.Run("the bearer token is sent", func(t *testing.T) {
		stub := newStubGateway(t, document)
		config := stub.config("local", "stub")
		config.Token = "secret-token"
		client := mustClient(t, config)

		if _, err := client.Providers(ctx); err != nil {
			t.Fatalf("list providers: %v", err)
		}

		if stub.auth[0] != "Bearer secret-token" {
			t.Errorf("Authorization = %q, want the bearer token", stub.auth[0])
		}
	})
}

// TestSovereigntyInvariants asserts what the vectors cannot.
func TestSovereigntyInvariants(t *testing.T) {
	document := loadVectors(t)
	ctx := context.Background()

	t.Run("a public provider is never contacted without the opt-in", func(t *testing.T) {
		stub := newStubGateway(t, document)
		layer := triage.New(triage.Options{
			Config:    stub.config("openai", "gpt"),
			NewClient: triage.NewSDKClient,
		})

		outcome := layer.Judge(ctx, findings("a"))

		if !outcome.Skipped || outcome.SkipReason != triage.SkipPublicEgressDisabled {
			t.Fatalf("outcome = %+v, want a public-egress skip", outcome)
		}
		// Refused is not enough: nothing may be sent at all.
		if requests := stub.chatRequests(); len(requests) != 0 {
			t.Errorf("chat requests = %v, want none", requests)
		}
	})

	t.Run("a refusal is passed through and not retried", func(t *testing.T) {
		stub := newStubGateway(t, document)
		config := stub.config("openai", "gpt")
		// Set locally, so the layer sends and the gateway refuses.
		config.AllowPublic = true
		layer := triage.New(triage.Options{Config: config, NewClient: triage.NewSDKClient})

		outcome := layer.Judge(ctx, findings("a"))

		if outcome.SkipReason != triage.SkipPublicEgressDisabled {
			t.Errorf("skip reason = %q, want the refusal preserved", outcome.SkipReason)
		}
		requests := stub.chatRequests()
		if len(requests) != 1 {
			t.Fatalf("chat requests = %d, want exactly one attempt", len(requests))
		}
		// And no falling back to the private provider the gateway would have
		// accepted.
		if provider, _ := requests[0]["provider"].(string); provider != "openai" {
			t.Errorf("provider = %q, want no substitution", provider)
		}
	})

	t.Run("every request goes to the configured gateway", func(t *testing.T) {
		stub := newStubGateway(t, document)
		layer := triage.New(triage.Options{
			Config:    stub.config("local", "stub"),
			NewClient: triage.NewSDKClient,
		})

		layer.Judge(ctx, findings("a"))

		if len(stub.paths) == 0 {
			t.Fatal("nothing reached the gateway")
		}
		for _, path := range stub.paths {
			if !strings.HasPrefix(path, "/v1/ai/") {
				t.Errorf("path = %q, want everything under /v1/ai/", path)
			}
		}
	})
}

// TestOnlyTheAdapterReachesOutside enforces the architectural rule statically:
// a model call may only leave through the gateway, and only from one file.
// Both would be easy to add by accident and hard to notice in review.
func TestOnlyTheAdapterReachesOutside(t *testing.T) {
	forbidden := map[string]struct{}{
		"net/http": {}, "net": {}, "os/exec": {},
	}

	entries, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("list package files: %v", err)
	}

	sdkImporters := make([]string, 0, 1)
	for _, path := range entries {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}

		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}

		for _, imported := range file.Imports {
			name := strings.Trim(imported.Path.Value, `"`)
			if strings.Contains(name, "matrix-sdk") {
				sdkImporters = append(sdkImporters, filepath.Base(path))

				continue
			}
			if _, banned := forbidden[name]; banned && filepath.Base(path) != "client.go" {
				t.Errorf("%s imports %q: only the adapter may reach outside",
					filepath.Base(path), name)
			}
			if strings.Contains(name, "openai") || strings.Contains(name, "anthropic") {
				t.Errorf("%s imports a model vendor SDK (%q)", filepath.Base(path), name)
			}
		}
	}

	sdkImporters = dedupe(sdkImporters)
	if len(sdkImporters) != 1 || sdkImporters[0] != "client.go" {
		t.Errorf("matrix-sdk is imported by %v, want only client.go", sdkImporters)
	}
}

func dedupe(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		unique = append(unique, value)
	}

	return unique
}

func mustClient(t *testing.T, config triage.Config) triage.Client {
	t.Helper()

	client, err := triage.NewSDKClient(config)
	if err != nil {
		t.Fatalf("build gateway client: %v", err)
	}

	return client
}

func chatRequestFrom(body any) triage.ChatRequest {
	object, _ := body.(map[string]any)
	provider, _ := object["provider"].(string)
	model, _ := object["model"].(string)

	messages := make([]triage.Message, 0, 1)
	raw, _ := object["messages"].([]any)
	for _, item := range raw {
		message, _ := item.(map[string]any)
		role, _ := message["role"].(string)
		content, _ := message["content"].(string)
		messages = append(messages, triage.Message{Role: role, Content: content})
	}

	return triage.ChatRequest{Provider: provider, Model: model, Messages: messages}
}
