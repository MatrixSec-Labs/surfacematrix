// SPDX-License-Identifier: Apache-2.0

package runtime_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store/runtime"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store/storetest"
)

// runtimeURLEnv points the integration test at a real runtime. Without it the
// suite runs against the in-process stand-in, so `go test ./...` never needs a
// server.
const runtimeURLEnv = "SURFACEMATRIX_RUNTIME_URL"

// TestRuntimeSatisfiesTheStoreContract runs the same suite the in-memory
// backend runs. Passing it is what "swapping the backend is invisible
// upstream" means in practice.
func TestRuntimeSatisfiesTheStoreContract(t *testing.T) {
	storetest.RunWith(t, func(t *testing.T) store.Store {
		fake := newFakeRuntime(t)
		backend, err := runtime.New(runtime.Config{
			BaseURL:    fake.URL(),
			HTTPClient: fake.server.Client(),
		})
		if err != nil {
			t.Fatalf("build runtime store: %v", err)
		}

		return backend
	}, storetest.Options{
		// data-model v0.1.0 gives an Edge no timestamps and the sdk client
		// does not surface the status code, so a created edge and an updated
		// one are indistinguishable over the wire.
		ReportsEdgeCreation: false,
	})
}

// TestRuntimeIntegration runs the same suite against a real runtime when one
// is configured, which is the only way to prove the contract end to end.
func TestRuntimeIntegration(t *testing.T) {
	baseURL := strings.TrimSpace(os.Getenv(runtimeURLEnv))
	if baseURL == "" {
		t.Skipf("set %s to run against a live runtime", runtimeURLEnv)
	}

	storetest.RunWith(t, func(t *testing.T) store.Store {
		backend, err := runtime.New(runtime.Config{
			BaseURL: baseURL,
			Token:   os.Getenv("SURFACEMATRIX_RUNTIME_TOKEN"),
		})
		if err != nil {
			t.Fatalf("build runtime store: %v", err)
		}

		return backend
	}, storetest.Options{ReportsEdgeCreation: false})
}

func TestNewRejectsUnusableConfiguration(t *testing.T) {
	testCases := []struct {
		name   string
		config runtime.Config
	}{
		{name: "missing base URL", config: runtime.Config{}},
		{name: "blank base URL", config: runtime.Config{BaseURL: "   "}},
		{name: "non-HTTP scheme", config: runtime.Config{BaseURL: "file:///etc/passwd"}},
		{name: "not a URL", config: runtime.Config{BaseURL: "://nope"}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := runtime.New(testCase.config)
			if err == nil {
				t.Fatal("configuration was accepted, want an error")
			}
			if !store.IsInvalidRequest(err) {
				t.Errorf("error code = %q, want %q", store.CodeOf(err), store.CodeInvalidRequest)
			}
		})
	}
}

// TestErrorEnvelopeMapping pins the contract's error codes onto the store's,
// which is what lets a caller handle a runtime failure exactly as it handles
// an in-memory one.
func TestErrorEnvelopeMapping(t *testing.T) {
	testCases := []struct {
		name     string
		status   int
		body     string
		wantCode store.Code
	}{
		{
			name:     "invalid request",
			status:   http.StatusBadRequest,
			body:     `{"error":{"code":"invalid_request","message":"asset type is unknown"}}`,
			wantCode: store.CodeInvalidRequest,
		},
		{
			name:     "not found",
			status:   http.StatusNotFound,
			body:     `{"error":{"code":"not_found","message":"no such asset"}}`,
			wantCode: store.CodeNotFound,
		},
		{
			name:     "conflict",
			status:   http.StatusConflict,
			body:     `{"error":{"code":"conflict","message":"already exists"}}`,
			wantCode: store.CodeConflict,
		},
		{
			name:     "internal",
			status:   http.StatusInternalServerError,
			body:     `{"error":{"code":"internal","message":"boom"}}`,
			wantCode: store.CodeInternal,
		},
		{
			// Authentication has no data-model code; it must not be silently
			// swallowed, so it surfaces as internal with the detail intact.
			name:     "unauthenticated",
			status:   http.StatusUnauthorized,
			body:     `{"error":{"code":"unauthenticated","message":"token expired"}}`,
			wantCode: store.CodeInternal,
		},
		{
			name:     "unparsable body",
			status:   http.StatusBadGateway,
			body:     `<html>gateway</html>`,
			wantCode: store.CodeInternal,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(
				func(writer http.ResponseWriter, _ *http.Request) {
					writer.Header().Set("Content-Type", "application/json")
					writer.WriteHeader(testCase.status)
					_, _ = writer.Write([]byte(testCase.body))
				},
			))
			t.Cleanup(server.Close)

			backend, err := runtime.New(runtime.Config{
				BaseURL:    server.URL,
				HTTPClient: server.Client(),
			})
			if err != nil {
				t.Fatalf("build runtime store: %v", err)
			}

			_, _, err = backend.UpsertAsset(context.Background(), store.AssetUpsert{
				Type:  store.AssetTypeDomain,
				Value: "example.com",
			})
			if err == nil {
				t.Fatal("upsert succeeded, want the server error surfaced")
			}
			if got := store.CodeOf(err); got != testCase.wantCode {
				t.Errorf("error code = %q, want %q (error: %v)", got, testCase.wantCode, err)
			}
			if !strings.Contains(err.Error(), "upsert asset") {
				t.Errorf("error = %v, want the failing operation named", err)
			}
		})
	}
}

func TestUnauthenticatedKeepsItsDetail(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(
		func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusUnauthorized)
			_, _ = writer.Write([]byte(
				`{"error":{"code":"unauthenticated","message":"token expired"}}`,
			))
		},
	))
	t.Cleanup(server.Close)

	backend, err := runtime.New(runtime.Config{
		BaseURL:    server.URL,
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatalf("build runtime store: %v", err)
	}

	_, err = backend.GetAsset(context.Background(), "some-id")
	if err == nil {
		t.Fatal("get succeeded, want an error")
	}
	// An operator cannot fix a bad token if the message only says "internal".
	for _, want := range []string{"unauthenticated", "401", "token expired"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want it to mention %q", err, want)
		}
	}
}

// TestClientSideValidationCostsNoRoundTrip proves the shared validation runs
// before the transport, so a client mistake reports the same code as it would
// against the in-memory backend.
func TestClientSideValidationCostsNoRoundTrip(t *testing.T) {
	fake := newFakeRuntime(t)
	backend, err := runtime.New(runtime.Config{
		BaseURL:    fake.URL(),
		HTTPClient: fake.server.Client(),
	})
	if err != nil {
		t.Fatalf("build runtime store: %v", err)
	}

	ctx := context.Background()
	before := fake.requests

	if _, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{Type: "spaceship", Value: "x"}); !store.IsInvalidRequest(err) {
		t.Errorf("asset error = %v, want invalid_request", err)
	}
	if _, _, err := backend.UpsertFinding(ctx, store.FindingUpsert{AssetID: "a"}); !store.IsInvalidRequest(err) {
		t.Errorf("finding error = %v, want invalid_request", err)
	}
	if _, _, err := backend.UpsertEdge(ctx, store.EdgeUpsert{
		SrcAssetID: "a", DstAssetID: "b", RelType: "points_at",
	}); !store.IsInvalidRequest(err) {
		t.Errorf("edge error = %v, want invalid_request", err)
	}
	if _, err := backend.GetAsset(ctx, ""); !store.IsInvalidRequest(err) {
		t.Errorf("empty id error = %v, want invalid_request", err)
	}
	if _, err := backend.ListFindings(ctx, store.FindingFilter{Sort: "alphabetical"}); !store.IsInvalidRequest(err) {
		t.Errorf("sort error = %v, want invalid_request", err)
	}

	if fake.requests != before {
		t.Errorf("requests = %d, want none: rejected input must not reach the runtime",
			fake.requests-before)
	}
}

// TestTransportFailureIsInternal covers a runtime that is simply not there.
func TestTransportFailureIsInternal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(
		func(http.ResponseWriter, *http.Request) {},
	))
	unreachable := server.URL
	server.Close()

	backend, err := runtime.New(runtime.Config{BaseURL: unreachable})
	if err != nil {
		t.Fatalf("build runtime store: %v", err)
	}

	_, _, err = backend.UpsertAsset(context.Background(), store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "example.com",
	})
	if err == nil {
		t.Fatal("upsert succeeded against a closed server")
	}
	if store.CodeOf(err) != store.CodeInternal {
		t.Errorf("error code = %q, want %q", store.CodeOf(err), store.CodeInternal)
	}
}

func TestCanceledContextIsReported(t *testing.T) {
	fake := newFakeRuntime(t)
	backend, err := runtime.New(runtime.Config{
		BaseURL:    fake.URL(),
		HTTPClient: fake.server.Client(),
	})
	if err != nil {
		t.Fatalf("build runtime store: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err = backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "example.com",
	})
	if err == nil {
		t.Fatal("upsert succeeded on a canceled context")
	}
	if store.CodeOf(err) != store.CodeInternal {
		t.Errorf("error code = %q, want %q", store.CodeOf(err), store.CodeInternal)
	}
	if !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("error = %v, want it to explain the interruption", err)
	}
}

// TestBearerTokenIsSent checks the token reaches the runtime, since a store
// that silently drops it would fail only in production.
func TestBearerTokenIsSent(t *testing.T) {
	authorization := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(
		func(writer http.ResponseWriter, request *http.Request) {
			authorization <- request.Header.Get("Authorization")
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusCreated)
			_, _ = writer.Write([]byte(`{"id":"1","type":"domain","value":"example.com"}`))
		},
	))
	t.Cleanup(server.Close)

	backend, err := runtime.New(runtime.Config{
		BaseURL:    server.URL,
		Token:      "secret-token",
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatalf("build runtime store: %v", err)
	}

	if _, _, err := backend.UpsertAsset(context.Background(), store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "example.com",
	}); err != nil {
		t.Fatalf("upsert asset: %v", err)
	}

	if got := <-authorization; got != "Bearer secret-token" {
		t.Errorf("Authorization = %q, want the bearer token", got)
	}
}

// TestVerificationCrossesTheAdapter covers the field data-model v0.3 added:
// it has to survive the trip from the runtime's JSON to the ranking engine,
// and a state that says nothing has to arrive as nothing.
func TestVerificationCrossesTheAdapter(t *testing.T) {
	testCases := []struct {
		name             string
		verification     string
		wantVerification *store.Verification
	}{
		{
			name: "verified exploitable arrives with its provenance",
			verification: `{"state":"verified_exploitable","verified_by":"adversarymatrix",` +
				`"replay_id":"rpl_7f3c","verified_at":"2026-07-26T09:00:00Z"}`,
			wantVerification: &store.Verification{
				State:      store.VerificationExploitable,
				VerifiedBy: "adversarymatrix",
				ReplayID:   "rpl_7f3c",
				VerifiedAt: time.Date(2026, time.July, 26, 9, 0, 0, 0, time.UTC),
			},
		},
		{
			name: "verified not exploitable arrives too",
			verification: `{"state":"verified_not_exploitable","verified_by":"adversarymatrix",` +
				`"replay_id":"rpl_0001","verified_at":"2026-07-26T09:00:00Z"}`,
			wantVerification: &store.Verification{
				State:      store.VerificationNotExploitable,
				VerifiedBy: "adversarymatrix",
				ReplayID:   "rpl_0001",
				VerifiedAt: time.Date(2026, time.July, 26, 9, 0, 0, 0, time.UTC),
			},
		},
		{
			// "unverified" and "absent" are the same fact: nobody looked.
			// Carrying it as a value would make every finding look reviewed.
			name:         "an explicit unverified state arrives as no evidence",
			verification: `{"state":"unverified","verified_by":"","replay_id":""}`,
		},
		{
			name:         "a v0.2 backend sends no field at all",
			verification: `null`,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			body := `{"id":"f1","asset_id":"a1","kind":"cve","title":"finding",` +
				`"source_engine":"nuclei","dedup_key":"abc","severity_raw":"critical",` +
				`"template_id":"t","status":"open","first_seen":"2026-07-01T00:00:00Z",` +
				`"last_seen":"2026-07-26T00:00:00Z","verification":` + testCase.verification + `}`

			server := httptest.NewServer(http.HandlerFunc(
				func(writer http.ResponseWriter, _ *http.Request) {
					writer.Header().Set("Content-Type", "application/json")
					_, _ = writer.Write([]byte(body))
				},
			))
			t.Cleanup(server.Close)

			backend, err := runtime.New(runtime.Config{
				BaseURL:    server.URL,
				HTTPClient: server.Client(),
			})
			if err != nil {
				t.Fatalf("build runtime store: %v", err)
			}

			finding, err := backend.GetFinding(context.Background(), "f1")
			if err != nil {
				t.Fatalf("get finding: %v", err)
			}

			switch {
			case testCase.wantVerification == nil && finding.Verification != nil:
				t.Errorf("verification = %+v, want none", *finding.Verification)
			case testCase.wantVerification != nil && finding.Verification == nil:
				t.Error("verification is missing, want the verifier's verdict")
			case testCase.wantVerification != nil:
				if *finding.Verification != *testCase.wantVerification {
					t.Errorf("verification = %+v, want %+v",
						*finding.Verification, *testCase.wantVerification)
				}
			}
		})
	}
}

// TestCountersCrossTheAdapter covers the v0.2.2 fields. They are the server's
// to keep, so a client that dropped them on the way in would be reporting a
// history it invented rather than the one the server counted.
func TestCountersCrossTheAdapter(t *testing.T) {
	testCases := []struct {
		name            string
		counters        string
		wantTimesSeen   *int
		wantRegressions *int
	}{
		{
			name:            "server-kept counters arrive",
			counters:        `,"times_seen":7,"regressions":2`,
			wantTimesSeen:   intPointer(7),
			wantRegressions: intPointer(2),
		},
		{
			// A backend predating v0.2.2 counts nothing, which has to arrive
			// as "no count" rather than as zero: an exposure that is in the
			// store was seen at least once.
			name:     "a backend without them says nothing",
			counters: "",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			body := `{"id":"f1","asset_id":"a1","kind":"cve","title":"finding",` +
				`"source_engine":"nuclei","dedup_key":"abc","severity_raw":"critical",` +
				`"template_id":"t","status":"open","first_seen":"2026-07-01T00:00:00Z",` +
				`"last_seen":"2026-08-03T00:00:00Z"` + testCase.counters + `}`

			server := httptest.NewServer(http.HandlerFunc(
				func(writer http.ResponseWriter, _ *http.Request) {
					writer.Header().Set("Content-Type", "application/json")
					_, _ = writer.Write([]byte(body))
				},
			))
			t.Cleanup(server.Close)

			backend, err := runtime.New(runtime.Config{
				BaseURL:    server.URL,
				HTTPClient: server.Client(),
			})
			if err != nil {
				t.Fatalf("build runtime store: %v", err)
			}

			finding, err := backend.GetFinding(context.Background(), "f1")
			if err != nil {
				t.Fatalf("get finding: %v", err)
			}

			assertCounter(t, "times_seen", finding.TimesSeen, testCase.wantTimesSeen)
			assertCounter(t, "regressions", finding.Regressions, testCase.wantRegressions)
		})
	}
}

// TestScanJobScopeAndClaimCrossTheAdapter covers fields owned by different
// sides of the queue. Dropping either would make the store mirror describe a
// different authorisation boundary or lease history from the runtime.
func TestScanJobScopeAndClaimCrossTheAdapter(t *testing.T) {
	claimedAt := time.Date(2026, time.August, 5, 13, 30, 0, 0, time.UTC)
	schedule := "24h"
	testCases := []struct {
		name          string
		fields        string
		wantScope     []string
		wantClaimedAt *time.Time
		wantSchedule  *string
	}{
		{
			name: "scope and claim arrive",
			fields: `,"scope":["*.acme.test","!admin.acme.test"],` +
				`"claimed_at":"2026-08-05T13:30:00Z","schedule":"24h"`,
			wantScope:     []string{"*.acme.test", "!admin.acme.test"},
			wantClaimedAt: &claimedAt,
			wantSchedule:  &schedule,
		},
		{
			name:   "an older job has neither",
			fields: "",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			body := `{"items":[{"id":"job-1","target":"acme.test",` +
				`"engines":["nuclei"],"status":"pending",` +
				`"created_at":"2026-08-05T13:00:00Z"` + testCase.fields +
				`}],"next_cursor":null}`

			server := httptest.NewServer(http.HandlerFunc(
				func(writer http.ResponseWriter, _ *http.Request) {
					writer.Header().Set("Content-Type", "application/json")
					_, _ = writer.Write([]byte(body))
				},
			))
			t.Cleanup(server.Close)

			backend, err := runtime.New(runtime.Config{
				BaseURL:    server.URL,
				HTTPClient: server.Client(),
			})
			if err != nil {
				t.Fatalf("build runtime store: %v", err)
			}

			page, err := backend.ListScanJobs(context.Background(), store.ScanJobFilter{
				Status: store.ScanJobPending,
			})
			if err != nil {
				t.Fatalf("list scan jobs: %v", err)
			}
			if len(page.Items) != 1 {
				t.Fatalf("jobs = %d, want one", len(page.Items))
			}

			job := page.Items[0]
			if strings.Join(job.Scope, ",") != strings.Join(testCase.wantScope, ",") {
				t.Errorf("scope = %v, want %v", job.Scope, testCase.wantScope)
			}
			if testCase.wantScope == nil && job.Scope != nil {
				t.Errorf("scope = %v, want nil", job.Scope)
			}
			switch {
			case testCase.wantSchedule == nil && job.Schedule != nil:
				t.Errorf("schedule = %q, want nil", *job.Schedule)
			case testCase.wantSchedule != nil && job.Schedule == nil:
				t.Errorf("schedule is nil, want %q", *testCase.wantSchedule)
			case testCase.wantSchedule != nil && *job.Schedule != *testCase.wantSchedule:
				t.Errorf("schedule = %q, want %q", *job.Schedule, *testCase.wantSchedule)
			}
			switch {
			case testCase.wantClaimedAt == nil && job.ClaimedAt != nil:
				t.Errorf("claimed_at = %s, want nil", job.ClaimedAt)
			case testCase.wantClaimedAt != nil && job.ClaimedAt == nil:
				t.Errorf("claimed_at is nil, want %s", testCase.wantClaimedAt)
			case testCase.wantClaimedAt != nil && !job.ClaimedAt.Equal(*testCase.wantClaimedAt):
				t.Errorf("claimed_at = %s, want %s", job.ClaimedAt, testCase.wantClaimedAt)
			}
		})
	}
}

func TestCreateScanJobCrossesTheSDKAdapter(t *testing.T) {
	type requestBody struct {
		Target   string   `json:"target"`
		Engines  []string `json:"engines"`
		Schedule *string  `json:"schedule"`
		Scope    []string `json:"scope"`
	}

	var received requestBody
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/v1/data/scan-jobs" {
			t.Errorf("request = %s %s, want POST /v1/data/scan-jobs",
				request.Method, request.URL.Path)
		}
		if err := json.NewDecoder(request.Body).Decode(&received); err != nil {
			t.Errorf("decode request: %v", err)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{
			"id":"next-job","target":"acme.test","engines":["nuclei"],
			"schedule":"@every 24h","scope":["*.acme.test"],"status":"pending",
			"stats":{},"created_at":"2026-08-06T12:00:00Z"
		}`))
	}))
	t.Cleanup(server.Close)

	backend, err := runtime.New(runtime.Config{BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatalf("build runtime store: %v", err)
	}
	schedule := "@every 24h"
	job, err := backend.CreateScanJob(context.Background(), store.ScanJobCreate{
		Target:   "acme.test",
		Engines:  []string{"nuclei"},
		Schedule: &schedule,
		Scope:    []string{"*.acme.test"},
	})
	if err != nil {
		t.Fatalf("create scan job: %v", err)
	}
	if received.Target != "acme.test" || strings.Join(received.Engines, ",") != "nuclei" ||
		received.Schedule == nil || *received.Schedule != schedule ||
		strings.Join(received.Scope, ",") != "*.acme.test" {
		t.Errorf("request = %+v, want all recurrence fields", received)
	}
	if job.ID != "next-job" || job.Status != store.ScanJobPending ||
		job.Schedule == nil || *job.Schedule != schedule {
		t.Errorf("created job = %+v, want the sdk response converted", job)
	}
}

func assertCounter(t *testing.T, name string, got, want *int) {
	t.Helper()

	switch {
	case want == nil && got != nil:
		t.Errorf("%s = %d, want none", name, *got)
	case want != nil && got == nil:
		t.Errorf("%s is missing, want %d", name, *want)
	case want != nil && *got != *want:
		t.Errorf("%s = %d, want %d", name, *got, *want)
	}
}

func intPointer(value int) *int {
	return &value
}
