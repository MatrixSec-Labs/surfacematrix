// SPDX-License-Identifier: Apache-2.0

package runtime_test

import (
	"os"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store/runtime"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store/storetest"
)

// conformanceVectors is the same vendored fixture the in-memory backend runs,
// read from the store package's testdata so there is one copy of the contract
// in the repository rather than two that can drift.
const conformanceVectors = "../testdata/data-model-conformance.json"

func loadVectors(t *testing.T) []byte {
	t.Helper()

	vectors, err := os.ReadFile(conformanceVectors)
	if err != nil {
		t.Fatalf("read conformance vectors: %v", err)
	}

	return vectors
}

// TestRuntimeConformance replays the contract sequence through the runtime
// backend over HTTP. It covers what the in-memory run cannot: request shapes,
// query parameters, status codes and error envelopes crossing the wire.
func TestRuntimeConformance(t *testing.T) {
	storetest.RunConformance(t, func(t *testing.T) store.Store {
		fake := newFakeRuntime(t)
		backend, err := runtime.New(runtime.Config{
			BaseURL:    fake.URL(),
			HTTPClient: fake.server.Client(),
		})
		if err != nil {
			t.Fatalf("build runtime store: %v", err)
		}

		return backend
	}, loadVectors(t))
}

// TestRuntimeConformanceLive runs the same sequence against a real runtime
// when one is configured. This is the only run that proves surfacematrix and
// matrix-runtime are built to the same wire; the others prove this repository
// is self-consistent.
//
// It needs a fresh store: the sequence asserts on what it created, so a
// runtime already holding conformance.example from an earlier run will fail
// the upsert-identity check rather than silently pass.
func TestRuntimeConformanceLive(t *testing.T) {
	baseURL := strings.TrimSpace(os.Getenv(runtimeURLEnv))
	if baseURL == "" {
		t.Skipf("set %s to run the conformance sequence against a live runtime", runtimeURLEnv)
	}

	storetest.RunConformance(t, func(t *testing.T) store.Store {
		backend, err := runtime.New(runtime.Config{
			BaseURL: baseURL,
			Token:   os.Getenv("SURFACEMATRIX_RUNTIME_TOKEN"),
		})
		if err != nil {
			t.Fatalf("build runtime store: %v", err)
		}

		return backend
	}, loadVectors(t))
}
