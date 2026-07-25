// SPDX-License-Identifier: Apache-2.0

package store_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store/storetest"
)

// ConformanceVectors is the handbook's data-model conformance fixture,
// vendored verbatim from MatrixSec-Labs/handbook contracts/data-model/
// conformance.json at blob b3fedbf089992cff1b754374eef5a54ffb001ca1.
//
// It is never hand-edited: a contract change is a re-vendor, and the version
// check in the driver turns a silent re-vendor into a loud failure.
const ConformanceVectors = "testdata/data-model-conformance.json"

func loadVectors(t *testing.T) []byte {
	t.Helper()

	vectors, err := os.ReadFile(ConformanceVectors)
	if err != nil {
		t.Fatalf("read conformance vectors: %v", err)
	}

	return vectors
}

// TestMemoryConformance replays the contract sequence against the in-memory
// backend.
func TestMemoryConformance(t *testing.T) {
	storetest.RunConformance(t, func(*testing.T) store.Store {
		return store.NewMemory(store.MemoryConfig{})
	}, loadVectors(t))
}

// TestVendoredVectorsArePinned fails if the vendored file drifts from the
// contract version this build implements, which is the case the suite exists
// to catch: a re-vendor that quietly moves the contract forward.
func TestVendoredVectorsArePinned(t *testing.T) {
	var document struct {
		Contract string `json:"contract"`
		Version  string `json:"version"`
		Sequence []struct {
			Name string `json:"name"`
		} `json:"sequence"`
	}
	if err := json.Unmarshal(loadVectors(t), &document); err != nil {
		t.Fatalf("parse conformance vectors: %v", err)
	}

	if document.Contract != storetest.ConformanceContract {
		t.Errorf("contract = %q, want %q", document.Contract, storetest.ConformanceContract)
	}
	if document.Version != storetest.ConformanceVersion {
		t.Errorf("version = %q, want %q: re-vendored without updating the pin?",
			document.Version, storetest.ConformanceVersion)
	}

	// The handbook's suite is eight ordered steps. A vendored file with fewer
	// would pass every assertion while checking almost nothing.
	if len(document.Sequence) != 8 {
		t.Errorf("sequence has %d steps, want the contract's 8", len(document.Sequence))
	}
}
