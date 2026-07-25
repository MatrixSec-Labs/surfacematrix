// SPDX-License-Identifier: Apache-2.0

package storetest

import (
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// TestDiffValueEnforcesTheMatchRules checks the assertions have teeth. A
// conformance suite that passes whatever it is given is worse than none: it
// reports drift as conformance.
func TestDiffValueEnforcesTheMatchRules(t *testing.T) {
	testCases := []struct {
		name        string
		expected    any
		actual      any
		wantProblem string
	}{
		{
			name:     "exact match",
			expected: map[string]any{"kind": "cve"},
			actual:   map[string]any{"kind": "cve"},
		},
		{
			name:        "different value",
			expected:    map[string]any{"kind": "cve"},
			actual:      map[string]any{"kind": "misconfig"},
			wantProblem: "want \"cve\"",
		},
		{
			name:        "missing field",
			expected:    map[string]any{"dedup_key": "cf-high"},
			actual:      map[string]any{},
			wantProblem: "is absent",
		},
		{
			name:     "extra fields are allowed",
			expected: map[string]any{"kind": "cve"},
			actual:   map[string]any{"kind": "cve", "title": "anything"},
		},
		{
			name:     "<any> accepts a present null",
			expected: map[string]any{"next_cursor": matchAny},
			actual:   map[string]any{"next_cursor": nil},
		},
		{
			name:        "<any> still requires presence",
			expected:    map[string]any{"id": matchAny},
			actual:      map[string]any{},
			wantProblem: "is absent",
		},
		{
			name:     "<array> accepts a list",
			expected: map[string]any{"items": matchArray},
			actual:   map[string]any{"items": []any{}},
		},
		{
			name:        "<array> rejects a non-list",
			expected:    map[string]any{"items": matchArray},
			actual:      map[string]any{"items": "nope"},
			wantProblem: "want an array",
		},
		{
			name:        "numbers compare by value",
			expected:    map[string]any{"score": 9.0},
			actual:      map[string]any{"score": 2.0},
			wantProblem: "want 9",
		},
		{
			name:     "nested objects are matched",
			expected: map[string]any{"error": map[string]any{"code": "not_found"}},
			actual:   map[string]any{"error": map[string]any{"code": "not_found", "message": "x"}},
		},
		{
			name:        "nested mismatch is reported with its path",
			expected:    map[string]any{"error": map[string]any{"code": "not_found"}},
			actual:      map[string]any{"error": map[string]any{"code": "internal"}},
			wantProblem: "$.body.error.code",
		},
		{
			name:        "an object is required where the fixture has one",
			expected:    map[string]any{"error": map[string]any{"code": "not_found"}},
			actual:      map[string]any{"error": "boom"},
			wantProblem: "want an object",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			problems := diffValue("$.body", testCase.expected, testCase.actual)

			if testCase.wantProblem == "" {
				if len(problems) != 0 {
					t.Errorf("problems = %v, want none", problems)
				}

				return
			}

			if len(problems) == 0 {
				t.Fatalf("no problem reported, want one mentioning %q", testCase.wantProblem)
			}
			if !strings.Contains(strings.Join(problems, "; "), testCase.wantProblem) {
				t.Errorf("problems = %v, want one mentioning %q", problems, testCase.wantProblem)
			}
		})
	}
}

func TestCheckSorted(t *testing.T) {
	testCases := []struct {
		name        string
		order       string
		values      []float64
		wantProblem bool
	}{
		{name: "descending", order: "desc", values: []float64{9, 2, 2, 1}},
		{name: "ascending values fail a desc assertion", order: "desc", values: []float64{2, 9}, wantProblem: true},
		{name: "ascending", order: "asc", values: []float64{1, 2, 9}},
		{name: "descending values fail an asc assertion", order: "asc", values: []float64{9, 2}, wantProblem: true},
		{name: "single value", order: "desc", values: []float64{5}},
		{name: "empty", order: "desc"},
		{name: "unknown order is rejected", order: "sideways", values: []float64{1, 2}, wantProblem: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			problem := checkSorted("$.body.items[*].score", testCase.order, testCase.values)
			if testCase.wantProblem && problem == "" {
				t.Error("no problem reported, want one")
			}
			if !testCase.wantProblem && problem != "" {
				t.Errorf("problem = %q, want none", problem)
			}
		})
	}
}

// TestErrorResponseMapsContractStatus pins the code-to-status mapping the
// fixtures assert on: a not_found reported as 500 would pass every body check
// and still be wrong.
func TestErrorResponseMapsContractStatus(t *testing.T) {
	testCases := []struct {
		code       store.Code
		wantStatus int
	}{
		{code: store.CodeInvalidRequest, wantStatus: 400},
		{code: store.CodeNotFound, wantStatus: 404},
		{code: store.CodeConflict, wantStatus: 409},
		{code: store.CodeInternal, wantStatus: 500},
	}

	for _, testCase := range testCases {
		t.Run(string(testCase.code), func(t *testing.T) {
			status, body := errorResponse(store.Errorf(testCase.code, "boom"))

			if status != testCase.wantStatus {
				t.Errorf("status = %d, want %d", status, testCase.wantStatus)
			}
			envelope, ok := body["error"].(map[string]any)
			if !ok {
				t.Fatalf("body = %v, want the contract error envelope", body)
			}
			if envelope["code"] != string(testCase.code) {
				t.Errorf("code = %v, want %q", envelope["code"], testCase.code)
			}
			if envelope["message"] == "" {
				t.Error("message is empty")
			}
		})
	}

	// An error without a contract code must not be reported as a success.
	status, _ := errorResponse(errPlain{})
	if status != 500 {
		t.Errorf("status = %d, want 500 for an uncoded error", status)
	}
}

type errPlain struct{}

func (errPlain) Error() string { return "plain failure" }

func TestStatusForUpsert(t *testing.T) {
	if statusFor(true) != 201 {
		t.Errorf("created upsert = %d, want 201", statusFor(true))
	}
	if statusFor(false) != 200 {
		t.Errorf("repeat upsert = %d, want 200", statusFor(false))
	}
}
