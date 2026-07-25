// SPDX-License-Identifier: Apache-2.0

package storetest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// ConformanceContract and ConformanceVersion are the contract the vendored
// vectors belong to. A vectors file that does not say this is a re-vendor
// that changed contract version without anyone noticing, which is exactly the
// drift the suite exists to catch.
const (
	ConformanceContract = "data-model"
	ConformanceVersion  = "0.1.0"
)

// Match markers from the fixtures.
const (
	matchAny   = "<any>"
	matchArray = "<array>"
)

// RunConformance replays the handbook's data-model conformance sequence
// against a store backend.
//
// The handbook defines two drivers: a server driver for matrix-runtime and a
// client driver for matrix-sdk. SurfaceMatrix is neither — it consumes the
// sdk client behind its own store interface — so this is a third driver, and
// it answers the question this repository can actually be wrong about: does
// the store contract still mean what /v1/data means? Each HTTP step becomes
// the store call it corresponds to, and the result is rendered back into the
// contract's wire shape before matching, so a field renamed or a status
// mapped wrongly fails here.
func RunConformance(t *testing.T, newStore Factory, vectors []byte) {
	t.Helper()

	var document conformanceDocument
	if err := json.Unmarshal(vectors, &document); err != nil {
		t.Fatalf("parse conformance vectors: %v", err)
	}
	if document.Contract != ConformanceContract || document.Version != ConformanceVersion {
		t.Fatalf(
			"vectors are for %s %s, want %s %s: re-vendor and update the pinned version",
			document.Contract, document.Version,
			ConformanceContract, ConformanceVersion,
		)
	}
	if len(document.Sequence) == 0 {
		t.Fatal("conformance vectors contain no sequence")
	}

	driver := &conformanceDriver{
		backend:      newStore(t),
		captured:     map[string]string{},
		assetKeys:    map[string]struct{}{},
		findingKeys:  map[string]struct{}{},
		createdCount: map[string]int{},
	}

	// The sequence is stateful and ordered: later steps use ids captured from
	// earlier ones, so a failure stops the run rather than cascading.
	for _, testCase := range document.Sequence {
		if !t.Run(testCase.Name, func(t *testing.T) {
			driver.run(t, testCase)
		}) {
			t.Fatalf("conformance step %q failed; later steps depend on it", testCase.Name)
		}
	}

	t.Run("upserts_did_not_duplicate", func(t *testing.T) {
		driver.checkUpsertIdentity(t)
	})
}

type conformanceDocument struct {
	Contract string            `json:"contract"`
	Version  string            `json:"version"`
	Sequence []conformanceCase `json:"sequence"`
}

type conformanceCase struct {
	Name    string `json:"name"`
	Request struct {
		Method string         `json:"method"`
		Path   string         `json:"path"`
		Body   map[string]any `json:"body"`
	} `json:"request"`
	Expect struct {
		Status   int            `json:"status"`
		StatusIn []int          `json:"status_in"`
		Body     map[string]any `json:"body"`
		Ordering *struct {
			Path  string `json:"path"`
			Order string `json:"order"`
		} `json:"ordering"`
	} `json:"expect"`
	Capture map[string]string `json:"capture"`
}

type conformanceDriver struct {
	backend  store.Store
	captured map[string]string
	// assetKeys and findingKeys record the identities the sequence wrote, so
	// the run can prove upsert deduplicated instead of trusting that it did.
	assetKeys    map[string]struct{}
	findingKeys  map[string]struct{}
	createdCount map[string]int
}

func (driver *conformanceDriver) run(t *testing.T, testCase conformanceCase) {
	t.Helper()

	path := driver.interpolate(testCase.Request.Path)
	body := driver.interpolateBody(testCase.Request.Body)

	status, response := driver.execute(t, testCase.Request.Method, path, body)
	driver.checkStatus(t, testCase, status)
	matchValue(t, "$.body", testCase.Expect.Body, response)
	driver.checkOrdering(t, testCase, response)
	driver.capture(t, testCase, response)
}

func (driver *conformanceDriver) checkStatus(t *testing.T, testCase conformanceCase, status int) {
	t.Helper()

	if len(testCase.Expect.StatusIn) > 0 {
		for _, allowed := range testCase.Expect.StatusIn {
			if status == allowed {
				return
			}
		}
		t.Errorf("status = %d, want one of %v", status, testCase.Expect.StatusIn)

		return
	}

	if testCase.Expect.Status != 0 && status != testCase.Expect.Status {
		t.Errorf("status = %d, want %d", status, testCase.Expect.Status)
	}
}

func (driver *conformanceDriver) checkOrdering(
	t *testing.T,
	testCase conformanceCase,
	response map[string]any,
) {
	t.Helper()

	ordering := testCase.Expect.Ordering
	if ordering == nil {
		return
	}

	values := extractOrdering(t, ordering.Path, response)
	if problem := checkSorted(ordering.Path, ordering.Order, values); problem != "" {
		t.Error(problem)
	}
}

func (driver *conformanceDriver) capture(
	t *testing.T,
	testCase conformanceCase,
	response map[string]any,
) {
	t.Helper()

	for name, expression := range testCase.Capture {
		field, ok := strings.CutPrefix(expression, "$.body.")
		if !ok || strings.ContainsAny(field, ".[") {
			t.Fatalf("capture %q uses expression %q, which this driver cannot read",
				name, expression)
		}

		value, exists := response[field]
		if !exists {
			t.Fatalf("capture %q: response has no field %q", name, field)
		}
		text, ok := value.(string)
		if !ok {
			t.Fatalf("capture %q: field %q is %T, want a string", name, field, value)
		}

		driver.captured[name] = text
	}
}

// checkUpsertIdentity proves the sequence's repeated upserts collapsed: one
// record per identity, however many times it was written.
func (driver *conformanceDriver) checkUpsertIdentity(t *testing.T) {
	t.Helper()

	if created := driver.createdCount["asset"]; created != len(driver.assetKeys) {
		t.Errorf("created %d assets for %d distinct type+value pairs",
			created, len(driver.assetKeys))
	}
	if created := driver.createdCount["finding"]; created != len(driver.findingKeys) {
		t.Errorf("created %d findings for %d distinct dedup_keys",
			created, len(driver.findingKeys))
	}
}

// execute maps one contract request onto the store call it corresponds to and
// renders the outcome back into the contract's wire shape.
func (driver *conformanceDriver) execute(
	t *testing.T,
	method string,
	rawPath string,
	body map[string]any,
) (int, map[string]any) {
	t.Helper()

	ctx := context.Background()
	parsed, err := url.Parse(rawPath)
	if err != nil {
		t.Fatalf("parse request path %q: %v", rawPath, err)
	}

	path := strings.TrimSuffix(parsed.Path, "/")
	query := parsed.Query()

	switch {
	case method == "POST" && path == "/v1/data/assets":
		return driver.upsertAsset(t, ctx, body)
	case method == "POST" && path == "/v1/data/edges":
		return driver.upsertEdge(t, ctx, body)
	case method == "POST" && path == "/v1/data/findings":
		return driver.upsertFinding(t, ctx, body)
	case method == "GET" && path == "/v1/data/assets":
		return driver.listAssets(ctx, query)
	case method == "GET" && strings.HasPrefix(path, "/v1/data/assets/"):
		return driver.getAsset(ctx, strings.TrimPrefix(path, "/v1/data/assets/"))
	case method == "GET" && path == "/v1/data/findings":
		return driver.listFindings(ctx, query)
	case method == "GET" && strings.HasPrefix(path, "/v1/data/findings/"):
		return driver.getFinding(ctx, strings.TrimPrefix(path, "/v1/data/findings/"))
	default:
		t.Fatalf("conformance vectors use %s %s, which this driver does not implement",
			method, path)

		return 0, nil
	}
}

func (driver *conformanceDriver) upsertAsset(
	t *testing.T,
	ctx context.Context,
	body map[string]any,
) (int, map[string]any) {
	t.Helper()

	var wire assetUpsertWire
	decodeInto(t, body, &wire)

	asset, created, err := driver.backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:        store.AssetType(wire.Type),
		Value:       wire.Value,
		Source:      wire.Source,
		Confidence:  wire.Confidence,
		Criticality: wire.Criticality,
		Environment: wire.Environment,
		OwnerID:     wire.OwnerID,
		Tags:        wire.Tags,
		Attributes:  wire.Attributes,
	})
	if err != nil {
		return errorResponse(err)
	}

	driver.assetKeys[wire.Type+"|"+strings.ToLower(wire.Value)] = struct{}{}
	if created {
		driver.createdCount["asset"]++
	}

	return statusFor(created), normalize(t, assetWireFrom(asset))
}

func (driver *conformanceDriver) upsertEdge(
	t *testing.T,
	ctx context.Context,
	body map[string]any,
) (int, map[string]any) {
	t.Helper()

	var wire edgeWire
	decodeInto(t, body, &wire)

	edge, created, err := driver.backend.UpsertEdge(ctx, store.EdgeUpsert{
		SrcAssetID: wire.SrcAssetID,
		DstAssetID: wire.DstAssetID,
		RelType:    wire.RelType,
		Attributes: wire.Attributes,
	})
	if err != nil {
		return errorResponse(err)
	}

	return statusFor(created), normalize(t, edgeWire{
		SrcAssetID: edge.SrcAssetID,
		DstAssetID: edge.DstAssetID,
		RelType:    edge.RelType,
		Attributes: edge.Attributes,
	})
}

func (driver *conformanceDriver) upsertFinding(
	t *testing.T,
	ctx context.Context,
	body map[string]any,
) (int, map[string]any) {
	t.Helper()

	var wire findingUpsertWire
	decodeInto(t, body, &wire)

	finding, created, err := driver.backend.UpsertFinding(ctx, store.FindingUpsert{
		AssetID:      wire.AssetID,
		Kind:         wire.Kind,
		Title:        wire.Title,
		SourceEngine: wire.SourceEngine,
		DedupKey:     wire.DedupKey,
		ServiceID:    wire.ServiceID,
		CVEID:        wire.CVEID,
		SeverityRaw:  wire.SeverityRaw,
		TemplateID:   wire.TemplateID,
		Status:       store.FindingStatus(wire.Status),
		Score:        wire.Score,
		Factors:      wire.Factors,
	})
	if err != nil {
		return errorResponse(err)
	}

	driver.findingKeys[wire.DedupKey] = struct{}{}
	if created {
		driver.createdCount["finding"]++
	}

	return statusFor(created), normalize(t, findingWireFrom(finding))
}

func (driver *conformanceDriver) getAsset(
	ctx context.Context,
	id string,
) (int, map[string]any) {
	asset, err := driver.backend.GetAsset(ctx, id)
	if err != nil {
		return errorResponse(err)
	}

	return 200, normalizeQuiet(assetWireFrom(asset))
}

func (driver *conformanceDriver) getFinding(
	ctx context.Context,
	id string,
) (int, map[string]any) {
	finding, err := driver.backend.GetFinding(ctx, id)
	if err != nil {
		return errorResponse(err)
	}

	return 200, normalizeQuiet(findingWireFrom(finding))
}

func (driver *conformanceDriver) listAssets(
	ctx context.Context,
	query url.Values,
) (int, map[string]any) {
	page, err := driver.backend.ListAssets(ctx, store.AssetFilter{
		Type:        store.AssetType(query.Get("type")),
		State:       query.Get("state"),
		OwnerID:     query.Get("owner_id"),
		Criticality: query.Get("criticality"),
		Environment: query.Get("environment"),
		Tag:         query.Get("tag"),
		Limit:       intValue(query.Get("limit")),
		Cursor:      query.Get("cursor"),
	})
	if err != nil {
		return errorResponse(err)
	}

	items := make([]assetWire, 0, len(page.Items))
	for _, asset := range page.Items {
		items = append(items, assetWireFrom(asset))
	}

	return 200, normalizeQuiet(pageWire{Items: items, NextCursor: cursorPointer(page.NextCursor)})
}

func (driver *conformanceDriver) listFindings(
	ctx context.Context,
	query url.Values,
) (int, map[string]any) {
	filter := store.FindingFilter{
		AssetID: query.Get("asset_id"),
		Status:  store.FindingStatus(query.Get("status")),
		Kind:    query.Get("kind"),
		Sort:    store.Sort(query.Get("sort")),
		Limit:   intValue(query.Get("limit")),
		Cursor:  query.Get("cursor"),
	}
	if raw := query.Get("min_score"); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return 400, map[string]any{"error": map[string]any{
				"code":    string(store.CodeInvalidRequest),
				"message": "min_score is not a number",
			}}
		}
		filter.MinScore = &parsed
	}

	page, err := driver.backend.ListFindings(ctx, filter)
	if err != nil {
		return errorResponse(err)
	}

	items := make([]findingWire, 0, len(page.Items))
	for _, finding := range page.Items {
		items = append(items, findingWireFrom(finding))
	}

	return 200, normalizeQuiet(pageWire{Items: items, NextCursor: cursorPointer(page.NextCursor)})
}

// interpolate substitutes captured ids into a path.
func (driver *conformanceDriver) interpolate(text string) string {
	for name, value := range driver.captured {
		text = strings.ReplaceAll(text, "{{"+name+"}}", value)
	}

	return text
}

func (driver *conformanceDriver) interpolateBody(body map[string]any) map[string]any {
	if body == nil {
		return nil
	}

	interpolated := make(map[string]any, len(body))
	for key, value := range body {
		if text, ok := value.(string); ok {
			interpolated[key] = driver.interpolate(text)

			continue
		}
		interpolated[key] = value
	}

	return interpolated
}

// Contract wire shapes, written out here rather than reused from the store
// types: if a store field is renamed, this file still describes the contract
// and the mismatch surfaces as a failure.

type assetUpsertWire struct {
	Type        string         `json:"type"`
	Value       string         `json:"value"`
	Source      string         `json:"source"`
	Confidence  *float64       `json:"confidence"`
	Criticality string         `json:"criticality"`
	Environment string         `json:"environment"`
	OwnerID     *string        `json:"owner_id"`
	Tags        []string       `json:"tags"`
	Attributes  map[string]any `json:"attributes"`
}

type assetWire struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	Value       string         `json:"value"`
	Source      string         `json:"source"`
	Confidence  float64        `json:"confidence"`
	State       string         `json:"state"`
	OwnerID     *string        `json:"owner_id"`
	Criticality string         `json:"criticality"`
	Environment string         `json:"environment"`
	Tags        []string       `json:"tags"`
	Attributes  map[string]any `json:"attributes"`
	FirstSeen   string         `json:"first_seen"`
	LastSeen    string         `json:"last_seen"`
}

type edgeWire struct {
	SrcAssetID string         `json:"src_asset_id"`
	DstAssetID string         `json:"dst_asset_id"`
	RelType    string         `json:"rel_type"`
	Attributes map[string]any `json:"attributes"`
}

type findingUpsertWire struct {
	AssetID      string         `json:"asset_id"`
	ServiceID    *string        `json:"service_id"`
	CVEID        *string        `json:"cve_id"`
	Kind         string         `json:"kind"`
	Title        string         `json:"title"`
	SeverityRaw  string         `json:"severity_raw"`
	SourceEngine string         `json:"source_engine"`
	TemplateID   string         `json:"template_id"`
	DedupKey     string         `json:"dedup_key"`
	Status       string         `json:"status"`
	Score        *float64       `json:"score"`
	Factors      map[string]any `json:"factors"`
}

type findingWire struct {
	ID           string         `json:"id"`
	AssetID      string         `json:"asset_id"`
	ServiceID    *string        `json:"service_id"`
	CVEID        *string        `json:"cve_id"`
	Kind         string         `json:"kind"`
	Title        string         `json:"title"`
	SeverityRaw  string         `json:"severity_raw"`
	SourceEngine string         `json:"source_engine"`
	TemplateID   string         `json:"template_id"`
	DedupKey     string         `json:"dedup_key"`
	Status       string         `json:"status"`
	Score        *float64       `json:"score"`
	Factors      map[string]any `json:"factors"`
	FirstSeen    string         `json:"first_seen"`
	LastSeen     string         `json:"last_seen"`
}

type pageWire struct {
	Items      any     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

func assetWireFrom(asset store.Asset) assetWire {
	return assetWire{
		ID:          asset.ID,
		Type:        string(asset.Type),
		Value:       asset.Value,
		Source:      asset.Source,
		Confidence:  asset.Confidence,
		State:       asset.State,
		OwnerID:     asset.OwnerID,
		Criticality: asset.Criticality,
		Environment: asset.Environment,
		Tags:        asset.Tags,
		Attributes:  asset.Attributes,
		FirstSeen:   asset.FirstSeen.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
		LastSeen:    asset.LastSeen.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
	}
}

func findingWireFrom(finding store.Finding) findingWire {
	return findingWire{
		ID:           finding.ID,
		AssetID:      finding.AssetID,
		ServiceID:    finding.ServiceID,
		CVEID:        finding.CVEID,
		Kind:         finding.Kind,
		Title:        finding.Title,
		SeverityRaw:  finding.SeverityRaw,
		SourceEngine: finding.SourceEngine,
		TemplateID:   finding.TemplateID,
		DedupKey:     finding.DedupKey,
		Status:       string(finding.Status),
		Score:        finding.Score,
		Factors:      finding.Factors,
		FirstSeen:    finding.FirstSeen.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
		LastSeen:     finding.LastSeen.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
	}
}

// errorResponse renders a store failure as the contract's error envelope,
// including the status the contract maps that code onto.
func errorResponse(err error) (int, map[string]any) {
	code := store.CodeOf(err)
	if code == "" {
		code = store.CodeInternal
	}

	status := 500
	switch code {
	case store.CodeInvalidRequest:
		status = 400
	case store.CodeNotFound:
		status = 404
	case store.CodeConflict:
		status = 409
	}

	return status, map[string]any{"error": map[string]any{
		"code":    string(code),
		"message": err.Error(),
	}}
}

func statusFor(created bool) int {
	if created {
		return 201
	}

	return 200
}

// normalize renders a wire value the way a server would put it on the wire,
// so matching compares JSON to JSON rather than Go types to JSON.
func normalize(t *testing.T, value any) map[string]any {
	t.Helper()

	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode response: %v", err)
	}

	var body map[string]any
	if err := json.Unmarshal(encoded, &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	return body
}

func normalizeQuiet(value any) map[string]any {
	encoded, err := json.Marshal(value)
	if err != nil {
		return map[string]any{}
	}

	var body map[string]any
	if err := json.Unmarshal(encoded, &body); err != nil {
		return map[string]any{}
	}

	return body
}

func decodeInto(t *testing.T, body map[string]any, target any) {
	t.Helper()

	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode request body: %v", err)
	}
	if err := json.Unmarshal(encoded, target); err != nil {
		t.Fatalf("decode request body: %v", err)
	}
}

// matchValue reports every partial-deep-match violation to the test.
func matchValue(t *testing.T, path string, expected, actual any) {
	t.Helper()

	for _, problem := range diffValue(path, expected, actual) {
		t.Error(problem)
	}
}

// diffValue implements the fixtures' partial deep match and returns the
// violations rather than reporting them, so the rules themselves can be
// tested. Every field the vectors name must be present and equal; extra
// fields are allowed; "<any>" means present with any value, including null;
// "<array>" means the value must be a list.
func diffValue(path string, expected, actual any) []string {
	switch want := expected.(type) {
	case nil:
		return nil
	case string:
		switch want {
		case matchAny:
			// Presence is decided by the caller that knows whether the field
			// exists; a present null is legitimate, as next_cursor is on a
			// last page.
			return nil
		case matchArray:
			if _, ok := actual.([]any); !ok {
				return []string{fmt.Sprintf("%s = %T, want an array", path, actual)}
			}

			return nil
		default:
			if actual != any(want) {
				return []string{fmt.Sprintf("%s = %v, want %q", path, actual, want)}
			}

			return nil
		}
	case map[string]any:
		actualMap, ok := actual.(map[string]any)
		if !ok {
			return []string{fmt.Sprintf("%s = %T, want an object", path, actual)}
		}

		problems := []string{}
		for _, key := range sortedKeys(want) {
			child, exists := actualMap[key]
			if !exists {
				problems = append(problems, fmt.Sprintf("%s.%s is absent", path, key))

				continue
			}
			// "<any>" asserts the field exists, which it just did.
			if marker, ok := want[key].(string); ok && marker == matchAny {
				continue
			}
			problems = append(problems, diffValue(path+"."+key, want[key], child)...)
		}

		return problems
	case []any:
		actualList, ok := actual.([]any)
		if !ok {
			return []string{fmt.Sprintf("%s = %T, want an array", path, actual)}
		}
		if len(actualList) != len(want) {
			return []string{fmt.Sprintf(
				"%s has %d items, want %d", path, len(actualList), len(want),
			)}
		}

		problems := []string{}
		for index, value := range want {
			problems = append(problems,
				diffValue(fmt.Sprintf("%s[%d]", path, index), value, actualList[index])...)
		}

		return problems
	default:
		if !equalJSON(expected, actual) {
			return []string{fmt.Sprintf("%s = %v, want %v", path, actual, expected)}
		}

		return nil
	}
}

func sortedKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	return keys
}

func equalJSON(expected, actual any) bool {
	left, leftErr := json.Marshal(expected)
	right, rightErr := json.Marshal(actual)
	if leftErr != nil || rightErr != nil {
		return false
	}

	return string(left) == string(right)
}

// extractOrdering reads the numbers a fixture's ordering assertion names. Only
// the "$.body.<list>[*].<field>" shape the vectors use is supported; anything
// else fails loudly rather than silently asserting nothing.
func extractOrdering(t *testing.T, path string, body map[string]any) []float64 {
	t.Helper()

	expression, ok := strings.CutPrefix(path, "$.body.")
	if !ok {
		t.Fatalf("ordering path %q is not rooted at $.body", path)
	}
	listName, field, ok := strings.Cut(expression, "[*].")
	if !ok || strings.ContainsAny(field, ".[") {
		t.Fatalf("ordering path %q is not supported by this driver", path)
	}

	items, ok := body[listName].([]any)
	if !ok {
		t.Fatalf("ordering path %q: %s is not a list", path, listName)
	}

	values := make([]float64, 0, len(items))
	for index, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("ordering path %q: item %d is not an object", path, index)
		}
		number, ok := object[field].(float64)
		if !ok {
			t.Fatalf("ordering path %q: item %d field %q is %T, want a number",
				path, index, field, object[field])
		}
		values = append(values, number)
	}

	return values
}

// checkSorted reports an ordering violation, or an empty string when the
// values are in the order the fixture demands.
func checkSorted(path, order string, values []float64) string {
	for index := 1; index < len(values); index++ {
		previous, current := values[index-1], values[index]
		switch order {
		case "desc":
			if previous < current {
				return fmt.Sprintf("%s is not descending: %v", path, values)
			}
		case "asc":
			if previous > current {
				return fmt.Sprintf("%s is not ascending: %v", path, values)
			}
		default:
			return fmt.Sprintf("%s uses unsupported order %q", path, order)
		}
	}

	return ""
}

func cursorPointer(cursor string) *string {
	if cursor == "" {
		return nil
	}

	return &cursor
}

func intValue(raw string) int {
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0
	}

	return value
}
