// SPDX-License-Identifier: Apache-2.0

package runtime_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// fakeRuntime serves the data-model v0.1.0 endpoints from an in-memory store.
//
// It exists so the runtime backend is exercised over real HTTP — request
// shapes, query parameters, pagination cursors, status codes and error
// envelopes — without a runtime process. It is a stand-in for the transport,
// not a second implementation of the contract's behaviour: the semantics come
// from the same store the memory backend uses, which is independently tested.
type fakeRuntime struct {
	backend *store.Memory
	server  *httptest.Server
	// requests counts served requests, so a test can prove a call never left
	// the process.
	requests int
}

func newFakeRuntime(t *testing.T) *fakeRuntime {
	t.Helper()

	fake := &fakeRuntime{backend: store.NewMemory(store.MemoryConfig{})}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/data/assets", fake.upsertAsset)
	mux.HandleFunc("GET /v1/data/assets", fake.listAssets)
	mux.HandleFunc("GET /v1/data/assets/{id}", fake.getAsset)
	mux.HandleFunc("POST /v1/data/edges", fake.upsertEdge)
	mux.HandleFunc("POST /v1/data/findings", fake.upsertFinding)
	mux.HandleFunc("GET /v1/data/findings", fake.listFindings)
	mux.HandleFunc("GET /v1/data/findings/{id}", fake.getFinding)

	fake.server = httptest.NewServer(http.HandlerFunc(
		func(writer http.ResponseWriter, request *http.Request) {
			fake.requests++
			mux.ServeHTTP(writer, request)
		},
	))
	t.Cleanup(fake.server.Close)

	return fake
}

func (fake *fakeRuntime) URL() string {
	return fake.server.URL
}

// Contract wire shapes. They are written out rather than reused from the sdk
// so a change in either direction shows up as a test failure.

type jsonAsset struct {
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
	FirstSeen   time.Time      `json:"first_seen"`
	LastSeen    time.Time      `json:"last_seen"`
}

type jsonAssetUpsert struct {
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

type jsonEdge struct {
	SrcAssetID string         `json:"src_asset_id"`
	DstAssetID string         `json:"dst_asset_id"`
	RelType    string         `json:"rel_type"`
	Attributes map[string]any `json:"attributes"`
}

type jsonFinding struct {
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
	FirstSeen    time.Time      `json:"first_seen"`
	LastSeen     time.Time      `json:"last_seen"`
}

type jsonFindingUpsert struct {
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

func (fake *fakeRuntime) upsertAsset(writer http.ResponseWriter, request *http.Request) {
	var body jsonAssetUpsert
	if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request", "malformed body")

		return
	}

	asset, created, err := fake.backend.UpsertAsset(request.Context(), store.AssetUpsert{
		Type:        store.AssetType(body.Type),
		Value:       body.Value,
		Source:      body.Source,
		Confidence:  body.Confidence,
		Criticality: body.Criticality,
		Environment: body.Environment,
		OwnerID:     body.OwnerID,
		Tags:        body.Tags,
		Attributes:  body.Attributes,
	})
	if err != nil {
		writeStoreError(writer, err)

		return
	}

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(writer, status, assetJSON(asset))
}

func (fake *fakeRuntime) getAsset(writer http.ResponseWriter, request *http.Request) {
	asset, err := fake.backend.GetAsset(request.Context(), request.PathValue("id"))
	if err != nil {
		writeStoreError(writer, err)

		return
	}

	writeJSON(writer, http.StatusOK, assetJSON(asset))
}

func (fake *fakeRuntime) listAssets(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	page, err := fake.backend.ListAssets(request.Context(), store.AssetFilter{
		Type:        store.AssetType(query.Get("type")),
		State:       query.Get("state"),
		OwnerID:     query.Get("owner_id"),
		Criticality: query.Get("criticality"),
		Environment: query.Get("environment"),
		Tag:         query.Get("tag"),
		Limit:       intQuery(query.Get("limit")),
		Cursor:      query.Get("cursor"),
	})
	if err != nil {
		writeStoreError(writer, err)

		return
	}

	items := make([]jsonAsset, 0, len(page.Items))
	for _, asset := range page.Items {
		items = append(items, assetJSON(asset))
	}
	writeJSON(writer, http.StatusOK, pageJSON(items, page.NextCursor))
}

func (fake *fakeRuntime) upsertEdge(writer http.ResponseWriter, request *http.Request) {
	var body jsonEdge
	if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request", "malformed body")

		return
	}

	edge, created, err := fake.backend.UpsertEdge(request.Context(), store.EdgeUpsert{
		SrcAssetID: body.SrcAssetID,
		DstAssetID: body.DstAssetID,
		RelType:    body.RelType,
		Attributes: body.Attributes,
	})
	if err != nil {
		writeStoreError(writer, err)

		return
	}

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(writer, status, jsonEdge{
		SrcAssetID: edge.SrcAssetID,
		DstAssetID: edge.DstAssetID,
		RelType:    edge.RelType,
		Attributes: edge.Attributes,
	})
}

func (fake *fakeRuntime) upsertFinding(writer http.ResponseWriter, request *http.Request) {
	var body jsonFindingUpsert
	if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request", "malformed body")

		return
	}

	finding, created, err := fake.backend.UpsertFinding(request.Context(), store.FindingUpsert{
		AssetID:      body.AssetID,
		ServiceID:    body.ServiceID,
		CVEID:        body.CVEID,
		Kind:         body.Kind,
		Title:        body.Title,
		SeverityRaw:  body.SeverityRaw,
		SourceEngine: body.SourceEngine,
		TemplateID:   body.TemplateID,
		DedupKey:     body.DedupKey,
		Status:       store.FindingStatus(body.Status),
		Score:        body.Score,
		Factors:      body.Factors,
	})
	if err != nil {
		writeStoreError(writer, err)

		return
	}

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(writer, status, findingJSON(finding))
}

func (fake *fakeRuntime) getFinding(writer http.ResponseWriter, request *http.Request) {
	finding, err := fake.backend.GetFinding(request.Context(), request.PathValue("id"))
	if err != nil {
		writeStoreError(writer, err)

		return
	}

	writeJSON(writer, http.StatusOK, findingJSON(finding))
}

func (fake *fakeRuntime) listFindings(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	filter := store.FindingFilter{
		AssetID: query.Get("asset_id"),
		Status:  store.FindingStatus(query.Get("status")),
		Kind:    query.Get("kind"),
		Sort:    store.Sort(query.Get("sort")),
		Limit:   intQuery(query.Get("limit")),
		Cursor:  query.Get("cursor"),
	}
	if raw := query.Get("min_score"); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request", "min_score is not a number")

			return
		}
		filter.MinScore = &parsed
	}

	page, err := fake.backend.ListFindings(request.Context(), filter)
	if err != nil {
		writeStoreError(writer, err)

		return
	}

	items := make([]jsonFinding, 0, len(page.Items))
	for _, finding := range page.Items {
		items = append(items, findingJSON(finding))
	}
	writeJSON(writer, http.StatusOK, pageJSON(items, page.NextCursor))
}

func assetJSON(asset store.Asset) jsonAsset {
	return jsonAsset{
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
		FirstSeen:   asset.FirstSeen,
		LastSeen:    asset.LastSeen,
	}
}

func findingJSON(finding store.Finding) jsonFinding {
	return jsonFinding{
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
		FirstSeen:    finding.FirstSeen,
		LastSeen:     finding.LastSeen,
	}
}

func pageJSON[T any](items []T, nextCursor string) map[string]any {
	page := map[string]any{"items": items, "next_cursor": nil}
	if nextCursor != "" {
		page["next_cursor"] = nextCursor
	}

	return page
}

func intQuery(raw string) int {
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0
	}

	return value
}

// writeStoreError maps a store error back onto the contract envelope, which
// is the mapping the runtime backend then has to reverse.
func writeStoreError(writer http.ResponseWriter, err error) {
	code := store.CodeOf(err)
	status := http.StatusInternalServerError
	switch code {
	case store.CodeInvalidRequest:
		status = http.StatusBadRequest
	case store.CodeNotFound:
		status = http.StatusNotFound
	case store.CodeConflict:
		status = http.StatusConflict
	}
	if code == "" {
		code = store.CodeInternal
	}

	writeError(writer, status, string(code), err.Error())
}

func writeError(writer http.ResponseWriter, status int, code, message string) {
	writeJSON(writer, status, map[string]any{
		"error": map[string]string{"code": code, "message": message},
	})
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}
