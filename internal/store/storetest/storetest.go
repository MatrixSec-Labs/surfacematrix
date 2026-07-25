// SPDX-License-Identifier: Apache-2.0

// Package storetest is the shared behavioural contract every store backend
// must satisfy.
//
// The suite is deliberately backend-agnostic: it never inspects internals,
// never assumes an injected clock, and never asserts a particular id format.
// That is what lets the in-memory backend and the runtime-backed one (M3 #17)
// be checked against exactly the same expectations, which is the only way
// "swapping the backend is invisible upstream" can be more than a hope.
package storetest

import (
	"context"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// Factory returns a store containing no records. Each call must hand back an
// isolated store, so subtests cannot see one another's writes.
type Factory func(t *testing.T) store.Store

// Options records what a backend's transport can and cannot express, so a
// documented protocol limitation relaxes exactly one assertion instead of
// weakening the suite for everyone.
type Options struct {
	// ReportsEdgeCreation is false for a backend that cannot tell a created
	// edge from an updated one. The data-model v0.1.0 Edge object carries no
	// timestamps and the sdk client does not surface the HTTP status, so the
	// runtime backend cannot answer it.
	ReportsEdgeCreation bool
}

// Run executes the contract suite against a backend that can express
// everything the contract describes.
func Run(t *testing.T, newStore Factory) {
	t.Helper()

	RunWith(t, newStore, Options{ReportsEdgeCreation: true})
}

// RunWith executes the contract suite with the backend's capabilities
// declared.
func RunWith(t *testing.T, newStore Factory, options Options) {
	t.Helper()

	t.Run("AssetUpsertIsIdempotentByTypeAndValue", func(t *testing.T) {
		assetUpsertIdentity(t, newStore)
	})
	t.Run("AssetUpsertMergesRepeatReports", func(t *testing.T) {
		assetUpsertMerge(t, newStore)
	})
	t.Run("AssetUpsertRejectsInvalidRequests", func(t *testing.T) {
		assetUpsertValidation(t, newStore)
	})
	t.Run("AssetGetReportsNotFound", func(t *testing.T) {
		assetGet(t, newStore)
	})
	t.Run("AssetListFilters", func(t *testing.T) {
		assetListFilters(t, newStore)
	})
	t.Run("AssetListPaginates", func(t *testing.T) {
		assetListPagination(t, newStore)
	})
	t.Run("EdgeUpsertIsIdempotentByTriple", func(t *testing.T) {
		edgeUpsert(t, newStore, options)
	})
	t.Run("EdgeUpsertRejectsInvalidRequests", func(t *testing.T) {
		edgeValidation(t, newStore)
	})
	t.Run("FindingUpsertIsIdempotentByDedupKey", func(t *testing.T) {
		findingUpsertIdentity(t, newStore)
	})
	t.Run("FindingUpsertRejectsInvalidRequests", func(t *testing.T) {
		findingValidation(t, newStore)
	})
	t.Run("FindingListDefaultsToScoreDesc", func(t *testing.T) {
		findingListDefaultSort(t, newStore)
	})
	t.Run("FindingListFilters", func(t *testing.T) {
		findingListFilters(t, newStore)
	})
	t.Run("FindingListPaginates", func(t *testing.T) {
		findingListPagination(t, newStore)
	})
}

// seedAsset creates one asset and fails the test if it cannot.
func seedAsset(t *testing.T, backend store.Store, assetType store.AssetType, value string) store.Asset {
	t.Helper()

	asset, created, err := backend.UpsertAsset(context.Background(), store.AssetUpsert{
		Type:   assetType,
		Value:  value,
		Source: "test",
	})
	if err != nil {
		t.Fatalf("upsert asset %q: %v", value, err)
	}
	if !created {
		t.Fatalf("asset %q already existed in a fresh store", value)
	}

	return asset
}

func assetUpsertIdentity(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()

	first, created, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "example.com",
	})
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	if !created {
		t.Error("created = false on the first upsert")
	}
	if first.ID == "" {
		t.Error("asset was stored without an id")
	}
	if first.State != store.AssetStateActive {
		t.Errorf("state = %q, want %q", first.State, store.AssetStateActive)
	}
	if first.FirstSeen.IsZero() || first.LastSeen.IsZero() {
		t.Errorf("timestamps = %v/%v, want both set", first.FirstSeen, first.LastSeen)
	}

	second, created, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "example.com",
	})
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	if created {
		t.Error("created = true when upserting the same type and value")
	}
	if second.ID != first.ID {
		t.Errorf("id = %q, want the original %q", second.ID, first.ID)
	}
	if !second.FirstSeen.Equal(first.FirstSeen) {
		t.Errorf("first_seen = %v, want it unchanged at %v", second.FirstSeen, first.FirstSeen)
	}
	if second.LastSeen.Before(first.LastSeen) {
		t.Errorf("last_seen = %v, want it at or after %v", second.LastSeen, first.LastSeen)
	}

	// A different type with the same value is a different asset.
	other, created, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:  store.AssetTypeHost,
		Value: "example.com",
	})
	if err != nil {
		t.Fatalf("upsert with another type: %v", err)
	}
	if !created || other.ID == first.ID {
		t.Error("type is not part of the asset identity")
	}
}

func assetUpsertMerge(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()
	confidence := 0.9

	if _, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:       store.AssetTypeDomain,
		Value:      "merge.example.com",
		Source:     "subfinder",
		Tags:       []string{"ext"},
		Attributes: map[string]any{"seen_by": "subfinder"},
	}); err != nil {
		t.Fatalf("first upsert: %v", err)
	}

	merged, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:        store.AssetTypeDomain,
		Value:       "merge.example.com",
		Confidence:  &confidence,
		Criticality: "high",
		Environment: "prod",
		Tags:        []string{"prod", "ext"},
		Attributes:  map[string]any{"resolved": true},
	})
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}

	if merged.Confidence != confidence {
		t.Errorf("confidence = %v, want %v", merged.Confidence, confidence)
	}
	if merged.Criticality != "high" || merged.Environment != "prod" {
		t.Errorf("asset = %+v, want the supplied criticality and environment", merged)
	}
	if merged.Source != "subfinder" {
		t.Errorf("source = %q, want the earlier value kept when none was supplied", merged.Source)
	}

	tags := strings.Join(merged.Tags, ",")
	if !strings.Contains(tags, "ext") || !strings.Contains(tags, "prod") {
		t.Errorf("tags = %v, want both reports' tags", merged.Tags)
	}
	if len(merged.Tags) != 2 {
		t.Errorf("tags = %v, want the repeated tag deduplicated", merged.Tags)
	}
	if merged.Attributes["seen_by"] != "subfinder" || merged.Attributes["resolved"] != true {
		t.Errorf("attributes = %v, want both reports merged", merged.Attributes)
	}
}

func assetUpsertValidation(t *testing.T, newStore Factory) {
	backend := newStore(t)
	testCases := []struct {
		name   string
		upsert store.AssetUpsert
	}{
		{
			name:   "unknown type",
			upsert: store.AssetUpsert{Type: "spaceship", Value: "example.com"},
		},
		{
			name:   "missing type",
			upsert: store.AssetUpsert{Value: "example.com"},
		},
		{
			name:   "missing value",
			upsert: store.AssetUpsert{Type: store.AssetTypeDomain},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, _, err := backend.UpsertAsset(context.Background(), testCase.upsert)
			if err == nil {
				t.Fatal("upsert succeeded, want invalid_request")
			}
			if !store.IsInvalidRequest(err) {
				t.Errorf("error code = %q, want %q", store.CodeOf(err), store.CodeInvalidRequest)
			}
		})
	}
}

func assetGet(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()
	created := seedAsset(t, backend, store.AssetTypeDomain, "get.example.com")

	fetched, err := backend.GetAsset(ctx, created.ID)
	if err != nil {
		t.Fatalf("get asset: %v", err)
	}
	if fetched.Value != "get.example.com" {
		t.Errorf("value = %q, want %q", fetched.Value, "get.example.com")
	}

	_, err = backend.GetAsset(ctx, "00000000-0000-4000-8000-000000000000")
	if err == nil {
		t.Fatal("get of an unknown id succeeded, want not_found")
	}
	if !store.IsNotFound(err) {
		t.Errorf("error code = %q, want %q", store.CodeOf(err), store.CodeNotFound)
	}
}

func assetListFilters(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()

	if _, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:        store.AssetTypeDomain,
		Value:       "prod.example.com",
		Environment: "prod",
		Criticality: "high",
		Tags:        []string{"ext"},
	}); err != nil {
		t.Fatalf("seed prod asset: %v", err)
	}
	if _, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:        store.AssetTypeIP,
		Value:       "93.184.216.34",
		Environment: "dev",
		Criticality: "low",
	}); err != nil {
		t.Fatalf("seed ip asset: %v", err)
	}

	testCases := []struct {
		name   string
		filter store.AssetFilter
		want   int
	}{
		{name: "no filter", filter: store.AssetFilter{}, want: 2},
		{name: "by type", filter: store.AssetFilter{Type: store.AssetTypeIP}, want: 1},
		{name: "by environment", filter: store.AssetFilter{Environment: "prod"}, want: 1},
		{name: "by criticality", filter: store.AssetFilter{Criticality: "low"}, want: 1},
		{name: "by tag", filter: store.AssetFilter{Tag: "ext"}, want: 1},
		{name: "by state", filter: store.AssetFilter{State: store.AssetStateActive}, want: 2},
		{name: "no match", filter: store.AssetFilter{Environment: "staging"}, want: 0},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			page, err := backend.ListAssets(ctx, testCase.filter)
			if err != nil {
				t.Fatalf("list assets: %v", err)
			}
			if len(page.Items) != testCase.want {
				t.Errorf("items = %d, want %d", len(page.Items), testCase.want)
			}
			if page.Items == nil {
				t.Error("items = nil, want an empty slice")
			}
		})
	}

	t.Run("unknown type is invalid", func(t *testing.T) {
		_, err := backend.ListAssets(ctx, store.AssetFilter{Type: "spaceship"})
		if err == nil || !store.IsInvalidRequest(err) {
			t.Errorf("error = %v, want invalid_request", err)
		}
	})
}

func assetListPagination(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()

	const total = 7
	for index := range total {
		seedAsset(t, backend, store.AssetTypeDomain, pageValue(index))
	}

	seen := make(map[string]struct{}, total)
	cursor := ""
	pages := 0
	for {
		page, err := backend.ListAssets(ctx, store.AssetFilter{Limit: 3, Cursor: cursor})
		if err != nil {
			t.Fatalf("list assets: %v", err)
		}
		pages++
		if pages > total+1 {
			t.Fatal("pagination did not terminate")
		}

		for _, asset := range page.Items {
			if _, duplicate := seen[asset.ID]; duplicate {
				t.Fatalf("asset %q was returned on two pages", asset.ID)
			}
			seen[asset.ID] = struct{}{}
		}
		if len(page.Items) > 3 {
			t.Fatalf("page size = %d, want at most the requested 3", len(page.Items))
		}

		cursor = page.NextCursor
		if cursor == "" {
			break
		}
	}

	if len(seen) != total {
		t.Errorf("paged through %d assets, want %d", len(seen), total)
	}

	t.Run("limit is clamped to the contract maximum", func(t *testing.T) {
		page, err := backend.ListAssets(ctx, store.AssetFilter{Limit: 10_000})
		if err != nil {
			t.Fatalf("list assets: %v", err)
		}
		if len(page.Items) > store.MaxLimit {
			t.Errorf("items = %d, want at most %d", len(page.Items), store.MaxLimit)
		}
	})

	t.Run("a malformed cursor is invalid", func(t *testing.T) {
		_, err := backend.ListAssets(ctx, store.AssetFilter{Cursor: "!!! not a cursor !!!"})
		if err == nil || !store.IsInvalidRequest(err) {
			t.Errorf("error = %v, want invalid_request", err)
		}
	})
}

func edgeUpsert(t *testing.T, newStore Factory, options Options) {
	backend := newStore(t)
	ctx := context.Background()
	source := seedAsset(t, backend, store.AssetTypeSubdomain, "api.example.com")
	target := seedAsset(t, backend, store.AssetTypeIP, "93.184.216.35")

	edge, created, err := backend.UpsertEdge(ctx, store.EdgeUpsert{
		SrcAssetID: source.ID,
		DstAssetID: target.ID,
		RelType:    "resolves_to",
		Attributes: map[string]any{"engine": "dnsx"},
	})
	if err != nil {
		t.Fatalf("upsert edge: %v", err)
	}
	if options.ReportsEdgeCreation && !created {
		t.Error("created = false on the first edge upsert")
	}
	if edge.RelType != "resolves_to" {
		t.Errorf("rel_type = %q, want %q", edge.RelType, "resolves_to")
	}

	repeated, created, err := backend.UpsertEdge(ctx, store.EdgeUpsert{
		SrcAssetID: source.ID,
		DstAssetID: target.ID,
		RelType:    "resolves_to",
	})
	if err != nil {
		t.Fatalf("repeat upsert: %v", err)
	}
	if options.ReportsEdgeCreation && created {
		t.Error("created = true when repeating the same triple")
	}
	// Whatever the backend can say about creation, repeating a triple must be
	// accepted and describe the same edge.
	if repeated.SrcAssetID != edge.SrcAssetID ||
		repeated.DstAssetID != edge.DstAssetID ||
		repeated.RelType != edge.RelType {
		t.Errorf("repeat upsert = %+v, want the same edge as %+v", repeated, edge)
	}

	// Direction and type are part of the identity.
	_, created, err = backend.UpsertEdge(ctx, store.EdgeUpsert{
		SrcAssetID: target.ID,
		DstAssetID: source.ID,
		RelType:    "resolves_to",
	})
	if err != nil {
		t.Fatalf("reversed upsert: %v", err)
	}
	if options.ReportsEdgeCreation && !created {
		t.Error("the reversed edge was treated as the same edge")
	}
}

func edgeValidation(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()
	asset := seedAsset(t, backend, store.AssetTypeDomain, "edges.example.com")

	t.Run("unknown rel_type", func(t *testing.T) {
		_, _, err := backend.UpsertEdge(ctx, store.EdgeUpsert{
			SrcAssetID: asset.ID,
			DstAssetID: asset.ID,
			RelType:    "points_at",
		})
		if err == nil || !store.IsInvalidRequest(err) {
			t.Errorf("error = %v, want invalid_request", err)
		}
	})

	t.Run("missing endpoint", func(t *testing.T) {
		_, _, err := backend.UpsertEdge(ctx, store.EdgeUpsert{
			SrcAssetID: asset.ID,
			RelType:    "resolves_to",
		})
		if err == nil || !store.IsInvalidRequest(err) {
			t.Errorf("error = %v, want invalid_request", err)
		}
	})

	t.Run("unknown asset", func(t *testing.T) {
		_, _, err := backend.UpsertEdge(ctx, store.EdgeUpsert{
			SrcAssetID: asset.ID,
			DstAssetID: "00000000-0000-4000-8000-000000000000",
			RelType:    "resolves_to",
		})
		if err == nil || !store.IsNotFound(err) {
			t.Errorf("error = %v, want not_found", err)
		}
	})
}

func findingUpsertIdentity(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()
	asset := seedAsset(t, backend, store.AssetTypeDomain, "findings.example.com")
	score := 62.5

	first, created, err := backend.UpsertFinding(ctx, store.FindingUpsert{
		AssetID:      asset.ID,
		Kind:         "misconfig",
		Title:        "Exposed admin panel",
		SourceEngine: "nuclei",
		DedupKey:     "dedup-1",
		TemplateID:   "exposed-panel",
		SeverityRaw:  "high",
		Score:        &score,
		Factors:      map[string]any{"exposure": 1.0},
	})
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	if !created {
		t.Error("created = false on the first finding upsert")
	}
	if first.Status != store.FindingStatusOpen {
		t.Errorf("status = %q, want it defaulted to %q", first.Status, store.FindingStatusOpen)
	}
	if first.Score == nil || *first.Score != score {
		t.Errorf("score = %v, want %v", first.Score, score)
	}

	updated := 71.0
	second, created, err := backend.UpsertFinding(ctx, store.FindingUpsert{
		AssetID:      asset.ID,
		Kind:         "misconfig",
		Title:        "Exposed admin panel",
		SourceEngine: "nuclei",
		DedupKey:     "dedup-1",
		Status:       store.FindingStatusTriaged,
		Score:        &updated,
	})
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	if created {
		t.Error("created = true when repeating a dedup_key")
	}
	if second.ID != first.ID {
		t.Errorf("id = %q, want the original %q", second.ID, first.ID)
	}
	if !second.FirstSeen.Equal(first.FirstSeen) {
		t.Errorf("first_seen = %v, want it unchanged", second.FirstSeen)
	}
	if second.LastSeen.Before(first.LastSeen) {
		t.Errorf("last_seen = %v, want it at or after %v", second.LastSeen, first.LastSeen)
	}
	if second.Status != store.FindingStatusTriaged {
		t.Errorf("status = %q, want the update applied", second.Status)
	}
	if second.Score == nil || *second.Score != updated {
		t.Errorf("score = %v, want %v", second.Score, updated)
	}
	if second.TemplateID != "exposed-panel" {
		t.Errorf("template_id = %q, want the earlier value kept", second.TemplateID)
	}

	fetched, err := backend.GetFinding(ctx, first.ID)
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	if fetched.DedupKey != "dedup-1" {
		t.Errorf("dedup_key = %q, want %q", fetched.DedupKey, "dedup-1")
	}

	if _, err := backend.GetFinding(ctx, "00000000-0000-4000-8000-000000000000"); !store.IsNotFound(err) {
		t.Errorf("error = %v, want not_found", err)
	}
}

func findingValidation(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()
	asset := seedAsset(t, backend, store.AssetTypeDomain, "validate.example.com")

	valid := store.FindingUpsert{
		AssetID:      asset.ID,
		Kind:         "misconfig",
		Title:        "Exposed admin panel",
		SourceEngine: "nuclei",
		DedupKey:     "dedup-validate",
	}

	testCases := []struct {
		name   string
		mutate func(store.FindingUpsert) store.FindingUpsert
	}{
		{
			name:   "missing kind",
			mutate: func(f store.FindingUpsert) store.FindingUpsert { f.Kind = ""; return f },
		},
		{
			name:   "missing title",
			mutate: func(f store.FindingUpsert) store.FindingUpsert { f.Title = ""; return f },
		},
		{
			name:   "missing source engine",
			mutate: func(f store.FindingUpsert) store.FindingUpsert { f.SourceEngine = ""; return f },
		},
		{
			name:   "missing dedup key",
			mutate: func(f store.FindingUpsert) store.FindingUpsert { f.DedupKey = ""; return f },
		},
		{
			name:   "missing asset id",
			mutate: func(f store.FindingUpsert) store.FindingUpsert { f.AssetID = ""; return f },
		},
		{
			name:   "unknown status",
			mutate: func(f store.FindingUpsert) store.FindingUpsert { f.Status = "wishful"; return f },
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, _, err := backend.UpsertFinding(ctx, testCase.mutate(valid))
			if err == nil || !store.IsInvalidRequest(err) {
				t.Errorf("error = %v, want invalid_request", err)
			}
		})
	}

	t.Run("unknown asset", func(t *testing.T) {
		unknown := valid
		unknown.AssetID = "00000000-0000-4000-8000-000000000000"
		_, _, err := backend.UpsertFinding(ctx, unknown)
		if err == nil || !store.IsNotFound(err) {
			t.Errorf("error = %v, want not_found", err)
		}
	})
}

func findingListDefaultSort(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()
	asset := seedAsset(t, backend, store.AssetTypeDomain, "sorted.example.com")

	for _, seed := range []struct {
		key   string
		score float64
	}{
		{key: "low", score: 12.5},
		{key: "high", score: 87.5},
		{key: "middle", score: 50},
	} {
		score := seed.score
		if _, _, err := backend.UpsertFinding(ctx, store.FindingUpsert{
			AssetID:      asset.ID,
			Kind:         "cve",
			Title:        seed.key,
			SourceEngine: "nuclei",
			DedupKey:     seed.key,
			Score:        &score,
		}); err != nil {
			t.Fatalf("seed finding %q: %v", seed.key, err)
		}
	}

	page, err := backend.ListFindings(ctx, store.FindingFilter{})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(page.Items) != 3 {
		t.Fatalf("items = %d, want 3", len(page.Items))
	}

	// The default sort is the product's argument in code form: highest
	// exploitability score first, without the caller asking for it.
	for index := 1; index < len(page.Items); index++ {
		previous, current := page.Items[index-1], page.Items[index]
		if scoreOf(previous) < scoreOf(current) {
			t.Fatalf("default order = %v, want score_desc", titles(page.Items))
		}
	}
	if page.Items[0].DedupKey != "high" {
		t.Errorf("first item = %q, want the highest score", page.Items[0].DedupKey)
	}

	explicit, err := backend.ListFindings(ctx, store.FindingFilter{Sort: store.SortScoreDesc})
	if err != nil {
		t.Fatalf("list findings with explicit sort: %v", err)
	}
	if titles(explicit.Items) != titles(page.Items) {
		t.Errorf("explicit score_desc = %v, want the same as the default %v",
			titles(explicit.Items), titles(page.Items))
	}

	if _, err := backend.ListFindings(ctx, store.FindingFilter{Sort: "alphabetical"}); err == nil ||
		!store.IsInvalidRequest(err) {
		t.Errorf("error = %v, want invalid_request for an unsupported sort", err)
	}

	if _, err := backend.ListFindings(ctx, store.FindingFilter{Sort: store.SortLastSeenDesc}); err != nil {
		t.Errorf("last_seen_desc is not supported: %v", err)
	}
}

func findingListFilters(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()
	first := seedAsset(t, backend, store.AssetTypeDomain, "one.example.com")
	second := seedAsset(t, backend, store.AssetTypeDomain, "two.example.com")

	high := 90.0
	low := 10.0
	seeds := []store.FindingUpsert{
		{
			AssetID: first.ID, Kind: "cve", Title: "high on one", SourceEngine: "nuclei",
			DedupKey: "f1", Score: &high, Status: store.FindingStatusOpen,
		},
		{
			AssetID: first.ID, Kind: "misconfig", Title: "low on one", SourceEngine: "nuclei",
			DedupKey: "f2", Score: &low, Status: store.FindingStatusAccepted,
		},
		{
			AssetID: second.ID, Kind: "cve", Title: "high on two", SourceEngine: "nuclei",
			DedupKey: "f3", Score: &high,
		},
	}
	for _, seed := range seeds {
		if _, _, err := backend.UpsertFinding(ctx, seed); err != nil {
			t.Fatalf("seed finding %q: %v", seed.DedupKey, err)
		}
	}

	threshold := 50.0
	testCases := []struct {
		name   string
		filter store.FindingFilter
		want   int
	}{
		{name: "no filter", filter: store.FindingFilter{}, want: 3},
		{name: "by asset", filter: store.FindingFilter{AssetID: first.ID}, want: 2},
		{name: "by kind", filter: store.FindingFilter{Kind: "cve"}, want: 2},
		{name: "by status", filter: store.FindingFilter{Status: store.FindingStatusAccepted}, want: 1},
		{name: "by min score", filter: store.FindingFilter{MinScore: &threshold}, want: 2},
		{name: "no match", filter: store.FindingFilter{Kind: "takeover"}, want: 0},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			page, err := backend.ListFindings(ctx, testCase.filter)
			if err != nil {
				t.Fatalf("list findings: %v", err)
			}
			if len(page.Items) != testCase.want {
				t.Errorf("items = %d, want %d: %v", len(page.Items), testCase.want, titles(page.Items))
			}
		})
	}

	t.Run("unknown status is invalid", func(t *testing.T) {
		_, err := backend.ListFindings(ctx, store.FindingFilter{Status: "wishful"})
		if err == nil || !store.IsInvalidRequest(err) {
			t.Errorf("error = %v, want invalid_request", err)
		}
	})
}

func findingListPagination(t *testing.T, newStore Factory) {
	backend := newStore(t)
	ctx := context.Background()
	asset := seedAsset(t, backend, store.AssetTypeDomain, "paged.example.com")

	const total = 5
	for index := range total {
		score := float64(index * 10)
		if _, _, err := backend.UpsertFinding(ctx, store.FindingUpsert{
			AssetID:      asset.ID,
			Kind:         "cve",
			Title:        pageValue(index),
			SourceEngine: "nuclei",
			DedupKey:     pageValue(index),
			Score:        &score,
		}); err != nil {
			t.Fatalf("seed finding: %v", err)
		}
	}

	seen := make([]string, 0, total)
	cursor := ""
	for pages := 0; ; pages++ {
		if pages > total+1 {
			t.Fatal("pagination did not terminate")
		}

		page, err := backend.ListFindings(ctx, store.FindingFilter{Limit: 2, Cursor: cursor})
		if err != nil {
			t.Fatalf("list findings: %v", err)
		}
		for _, finding := range page.Items {
			seen = append(seen, finding.DedupKey)
		}

		cursor = page.NextCursor
		if cursor == "" {
			break
		}
	}

	if len(seen) != total {
		t.Fatalf("paged through %d findings, want %d: %v", len(seen), total, seen)
	}
	// Paging must not disturb the ordering the first page established.
	for index := 1; index < len(seen); index++ {
		if seen[index-1] < seen[index] {
			t.Errorf("paged order = %v, want score_desc across pages", seen)

			break
		}
	}
}

// pageValue names the nth seeded record so ordering assertions stay readable.
func pageValue(index int) string {
	return string(rune('a'+index)) + ".example.com"
}

func scoreOf(finding store.Finding) float64 {
	if finding.Score == nil {
		return 0
	}

	return *finding.Score
}

func titles(findings []store.Finding) string {
	names := make([]string, 0, len(findings))
	for _, finding := range findings {
		names = append(names, finding.DedupKey)
	}

	return strings.Join(names, ",")
}
