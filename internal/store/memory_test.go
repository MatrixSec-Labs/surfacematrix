// SPDX-License-Identifier: Apache-2.0

package store_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store/storetest"
)

// TestMemorySatisfiesTheStoreContract runs the shared backend suite. The
// runtime-backed store (M3 #17) will run this same suite, which is what makes
// "swapping the backend is invisible upstream" checkable rather than hoped
// for.
func TestMemorySatisfiesTheStoreContract(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store {
		return store.NewMemory(store.MemoryConfig{})
	})
}

// steppingStore returns a store whose clock advances one second per call and
// whose ids are sequential, so timestamp and ordering assertions are exact.
func steppingStore() *store.Memory {
	clock := time.Date(2026, time.July, 25, 9, 0, 0, 0, time.UTC)
	counter := 0

	return store.NewMemory(store.MemoryConfig{
		Now: func() time.Time {
			now := clock
			clock = clock.Add(time.Second)

			return now
		},
		NewID: func() string {
			counter++

			return fmt.Sprintf("00000000-0000-4000-8000-%012d", counter)
		},
	})
}

func TestMemoryTracksSeenTimestamps(t *testing.T) {
	backend := steppingStore()
	ctx := context.Background()

	first, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "example.com",
	})
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	second, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "example.com",
	})
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}

	if !second.FirstSeen.Equal(first.FirstSeen) {
		t.Errorf("first_seen = %v, want it pinned to the first sighting %v",
			second.FirstSeen, first.FirstSeen)
	}
	if !second.LastSeen.After(first.LastSeen) {
		t.Errorf("last_seen = %v, want it advanced past %v", second.LastSeen, first.LastSeen)
	}
	if second.ID != first.ID {
		t.Errorf("id = %q, want no second identifier issued", second.ID)
	}
}

func TestMemoryNormalizesAssetValueForIdentity(t *testing.T) {
	backend := steppingStore()
	ctx := context.Background()

	first, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "Example.COM",
	})
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	second, created, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "  example.com  ",
	})
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}

	if created || second.ID != first.ID {
		t.Error("the same asset was stored twice under different spellings")
	}
}

func TestMemoryReturnsCopies(t *testing.T) {
	backend := steppingStore()
	ctx := context.Background()

	asset, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:       store.AssetTypeDomain,
		Value:      "copies.example.com",
		Tags:       []string{"ext"},
		Attributes: map[string]any{"engine": "subfinder"},
	})
	if err != nil {
		t.Fatalf("upsert asset: %v", err)
	}

	asset.Tags[0] = "tampered"
	asset.Attributes["engine"] = "tampered"
	asset.Value = "tampered"

	stored, err := backend.GetAsset(ctx, asset.ID)
	if err != nil {
		t.Fatalf("get asset: %v", err)
	}
	if stored.Value != "copies.example.com" ||
		stored.Tags[0] != "ext" ||
		stored.Attributes["engine"] != "subfinder" {
		t.Errorf("stored asset = %+v, want it unaffected by the caller's mutation", stored)
	}
}

func TestMemoryDefaultsMatchTheContract(t *testing.T) {
	backend := steppingStore()
	ctx := context.Background()

	asset, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "defaults.example.com",
	})
	if err != nil {
		t.Fatalf("upsert asset: %v", err)
	}

	if asset.Confidence != 0.5 {
		t.Errorf("confidence = %v, want the contract default 0.5", asset.Confidence)
	}
	if asset.Criticality != "unknown" || asset.Environment != "unknown" {
		t.Errorf("asset = %+v, want criticality and environment defaulted to unknown", asset)
	}
	if asset.State != store.AssetStateActive {
		t.Errorf("state = %q, want %q", asset.State, store.AssetStateActive)
	}
	if asset.Attributes == nil || asset.Tags == nil {
		t.Errorf("asset = %+v, want empty collections rather than nil", asset)
	}

	finding, _, err := backend.UpsertFinding(ctx, store.FindingUpsert{
		AssetID:      asset.ID,
		Kind:         "info",
		Title:        "Technology detected",
		SourceEngine: "httpx",
		DedupKey:     "defaults",
	})
	if err != nil {
		t.Fatalf("upsert finding: %v", err)
	}
	if finding.Status != store.FindingStatusOpen {
		t.Errorf("status = %q, want the contract default %q", finding.Status, store.FindingStatusOpen)
	}
	if finding.Score != nil {
		t.Errorf("score = %v, want it absent until ranking supplies one", *finding.Score)
	}
}

func TestMemoryPaginationDefaultsToFifty(t *testing.T) {
	backend := steppingStore()
	ctx := context.Background()

	const total = store.DefaultLimit + 5
	for index := range total {
		if _, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
			Type:  store.AssetTypeDomain,
			Value: fmt.Sprintf("host-%03d.example.com", index),
		}); err != nil {
			t.Fatalf("seed asset: %v", err)
		}
	}

	page, err := backend.ListAssets(ctx, store.AssetFilter{})
	if err != nil {
		t.Fatalf("list assets: %v", err)
	}
	if len(page.Items) != store.DefaultLimit {
		t.Errorf("items = %d, want the contract default %d", len(page.Items), store.DefaultLimit)
	}
	if page.NextCursor == "" {
		t.Error("next_cursor is empty although more assets remain")
	}

	rest, err := backend.ListAssets(ctx, store.AssetFilter{Cursor: page.NextCursor})
	if err != nil {
		t.Fatalf("list remaining assets: %v", err)
	}
	if len(rest.Items) != 5 || rest.NextCursor != "" {
		t.Errorf("last page = %d items with cursor %q, want 5 and no cursor",
			len(rest.Items), rest.NextCursor)
	}
}

func TestMemoryCursorIsOpaque(t *testing.T) {
	backend := steppingStore()
	ctx := context.Background()
	for index := range 3 {
		if _, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
			Type:  store.AssetTypeDomain,
			Value: fmt.Sprintf("cursor-%d.example.com", index),
		}); err != nil {
			t.Fatalf("seed asset: %v", err)
		}
	}

	page, err := backend.ListAssets(ctx, store.AssetFilter{Limit: 1})
	if err != nil {
		t.Fatalf("list assets: %v", err)
	}
	if strings.Contains(page.NextCursor, "example.com") ||
		strings.Contains(page.NextCursor, page.Items[0].ID) {
		t.Errorf("cursor %q leaks its contents, want it opaque", page.NextCursor)
	}
}

func TestMemoryReportsInterruptedContext(t *testing.T) {
	backend := steppingStore()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
		Type:  store.AssetTypeDomain,
		Value: "canceled.example.com",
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

func TestMemoryIsSafeForConcurrentUse(t *testing.T) {
	backend := store.NewMemory(store.MemoryConfig{})
	ctx := context.Background()

	var waiting sync.WaitGroup
	for worker := range 8 {
		waiting.Add(1)
		go func() {
			defer waiting.Done()
			for index := range 25 {
				asset, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
					Type:  store.AssetTypeDomain,
					Value: fmt.Sprintf("worker-%d-%d.example.com", worker, index),
				})
				if err != nil {
					t.Errorf("upsert asset: %v", err)

					return
				}
				if _, _, err := backend.UpsertFinding(ctx, store.FindingUpsert{
					AssetID:      asset.ID,
					Kind:         "info",
					Title:        "concurrent",
					SourceEngine: "test",
					DedupKey:     fmt.Sprintf("dedup-%d-%d", worker, index),
				}); err != nil {
					t.Errorf("upsert finding: %v", err)

					return
				}
			}
		}()
	}
	waiting.Wait()

	page, err := backend.ListAssets(ctx, store.AssetFilter{Limit: store.MaxLimit})
	if err != nil {
		t.Fatalf("list assets: %v", err)
	}
	if len(page.Items) != store.MaxLimit {
		t.Errorf("items = %d, want the clamped maximum %d", len(page.Items), store.MaxLimit)
	}
}

func TestErrorCarriesTheContractCode(t *testing.T) {
	err := store.Errorf(store.CodeConflict, "asset %q already exists", "example.com")

	if store.CodeOf(err) != store.CodeConflict {
		t.Errorf("code = %q, want %q", store.CodeOf(err), store.CodeConflict)
	}
	if !strings.Contains(err.Error(), "conflict") ||
		!strings.Contains(err.Error(), "example.com") {
		t.Errorf("error = %v, want the code and the message", err)
	}
	if store.CodeOf(fmt.Errorf("plain error")) != "" {
		t.Error("a plain error reported a contract code")
	}
	if store.IsNotFound(nil) || store.IsInvalidRequest(nil) {
		t.Error("a nil error was classified as a store failure")
	}
}

func TestEnumsMatchTheContract(t *testing.T) {
	for _, assetType := range []store.AssetType{
		store.AssetTypeDomain, store.AssetTypeSubdomain, store.AssetTypeIP,
		store.AssetTypeASN, store.AssetTypeCert, store.AssetTypeHost,
		store.AssetTypeService, store.AssetTypeWebApp, store.AssetTypeAPI,
		store.AssetTypeCloudResource, store.AssetTypeSaaS,
	} {
		if !assetType.IsValid() {
			t.Errorf("asset type %q is not accepted by its own enum", assetType)
		}
	}
	if store.AssetType("spaceship").IsValid() {
		t.Error("an invented asset type was accepted")
	}

	for _, status := range []store.FindingStatus{
		store.FindingStatusOpen, store.FindingStatusTriaged,
		store.FindingStatusFalsePositive, store.FindingStatusAccepted,
		store.FindingStatusFixed, store.FindingStatusRegressed,
	} {
		if !status.IsValid() {
			t.Errorf("finding status %q is not accepted by its own enum", status)
		}
	}
	if store.FindingStatus("wishful").IsValid() {
		t.Error("an invented finding status was accepted")
	}

	if !store.SortScoreDesc.IsValid() || !store.SortLastSeenDesc.IsValid() {
		t.Error("a contract sort order was rejected")
	}
	if store.Sort("alphabetical").IsValid() {
		t.Error("an invented sort order was accepted")
	}
}
