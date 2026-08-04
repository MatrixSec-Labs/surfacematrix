// SPDX-License-Identifier: Apache-2.0

// Package runtime implements the store against Matrix Runtime's data-model
// API, through the matrix-sdk data client.
//
// This is the only place in SurfaceMatrix that talks to another Matrix
// repository, and it is deliberately behind store.Store: the pipeline, the
// ranking and the CLI cannot tell which backend they were given. The runtime
// schema is not reimplemented here — one capability, one owner — this package
// only translates between the store contract and the sdk client.
package runtime

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/MatrixSec-Labs/matrix-sdk/go/apierr"
	"github.com/MatrixSec-Labs/matrix-sdk/go/data"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// Config points the backend at a runtime instance.
type Config struct {
	// BaseURL is the runtime root, for example http://127.0.0.1:8080. The
	// /v1/data prefix is added by the sdk client.
	BaseURL string
	// Token is the bearer token, if the runtime requires one.
	Token string
	// HTTPClient overrides the client used for requests.
	HTTPClient *http.Client
}

// defaultTimeout bounds a single data-model call.
const defaultTimeout = 30 * time.Second

// Store is the runtime-backed store.
type Store struct {
	client *data.Client
}

var _ store.Store = (*Store)(nil)

// New builds a runtime-backed store.
func New(config Config) (*Store, error) {
	baseURL := strings.TrimSpace(config.BaseURL)
	if baseURL == "" {
		return nil, store.Errorf(store.CodeInvalidRequest, "runtime base URL is required")
	}

	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, store.Errorf(
			store.CodeInvalidRequest,
			"runtime base URL %q is not a URL: %v",
			baseURL,
			err,
		)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, store.Errorf(
			store.CodeInvalidRequest,
			"runtime base URL %q must use http or https, not %q",
			baseURL,
			parsed.Scheme,
		)
	}

	options := []data.Option{data.WithHTTPClient(httpClient(config.HTTPClient))}
	if config.Token != "" {
		options = append(options, data.WithToken(config.Token))
	}

	return &Store{client: data.New(baseURL, options...)}, nil
}

func httpClient(configured *http.Client) *http.Client {
	if configured != nil {
		return configured
	}

	return &http.Client{Timeout: defaultTimeout}
}

// UpsertAsset creates or updates an asset by type and value.
func (backend *Store) UpsertAsset(
	ctx context.Context,
	upsert store.AssetUpsert,
) (store.Asset, bool, error) {
	// Validated here rather than at the far end so a client mistake reports
	// the same code whichever backend is wired in, and costs no round trip.
	if err := store.ValidateAsset(upsert); err != nil {
		return store.Asset{}, false, err
	}

	asset, err := backend.client.UpsertAsset(ctx, data.AssetUpsert{
		Type:        string(upsert.Type),
		Value:       upsert.Value,
		Source:      upsert.Source,
		Confidence:  upsert.Confidence,
		Criticality: upsert.Criticality,
		Environment: upsert.Environment,
		OwnerID:     upsert.OwnerID,
		Tags:        upsert.Tags,
		Attributes:  upsert.Attributes,
	})
	if err != nil {
		return store.Asset{}, false, mapError("upsert asset", err)
	}

	converted := assetFrom(*asset)

	return converted, wasCreated(converted.FirstSeen, converted.LastSeen), nil
}

// GetAsset returns one asset by id.
func (backend *Store) GetAsset(ctx context.Context, id string) (store.Asset, error) {
	if strings.TrimSpace(id) == "" {
		return store.Asset{}, store.Errorf(store.CodeInvalidRequest, "asset id is required")
	}

	asset, err := backend.client.GetAsset(ctx, id)
	if err != nil {
		return store.Asset{}, mapError("get asset", err)
	}

	return assetFrom(*asset), nil
}

// ListAssets returns one page of assets.
func (backend *Store) ListAssets(
	ctx context.Context,
	filter store.AssetFilter,
) (store.AssetPage, error) {
	if err := store.ValidateAssetFilter(filter); err != nil {
		return store.AssetPage{}, err
	}

	items, next, err := backend.client.ListAssets(ctx, data.AssetFilter{
		Type:        string(filter.Type),
		State:       filter.State,
		OwnerID:     filter.OwnerID,
		Criticality: filter.Criticality,
		Environment: filter.Environment,
		Tag:         filter.Tag,
		Limit:       store.NormalizeLimit(filter.Limit),
		Cursor:      filter.Cursor,
	})
	if err != nil {
		return store.AssetPage{}, mapError("list assets", err)
	}

	page := store.AssetPage{Items: make([]store.Asset, 0, len(items)), NextCursor: next}
	for _, item := range items {
		page.Items = append(page.Items, assetFrom(item))
	}

	return page, nil
}

// UpsertEdge creates or updates an edge by its triple.
//
// The v0.1.0 client does not surface the 201-versus-200 distinction for
// edges, and the Edge object carries no timestamps to infer it from, so
// created is always reported false. Nothing in SurfaceMatrix depends on it
// for edges; it is reported honestly rather than guessed.
func (backend *Store) UpsertEdge(
	ctx context.Context,
	upsert store.EdgeUpsert,
) (store.Edge, bool, error) {
	if err := store.ValidateEdge(upsert); err != nil {
		return store.Edge{}, false, err
	}

	edge, err := backend.client.UpsertEdge(ctx, data.EdgeUpsert{
		SrcAssetID: upsert.SrcAssetID,
		DstAssetID: upsert.DstAssetID,
		RelType:    upsert.RelType,
		Attributes: upsert.Attributes,
	})
	if err != nil {
		return store.Edge{}, false, mapError("upsert edge", err)
	}

	return store.Edge{
		SrcAssetID: edge.SrcAssetID,
		DstAssetID: edge.DstAssetID,
		RelType:    edge.RelType,
		Attributes: nonNilAttributes(edge.Attributes),
	}, false, nil
}

// UpsertFinding creates or updates a finding by dedup_key.
func (backend *Store) UpsertFinding(
	ctx context.Context,
	upsert store.FindingUpsert,
) (store.Finding, bool, error) {
	if err := store.ValidateFinding(upsert); err != nil {
		return store.Finding{}, false, err
	}

	finding, err := backend.client.UpsertFinding(ctx, data.FindingUpsert{
		AssetID:      upsert.AssetID,
		Kind:         upsert.Kind,
		Title:        upsert.Title,
		SourceEngine: upsert.SourceEngine,
		DedupKey:     upsert.DedupKey,
		ServiceID:    upsert.ServiceID,
		CVEID:        upsert.CVEID,
		SeverityRaw:  upsert.SeverityRaw,
		TemplateID:   upsert.TemplateID,
		Status:       string(upsert.Status),
		Score:        upsert.Score,
		Factors:      upsert.Factors,
	})
	if err != nil {
		return store.Finding{}, false, mapError("upsert finding", err)
	}

	converted := findingFrom(*finding)

	return converted, wasCreated(converted.FirstSeen, converted.LastSeen), nil
}

// GetFinding returns one finding by id.
func (backend *Store) GetFinding(ctx context.Context, id string) (store.Finding, error) {
	if strings.TrimSpace(id) == "" {
		return store.Finding{}, store.Errorf(store.CodeInvalidRequest, "finding id is required")
	}

	finding, err := backend.client.GetFinding(ctx, id)
	if err != nil {
		return store.Finding{}, mapError("get finding", err)
	}

	return findingFrom(*finding), nil
}

// ListFindings returns one page of findings, score_desc by default.
func (backend *Store) ListFindings(
	ctx context.Context,
	filter store.FindingFilter,
) (store.FindingPage, error) {
	order, err := store.ValidateFindingFilter(filter)
	if err != nil {
		return store.FindingPage{}, err
	}

	items, next, err := backend.client.ListFindings(ctx, data.FindingFilter{
		AssetID:  filter.AssetID,
		Status:   string(filter.Status),
		Kind:     filter.Kind,
		MinScore: filter.MinScore,
		Sort:     string(order),
		Limit:    store.NormalizeLimit(filter.Limit),
		Cursor:   filter.Cursor,
	})
	if err != nil {
		return store.FindingPage{}, mapError("list findings", err)
	}

	page := store.FindingPage{Items: make([]store.Finding, 0, len(items)), NextCursor: next}
	for _, item := range items {
		page.Items = append(page.Items, findingFrom(item))
	}

	return page, nil
}

// wasCreated infers the contract's 201-versus-200 answer from the record's
// own timestamps, because the v0.1.0 client returns the decoded body without
// the status code. A record created and updated in the same instant is the
// one case this cannot distinguish; it reads as created, which is what a
// first write is.
func wasCreated(firstSeen, lastSeen time.Time) bool {
	return !firstSeen.IsZero() && firstSeen.Equal(lastSeen)
}

func assetFrom(asset data.Asset) store.Asset {
	return store.Asset{
		ID:          asset.ID,
		Type:        store.AssetType(asset.Type),
		Value:       asset.Value,
		Source:      asset.Source,
		Confidence:  asset.Confidence,
		State:       asset.State,
		OwnerID:     asset.OwnerID,
		Criticality: asset.Criticality,
		Environment: asset.Environment,
		Tags:        nonNilTags(asset.Tags),
		Attributes:  nonNilAttributes(asset.Attributes),
		FirstSeen:   asset.FirstSeen,
		LastSeen:    asset.LastSeen,
	}
}

func findingFrom(finding data.Finding) store.Finding {
	return store.Finding{
		ID:           finding.ID,
		AssetID:      finding.AssetID,
		Kind:         finding.Kind,
		Title:        finding.Title,
		SourceEngine: finding.SourceEngine,
		DedupKey:     finding.DedupKey,
		ServiceID:    finding.ServiceID,
		CVEID:        finding.CVEID,
		SeverityRaw:  finding.SeverityRaw,
		TemplateID:   finding.TemplateID,
		Status:       store.FindingStatus(finding.Status),
		Score:        finding.Score,
		Factors:      nonNilAttributes(finding.Factors),
		FirstSeen:    finding.FirstSeen,
		LastSeen:     finding.LastSeen,
		TimesSeen:    finding.TimesSeen,
		Regressions:  finding.Regressions,
		Verification: verificationFrom(finding.Verification),
	}
}

// verificationFrom carries a verifier's verdict across, and drops one that
// says nothing.
//
// An explicitly unverified state is the same as no state at all, and keeping
// it would make "we have evidence" true for a finding nobody has looked at.
func verificationFrom(verification *data.Verification) *store.Verification {
	if verification == nil || verification.State == "" ||
		verification.State == data.StateUnverified {
		return nil
	}

	return &store.Verification{
		State:      verification.State,
		VerifiedBy: verification.VerifiedBy,
		ReplayID:   verification.ReplayID,
		VerifiedAt: verification.VerifiedAt,
	}
}

// mapError translates an sdk failure into the store's error vocabulary, so a
// caller handles a runtime failure exactly as it handles an in-memory one.
//
// The data-model error codes map one to one. Authentication failures have no
// data-model code — they belong to the shared transport model — so they
// surface as internal with the original code and status kept in the message,
// which is what an operator needs to fix them.
func mapError(operation string, err error) error {
	if err == nil {
		return nil
	}

	var apiError *apierr.APIError
	if errors.As(err, &apiError) {
		return &store.Error{
			Code:    codeFor(apiError.Code),
			Message: fmt.Sprintf("%s: %s", operation, apiError.Error()),
			Err:     err,
		}
	}

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &store.Error{
			Code:    store.CodeInternal,
			Message: operation + " was interrupted",
			Err:     err,
		}
	}

	return &store.Error{
		Code:    store.CodeInternal,
		Message: operation + " failed",
		Err:     err,
	}
}

func codeFor(code string) store.Code {
	switch code {
	case apierr.CodeInvalidRequest:
		return store.CodeInvalidRequest
	case apierr.CodeNotFound:
		return store.CodeNotFound
	case apierr.CodeConflict:
		return store.CodeConflict
	default:
		return store.CodeInternal
	}
}

func nonNilTags(tags []string) []string {
	if tags == nil {
		return []string{}
	}

	return tags
}

func nonNilAttributes(attributes map[string]any) map[string]any {
	if attributes == nil {
		return map[string]any{}
	}

	return attributes
}
