// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Memory is an in-memory Store. It is the default backend and the reference
// behaviour: the runtime backend is correct when it behaves the same way,
// which is what the shared contract suite checks.
type Memory struct {
	mutex sync.RWMutex

	assets    map[string]*Asset // by id
	assetKeys map[string]string // type|value -> id
	assetSeq  []string          // ids in creation order

	edges map[string]*Edge // src|rel|dst

	findings    map[string]*Finding // by id
	findingKeys map[string]string   // dedup_key -> id
	findingSeq  []string            // ids in creation order

	now   func() time.Time
	newID func() string
}

var _ Store = (*Memory)(nil)

// MemoryConfig configures the in-memory backend. The zero value uses the wall
// clock and random UUIDs; tests inject both to keep output deterministic.
type MemoryConfig struct {
	Now   func() time.Time
	NewID func() string
}

// NewMemory returns an empty in-memory store.
func NewMemory(config MemoryConfig) *Memory {
	now := config.Now
	if now == nil {
		now = time.Now
	}
	newID := config.NewID
	if newID == nil {
		newID = newUUID
	}

	return &Memory{
		assets:      make(map[string]*Asset),
		assetKeys:   make(map[string]string),
		edges:       make(map[string]*Edge),
		findings:    make(map[string]*Finding),
		findingKeys: make(map[string]string),
		now:         now,
		newID:       newID,
	}
}

// UpsertAsset creates or updates an asset identified by type and value.
func (memory *Memory) UpsertAsset(
	ctx context.Context,
	upsert AssetUpsert,
) (Asset, bool, error) {
	if err := ctx.Err(); err != nil {
		return Asset{}, false, wrapContext(err)
	}
	if err := ValidateAsset(upsert); err != nil {
		return Asset{}, false, err
	}

	memory.mutex.Lock()
	defer memory.mutex.Unlock()

	now := memory.now()
	key := assetKey(upsert.Type, upsert.Value)
	if id, exists := memory.assetKeys[key]; exists {
		asset := memory.assets[id]
		mergeAsset(asset, upsert)
		asset.LastSeen = now

		return copyAsset(*asset), false, nil
	}

	asset := Asset{
		ID:          memory.newID(),
		Type:        upsert.Type,
		Value:       strings.TrimSpace(upsert.Value),
		Source:      upsert.Source,
		Confidence:  0.5,
		State:       AssetStateActive,
		OwnerID:     upsert.OwnerID,
		Criticality: defaultString(upsert.Criticality, "unknown"),
		Environment: defaultString(upsert.Environment, "unknown"),
		Tags:        uniqueStrings(upsert.Tags),
		Attributes:  copyAttributes(upsert.Attributes),
		FirstSeen:   now,
		LastSeen:    now,
	}
	if upsert.Confidence != nil {
		asset.Confidence = *upsert.Confidence
	}

	memory.assets[asset.ID] = &asset
	memory.assetKeys[key] = asset.ID
	memory.assetSeq = append(memory.assetSeq, asset.ID)

	return copyAsset(asset), true, nil
}

// GetAsset returns one asset by id.
func (memory *Memory) GetAsset(ctx context.Context, id string) (Asset, error) {
	if err := ctx.Err(); err != nil {
		return Asset{}, wrapContext(err)
	}

	memory.mutex.RLock()
	defer memory.mutex.RUnlock()

	asset, exists := memory.assets[id]
	if !exists {
		return Asset{}, Errorf(CodeNotFound, "asset %q does not exist", id)
	}

	return copyAsset(*asset), nil
}

// ListAssets returns a filtered, paginated page of assets in creation order.
func (memory *Memory) ListAssets(
	ctx context.Context,
	filter AssetFilter,
) (AssetPage, error) {
	if err := ctx.Err(); err != nil {
		return AssetPage{}, wrapContext(err)
	}
	if err := ValidateAssetFilter(filter); err != nil {
		return AssetPage{}, err
	}

	after, err := decodeCursor(filter.Cursor)
	if err != nil {
		return AssetPage{}, err
	}

	memory.mutex.RLock()
	defer memory.mutex.RUnlock()

	matched := make([]Asset, 0, len(memory.assetSeq))
	for _, id := range memory.assetSeq {
		asset := memory.assets[id]
		if matchesAsset(*asset, filter) {
			matched = append(matched, copyAsset(*asset))
		}
	}

	items, next := paginate(matched, after, NormalizeLimit(filter.Limit), func(asset Asset) string {
		return asset.ID
	})

	return AssetPage{Items: items, NextCursor: next}, nil
}

// UpsertEdge creates or updates an edge identified by its triple.
func (memory *Memory) UpsertEdge(ctx context.Context, upsert EdgeUpsert) (Edge, bool, error) {
	if err := ctx.Err(); err != nil {
		return Edge{}, false, wrapContext(err)
	}
	if err := ValidateEdge(upsert); err != nil {
		return Edge{}, false, err
	}

	memory.mutex.Lock()
	defer memory.mutex.Unlock()

	// The contract stores edges between assets, so an edge to an asset that
	// does not exist is a not_found rather than a silently dangling row.
	for _, id := range []string{upsert.SrcAssetID, upsert.DstAssetID} {
		if _, exists := memory.assets[id]; !exists {
			return Edge{}, false, Errorf(CodeNotFound, "asset %q does not exist", id)
		}
	}

	key := edgeKey(upsert)
	if existing, exists := memory.edges[key]; exists {
		existing.Attributes = mergeAttributes(existing.Attributes, upsert.Attributes)

		return copyEdge(*existing), false, nil
	}

	edge := Edge{
		SrcAssetID: upsert.SrcAssetID,
		DstAssetID: upsert.DstAssetID,
		RelType:    upsert.RelType,
		Attributes: copyAttributes(upsert.Attributes),
	}
	memory.edges[key] = &edge

	return copyEdge(edge), true, nil
}

// UpsertFinding creates or updates a finding identified by its dedup_key.
func (memory *Memory) UpsertFinding(
	ctx context.Context,
	upsert FindingUpsert,
) (Finding, bool, error) {
	if err := ctx.Err(); err != nil {
		return Finding{}, false, wrapContext(err)
	}
	if err := ValidateFinding(upsert); err != nil {
		return Finding{}, false, err
	}

	memory.mutex.Lock()
	defer memory.mutex.Unlock()

	if _, exists := memory.assets[upsert.AssetID]; !exists {
		return Finding{}, false, Errorf(CodeNotFound, "asset %q does not exist", upsert.AssetID)
	}

	now := memory.now()
	if id, exists := memory.findingKeys[upsert.DedupKey]; exists {
		finding := memory.findings[id]
		countObservation(finding, upsert)
		mergeFinding(finding, upsert)
		finding.LastSeen = now

		return copyFinding(*finding), false, nil
	}

	finding := Finding{
		ID:           memory.newID(),
		AssetID:      upsert.AssetID,
		Kind:         upsert.Kind,
		Title:        upsert.Title,
		SourceEngine: upsert.SourceEngine,
		DedupKey:     upsert.DedupKey,
		ServiceID:    upsert.ServiceID,
		CVEID:        upsert.CVEID,
		SeverityRaw:  upsert.SeverityRaw,
		TemplateID:   upsert.TemplateID,
		Status:       defaultStatus(upsert.Status),
		Score:        copyScore(upsert.Score),
		Factors:      copyAttributes(upsert.Factors),
		FirstSeen:    now,
		LastSeen:     now,
		TimesSeen:    intPointer(1),
		Regressions:  intPointer(0),
	}

	memory.findings[finding.ID] = &finding
	memory.findingKeys[finding.DedupKey] = finding.ID
	memory.findingSeq = append(memory.findingSeq, finding.ID)

	return copyFinding(finding), true, nil
}

// GetFinding returns one finding by id.
func (memory *Memory) GetFinding(ctx context.Context, id string) (Finding, error) {
	if err := ctx.Err(); err != nil {
		return Finding{}, wrapContext(err)
	}

	memory.mutex.RLock()
	defer memory.mutex.RUnlock()

	finding, exists := memory.findings[id]
	if !exists {
		return Finding{}, Errorf(CodeNotFound, "finding %q does not exist", id)
	}

	return copyFinding(*finding), nil
}

// ListFindings returns a filtered, sorted, paginated page of findings. The
// default sort is score_desc.
func (memory *Memory) ListFindings(
	ctx context.Context,
	filter FindingFilter,
) (FindingPage, error) {
	if err := ctx.Err(); err != nil {
		return FindingPage{}, wrapContext(err)
	}

	order, err := ValidateFindingFilter(filter)
	if err != nil {
		return FindingPage{}, err
	}

	after, err := decodeCursor(filter.Cursor)
	if err != nil {
		return FindingPage{}, err
	}

	memory.mutex.RLock()
	defer memory.mutex.RUnlock()

	matched := make([]Finding, 0, len(memory.findingSeq))
	for _, id := range memory.findingSeq {
		finding := memory.findings[id]
		if matchesFinding(*finding, filter) {
			matched = append(matched, copyFinding(*finding))
		}
	}
	sortFindings(matched, order)

	items, next := paginate(matched, after, NormalizeLimit(filter.Limit), func(finding Finding) string {
		return finding.ID
	})

	return FindingPage{Items: items, NextCursor: next}, nil
}

// sortFindings orders findings by the requested sort, breaking ties by id so
// paging never repeats or skips a record.
func sortFindings(findings []Finding, order Sort) {
	sort.SliceStable(findings, func(first, second int) bool {
		left, right := findings[first], findings[second]
		switch order {
		case SortLastSeenDesc:
			if !left.LastSeen.Equal(right.LastSeen) {
				return left.LastSeen.After(right.LastSeen)
			}
		default:
			leftScore, rightScore := scoreValue(left.Score), scoreValue(right.Score)
			if leftScore != rightScore {
				return leftScore > rightScore
			}
			if !left.LastSeen.Equal(right.LastSeen) {
				return left.LastSeen.After(right.LastSeen)
			}
		}

		return left.ID < right.ID
	})
}

// paginate applies keyset pagination: the cursor names the last item of the
// previous page, and the next page starts after it in the same ordering.
func paginate[T any](items []T, after string, limit int, identify func(T) string) ([]T, string) {
	start := 0
	if after != "" {
		for index, item := range items {
			if identify(item) == after {
				start = index + 1

				break
			}
		}
	}

	if start >= len(items) {
		return []T{}, ""
	}

	end := start + limit
	if end >= len(items) {
		return items[start:], ""
	}

	page := items[start:end]

	return page, encodeCursor(identify(page[len(page)-1]))
}

func matchesAsset(asset Asset, filter AssetFilter) bool {
	switch {
	case filter.Type != "" && asset.Type != filter.Type:
		return false
	case filter.State != "" && asset.State != filter.State:
		return false
	case filter.Criticality != "" && asset.Criticality != filter.Criticality:
		return false
	case filter.Environment != "" && asset.Environment != filter.Environment:
		return false
	case filter.OwnerID != "" && (asset.OwnerID == nil || *asset.OwnerID != filter.OwnerID):
		return false
	}

	if filter.Tag != "" {
		for _, tag := range asset.Tags {
			if tag == filter.Tag {
				return true
			}
		}

		return false
	}

	return true
}

func matchesFinding(finding Finding, filter FindingFilter) bool {
	switch {
	case filter.AssetID != "" && finding.AssetID != filter.AssetID:
		return false
	case filter.Status != "" && finding.Status != filter.Status:
		return false
	case filter.Kind != "" && finding.Kind != filter.Kind:
		return false
	case filter.MinScore != nil && scoreValue(finding.Score) < *filter.MinScore:
		return false
	}

	return true
}

// mergeAsset applies a repeat upsert: supplied fields win, absent ones keep
// what is stored, and tags and attributes accumulate.
func mergeAsset(asset *Asset, upsert AssetUpsert) {
	if upsert.Source != "" {
		asset.Source = upsert.Source
	}
	if upsert.Confidence != nil {
		asset.Confidence = *upsert.Confidence
	}
	if upsert.Criticality != "" {
		asset.Criticality = upsert.Criticality
	}
	if upsert.Environment != "" {
		asset.Environment = upsert.Environment
	}
	if upsert.OwnerID != nil {
		asset.OwnerID = upsert.OwnerID
	}
	asset.Tags = uniqueStrings(append(append([]string{}, asset.Tags...), upsert.Tags...))
	asset.Attributes = mergeAttributes(asset.Attributes, upsert.Attributes)
}

// countObservation keeps the server-owned counters of data-model v0.2.2.
//
// The server counts because a client cannot: two scanners writing the same
// exposure would each count their own view of it, and neither would know
// about the other. This backend is the server when it is the one in use, so
// it counts here too — otherwise the same rescan would report different
// history depending on which backend was configured.
//
// A regression is a return from fixed, which is the signal an operator
// actually wants: an exposure that keeps coming back is a process problem,
// not a patch problem.
func countObservation(finding *Finding, upsert FindingUpsert) {
	seen := 1
	if finding.TimesSeen != nil {
		seen = *finding.TimesSeen
	}
	finding.TimesSeen = intPointer(seen + 1)

	regressions := 0
	if finding.Regressions != nil {
		regressions = *finding.Regressions
	}
	if finding.Status == FindingStatusFixed && upsert.Status != "" &&
		upsert.Status != FindingStatusFixed {
		regressions++
	}
	finding.Regressions = intPointer(regressions)
}

func intPointer(value int) *int {
	return &value
}

func mergeFinding(finding *Finding, upsert FindingUpsert) {
	if upsert.Title != "" {
		finding.Title = upsert.Title
	}
	if upsert.Kind != "" {
		finding.Kind = upsert.Kind
	}
	if upsert.SourceEngine != "" {
		finding.SourceEngine = upsert.SourceEngine
	}
	if upsert.SeverityRaw != "" {
		finding.SeverityRaw = upsert.SeverityRaw
	}
	if upsert.TemplateID != "" {
		finding.TemplateID = upsert.TemplateID
	}
	if upsert.Status != "" {
		finding.Status = upsert.Status
	}
	if upsert.ServiceID != nil {
		finding.ServiceID = upsert.ServiceID
	}
	if upsert.CVEID != nil {
		finding.CVEID = upsert.CVEID
	}
	if upsert.Score != nil {
		finding.Score = copyScore(upsert.Score)
	}
	finding.Factors = mergeAttributes(finding.Factors, upsert.Factors)
}

func assetKey(assetType AssetType, value string) string {
	return string(assetType) + "|" + strings.ToLower(strings.TrimSpace(value))
}

func edgeKey(edge EdgeUpsert) string {
	return strings.Join([]string{edge.SrcAssetID, edge.RelType, edge.DstAssetID}, "|")
}

// cursorPayload keeps the cursor opaque to callers while staying decodable by
// the backend that issued it.
type cursorPayload struct {
	After string `json:"after"`
}

func encodeCursor(after string) string {
	encoded, err := json.Marshal(cursorPayload{After: after})
	if err != nil {
		return ""
	}

	return base64.RawURLEncoding.EncodeToString(encoded)
}

func decodeCursor(cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}

	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", Errorf(CodeInvalidRequest, "cursor is not a valid pagination cursor")
	}

	var payload cursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return "", Errorf(CodeInvalidRequest, "cursor is not a valid pagination cursor")
	}

	return payload.After, nil
}

// wrapContext reports a canceled or expired context as an internal failure,
// which is how a transport-backed store would surface it.
func wrapContext(err error) error {
	return &Error{Code: CodeInternal, Message: "store call was interrupted", Err: err}
}

func scoreValue(score *float64) float64 {
	if score == nil {
		return 0
	}

	return *score
}

func copyScore(score *float64) *float64 {
	if score == nil {
		return nil
	}
	value := *score

	return &value
}

func copyAsset(asset Asset) Asset {
	asset.Tags = copyStrings(asset.Tags)
	asset.Attributes = copyAttributes(asset.Attributes)
	asset.OwnerID = copyString(asset.OwnerID)

	return asset
}

// copyStrings returns an empty slice rather than nil, so a caller rendering
// the record never has to distinguish "no tags" from "unset".
func copyStrings(values []string) []string {
	copied := make([]string, len(values))
	copy(copied, values)

	return copied
}

func copyEdge(edge Edge) Edge {
	edge.Attributes = copyAttributes(edge.Attributes)

	return edge
}

func copyFinding(finding Finding) Finding {
	finding.Factors = copyAttributes(finding.Factors)
	finding.Score = copyScore(finding.Score)
	finding.ServiceID = copyString(finding.ServiceID)
	finding.CVEID = copyString(finding.CVEID)
	finding.TimesSeen = copyInt(finding.TimesSeen)
	finding.Regressions = copyInt(finding.Regressions)

	return finding
}

func copyInt(value *int) *int {
	if value == nil {
		return nil
	}
	copied := *value

	return &copied
}

func copyString(value *string) *string {
	if value == nil {
		return nil
	}
	copied := *value

	return &copied
}

func copyAttributes(attributes map[string]any) map[string]any {
	if attributes == nil {
		return map[string]any{}
	}

	copied := make(map[string]any, len(attributes))
	for key, value := range attributes {
		copied[key] = value
	}

	return copied
}

func mergeAttributes(existing, incoming map[string]any) map[string]any {
	merged := copyAttributes(existing)
	for key, value := range incoming {
		merged[key] = value
	}

	return merged
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		unique = append(unique, trimmed)
	}

	return unique
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}

	return value
}

func defaultStatus(status FindingStatus) FindingStatus {
	if status == "" {
		return FindingStatusOpen
	}

	return status
}

// newUUID returns a random RFC 4122 version 4 UUID using only the standard
// library, since the contract asks for UUID strings and the repository does
// not take dependencies for it.
func newUUID() string {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		// crypto/rand does not fail in practice; a panic here would be worse
		// than a degraded but unique-enough identifier.
		return fmt.Sprintf("00000000-0000-4000-8000-%012x", time.Now().UnixNano())
	}

	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80

	return fmt.Sprintf(
		"%x-%x-%x-%x-%x",
		bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16],
	)
}
