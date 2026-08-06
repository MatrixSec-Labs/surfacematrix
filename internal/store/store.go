// SPDX-License-Identifier: Apache-2.0

// Package store is the persistence boundary for the unified exposure graph.
//
// The interface mirrors the data-model HTTP contract v0.1.0 (`/v1/data`)
// exactly: assets upsert by type+value, edges by their triple, findings by
// dedup_key, findings list sorted score_desc by default, and pagination by
// limit plus an opaque cursor. Mirroring the contract rather than inventing a
// convenient shape is the point — it keeps the in-memory backend and the
// runtime backend behaviourally identical, so swapping them is invisible
// upstream.
//
// The contract is the ceiling as well as the floor: v0.1.0 has no edge
// listing, no batch write and no graph traversal, so neither does this
// interface. Those are reserved for v0.2.
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

// Pagination limits from the contract: default 50, maximum 200.
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

// AssetType is the contract's Asset.type enum.
type AssetType string

const (
	AssetTypeDomain        AssetType = "domain"
	AssetTypeSubdomain     AssetType = "subdomain"
	AssetTypeIP            AssetType = "ip"
	AssetTypeASN           AssetType = "asn"
	AssetTypeCert          AssetType = "cert"
	AssetTypeHost          AssetType = "host"
	AssetTypeService       AssetType = "service"
	AssetTypeWebApp        AssetType = "webapp"
	AssetTypeAPI           AssetType = "api"
	AssetTypeCloudResource AssetType = "cloud_resource"
	AssetTypeSaaS          AssetType = "saas"
)

// IsValid reports whether the asset type is part of the contract enum.
func (assetType AssetType) IsValid() bool {
	switch assetType {
	case AssetTypeDomain,
		AssetTypeSubdomain,
		AssetTypeIP,
		AssetTypeASN,
		AssetTypeCert,
		AssetTypeHost,
		AssetTypeService,
		AssetTypeWebApp,
		AssetTypeAPI,
		AssetTypeCloudResource,
		AssetTypeSaaS:
		return true
	default:
		return false
	}
}

// FindingStatus is the contract's Finding.status enum.
type FindingStatus string

const (
	FindingStatusOpen          FindingStatus = "open"
	FindingStatusTriaged       FindingStatus = "triaged"
	FindingStatusFalsePositive FindingStatus = "false_positive"
	FindingStatusAccepted      FindingStatus = "accepted"
	FindingStatusFixed         FindingStatus = "fixed"
	FindingStatusRegressed     FindingStatus = "regressed"
)

// IsValid reports whether the status is part of the contract enum.
func (status FindingStatus) IsValid() bool {
	switch status {
	case FindingStatusOpen,
		FindingStatusTriaged,
		FindingStatusFalsePositive,
		FindingStatusAccepted,
		FindingStatusFixed,
		FindingStatusRegressed:
		return true
	default:
		return false
	}
}

// AssetState values. v0.1 only ever writes active assets.
const AssetStateActive = "active"

// Sort orders accepted by ListFindings. The default is deliberately
// score_desc: ranking by exploitability rather than by CVSS count is the
// product's whole argument.
type Sort string

const (
	SortScoreDesc    Sort = "score_desc"
	SortLastSeenDesc Sort = "last_seen_desc"
)

// IsValid reports whether the sort order is supported by v0.1.0.
func (sort Sort) IsValid() bool {
	return sort == SortScoreDesc || sort == SortLastSeenDesc
}

// AssetUpsert is the request body of POST /v1/data/assets.
type AssetUpsert struct {
	Type        AssetType
	Value       string
	Source      string
	Confidence  *float64
	Criticality string
	Environment string
	OwnerID     *string
	Tags        []string
	Attributes  map[string]any
}

// Asset is the contract's Asset response object.
type Asset struct {
	ID          string
	Type        AssetType
	Value       string
	Source      string
	Confidence  float64
	State       string
	OwnerID     *string
	Criticality string
	Environment string
	Tags        []string
	Attributes  map[string]any
	FirstSeen   time.Time
	LastSeen    time.Time
}

// EdgeUpsert is the request body of POST /v1/data/edges.
type EdgeUpsert struct {
	SrcAssetID string
	DstAssetID string
	RelType    string
	Attributes map[string]any
}

// Edge is the contract's Edge response object.
type Edge struct {
	SrcAssetID string
	DstAssetID string
	RelType    string
	Attributes map[string]any
}

// FindingUpsert is the request body of POST /v1/data/findings.
type FindingUpsert struct {
	AssetID      string
	Kind         string
	Title        string
	SourceEngine string
	DedupKey     string
	ServiceID    *string
	CVEID        *string
	SeverityRaw  string
	TemplateID   string
	Status       FindingStatus
	Score        *float64
	Factors      map[string]any
}

// Verification states, from data-model v0.3. Verification is orthogonal to
// the lifecycle status: an open exposure can also be verified exploitable.
const (
	// VerificationUnverified is the default: nobody has tried.
	VerificationUnverified = "unverified"
	// VerificationExploitable means a verifier reproduced the exposure.
	VerificationExploitable = "verified_exploitable"
	// VerificationNotExploitable means a verifier tried and could not.
	VerificationNotExploitable = "verified_not_exploitable"
)

// Verification is evidence from a verifier that an exposure is or is not
// exploitable in this environment.
//
// It carries no exploit, no credential and no evidence in the clear: ReplayID
// points at the verifier's own audited record, which is what makes the claim
// checkable without this repository holding anything dangerous.
type Verification struct {
	State      string
	VerifiedBy string
	ReplayID   string
	VerifiedAt time.Time
}

// Finding is the contract's Finding response object.
type Finding struct {
	ID           string
	AssetID      string
	Kind         string
	Title        string
	SourceEngine string
	DedupKey     string
	ServiceID    *string
	CVEID        *string
	SeverityRaw  string
	TemplateID   string
	Status       FindingStatus
	Score        *float64
	Factors      map[string]any
	FirstSeen    time.Time
	LastSeen     time.Time
	// TimesSeen and Regressions are counted by the server, not by a client
	// (data-model v0.2.2). Two scanners writing the same exposure would
	// otherwise each count their own view of it and both would be wrong.
	//
	// Nil means the backend predates v0.2.2 and keeps no count.
	TimesSeen   *int
	Regressions *int
	// Verification is nil when the backend predates data-model v0.3 or when
	// nothing has verified this exposure, which are the same thing to a
	// consumer: no evidence either way.
	Verification *Verification
}

// AssetFilter is the query of GET /v1/data/assets.
type AssetFilter struct {
	Type        AssetType
	State       string
	OwnerID     string
	Criticality string
	Environment string
	Tag         string
	Limit       int
	Cursor      string
}

// FindingFilter is the query of GET /v1/data/findings.
type FindingFilter struct {
	AssetID  string
	Status   FindingStatus
	Kind     string
	MinScore *float64
	Sort     Sort
	Limit    int
	Cursor   string
}

// AssetPage is a page of assets plus the cursor for the next one. An empty
// NextCursor means the last page.
type AssetPage struct {
	Items      []Asset
	NextCursor string
}

// FindingPage is a page of findings plus the cursor for the next one.
type FindingPage struct {
	Items      []Finding
	NextCursor string
}

// Store is the persistence contract. Implementations must be safe for
// concurrent use.
//
// Upserts report whether the record was created, mirroring the contract's
// 201-versus-200 distinction, so a caller can tell a new exposure from a
// returning one without a second round trip.
type Store interface {
	UpsertAsset(ctx context.Context, asset AssetUpsert) (Asset, bool, error)
	GetAsset(ctx context.Context, id string) (Asset, error)
	ListAssets(ctx context.Context, filter AssetFilter) (AssetPage, error)

	UpsertEdge(ctx context.Context, edge EdgeUpsert) (Edge, bool, error)

	UpsertFinding(ctx context.Context, finding FindingUpsert) (Finding, bool, error)
	GetFinding(ctx context.Context, id string) (Finding, error)
	ListFindings(ctx context.Context, filter FindingFilter) (FindingPage, error)
}

// Code is the contract's error code. It maps onto HTTP status in the runtime
// backend: invalid_request/400, not_found/404, conflict/409, internal/500.
type Code string

const (
	CodeInvalidRequest Code = "invalid_request"
	CodeNotFound       Code = "not_found"
	CodeConflict       Code = "conflict"
	CodeInternal       Code = "internal"
)

// Error is a store failure carrying the contract error code, so both backends
// fail in the same vocabulary.
type Error struct {
	Code    Code
	Message string
	Err     error
}

// Error implements error.
func (storeError *Error) Error() string {
	if storeError.Err != nil {
		return fmt.Sprintf("%s: %s: %v", storeError.Code, storeError.Message, storeError.Err)
	}

	return fmt.Sprintf("%s: %s", storeError.Code, storeError.Message)
}

// Unwrap exposes the underlying cause.
func (storeError *Error) Unwrap() error {
	return storeError.Err
}

// Errorf builds a store error with the given code.
func Errorf(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// CodeOf returns the contract error code carried by err, or an empty code if
// err is not a store error.
func CodeOf(err error) Code {
	var storeError *Error
	if errors.As(err, &storeError) {
		return storeError.Code
	}

	return ""
}

// IsNotFound reports whether err is a contract not_found.
func IsNotFound(err error) bool {
	return CodeOf(err) == CodeNotFound
}

// IsInvalidRequest reports whether err is a contract invalid_request.
func IsInvalidRequest(err error) bool {
	return CodeOf(err) == CodeInvalidRequest
}

// ValidateAssetFilter checks a list query before it reaches a backend.
func ValidateAssetFilter(filter AssetFilter) error {
	if filter.Type != "" && !filter.Type.IsValid() {
		return Errorf(
			CodeInvalidRequest,
			"asset type %q is not a data-model asset type",
			filter.Type,
		)
	}

	return nil
}

// ValidateFindingFilter checks a list query and resolves the default sort.
func ValidateFindingFilter(filter FindingFilter) (Sort, error) {
	order := filter.Sort
	if order == "" {
		order = SortScoreDesc
	}
	if !order.IsValid() {
		return "", Errorf(
			CodeInvalidRequest,
			"sort %q is not supported (data-model v0.1.0 supports %q and %q)",
			filter.Sort,
			SortScoreDesc,
			SortLastSeenDesc,
		)
	}
	if filter.Status != "" && !filter.Status.IsValid() {
		return "", Errorf(
			CodeInvalidRequest,
			"finding status %q is not a data-model finding status",
			filter.Status,
		)
	}

	return order, nil
}

// NormalizeLimit applies the contract's default and maximum.
func NormalizeLimit(limit int) int {
	if limit <= 0 {
		return DefaultLimit
	}
	if limit > MaxLimit {
		return MaxLimit
	}

	return limit
}

// ValidateAsset checks the required fields of an asset upsert.
//
// Validation is exported so every backend rejects the same inputs with the
// same code. A backend that let its transport decide would report a client
// mistake as whatever the server happened to say, and the two backends would
// drift the moment one of them was offline.
func ValidateAsset(asset AssetUpsert) error {
	if !asset.Type.IsValid() {
		return Errorf(CodeInvalidRequest, "asset type %q is not a data-model asset type", asset.Type)
	}
	if strings.TrimSpace(asset.Value) == "" {
		return Errorf(CodeInvalidRequest, "asset value is required")
	}

	return nil
}

// ValidateFinding checks the required fields of a finding upsert.
func ValidateFinding(finding FindingUpsert) error {
	switch {
	case strings.TrimSpace(finding.AssetID) == "":
		return Errorf(CodeInvalidRequest, "finding asset_id is required")
	case strings.TrimSpace(finding.Kind) == "":
		return Errorf(CodeInvalidRequest, "finding kind is required")
	case strings.TrimSpace(finding.Title) == "":
		return Errorf(CodeInvalidRequest, "finding title is required")
	case strings.TrimSpace(finding.SourceEngine) == "":
		return Errorf(CodeInvalidRequest, "finding source_engine is required")
	case strings.TrimSpace(finding.DedupKey) == "":
		return Errorf(CodeInvalidRequest, "finding dedup_key is required")
	}

	if finding.Status != "" && !finding.Status.IsValid() {
		return Errorf(
			CodeInvalidRequest,
			"finding status %q is not a data-model finding status",
			finding.Status,
		)
	}

	return nil
}

// ValidateEdge checks the required fields of an edge upsert.
func ValidateEdge(edge EdgeUpsert) error {
	switch {
	case strings.TrimSpace(edge.SrcAssetID) == "":
		return Errorf(CodeInvalidRequest, "edge src_asset_id is required")
	case strings.TrimSpace(edge.DstAssetID) == "":
		return Errorf(CodeInvalidRequest, "edge dst_asset_id is required")
	case strings.TrimSpace(edge.RelType) == "":
		return Errorf(CodeInvalidRequest, "edge rel_type is required")
	}

	// The contract's rel_type enum is the same set the graph validates, so
	// there is one source of truth for it rather than two that can drift.
	if !graph.RelType(edge.RelType).IsValid() {
		return Errorf(
			CodeInvalidRequest,
			"edge rel_type %q is not a data-model relationship type",
			edge.RelType,
		)
	}

	return nil
}

// Scan job statuses, from data-model v0.2.
const (
	// ScanJobPending is a job nobody has taken yet.
	ScanJobPending = "pending"
	// ScanJobRunning is a job somebody is working on.
	ScanJobRunning = "running"
	// ScanJobCompleted is a job that finished.
	ScanJobCompleted = "completed"
	// ScanJobFailed is a job that did not.
	ScanJobFailed = "failed"
)

// ScanJob is a scan somebody asked for, waiting to be run.
type ScanJob struct {
	ID       string
	Target   string
	Engines  []string
	Schedule *string
	// Scope is the job's own authorisation boundary, in surfacematrix scope
	// syntax.
	Scope      []string
	Status     string
	Stats      map[string]any
	StartedAt  *time.Time
	FinishedAt *time.Time
	// ClaimedAt is the runtime's lease timestamp; serve carries it without
	// using it so this mirror does not invent a different job.
	ClaimedAt *time.Time
	CreatedAt time.Time
}

// ScanJobCreate is the queue-owned part of a new scan. The runtime assigns
// its identity, timestamps and initial pending status.
type ScanJobCreate struct {
	Target   string
	Engines  []string
	Schedule *string
	Scope    []string
}

// ScanJobFilter selects jobs to list.
type ScanJobFilter struct {
	Status string
	Limit  int
	Cursor string
}

// ScanJobPage is one page of jobs.
type ScanJobPage struct {
	Items      []ScanJob
	NextCursor string
}

// JobQueue is the work a server-mode scanner takes from a runtime.
//
// Separate from Store because it is a different relationship: a store is
// where a scan puts what it found, and a queue is where it learns what to
// look at. A deployment can have the first without the second — the command
// line is exactly that — and nothing about running standalone should require
// implementing a queue.
type JobQueue interface {
	// CreateScanJob adds a pending job to the queue.
	CreateScanJob(ctx context.Context, create ScanJobCreate) (ScanJob, error)
	// ListScanJobs returns jobs matching a filter.
	ListScanJobs(ctx context.Context, filter ScanJobFilter) (ScanJobPage, error)
	// PatchScanJob advances a job's lifecycle.
	//
	// This is also how a job is claimed: the contract's transition table
	// allows pending to running exactly once, so two workers racing for the
	// same job produce one winner and one CodeConflict. That is a claim
	// without a claim endpoint, and it is atomic where it matters because
	// the runtime takes the row lock before checking the transition.
	PatchScanJob(ctx context.Context, id, status string, stats map[string]any) (ScanJob, error)
}
