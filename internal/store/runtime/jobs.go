// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"strings"

	"github.com/MatrixSec-Labs/matrix-sdk/go/data"

	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

var _ store.JobQueue = (*Store)(nil)

// CreateScanJob adds a pending job through the sdk-owned wire contract.
func (backend *Store) CreateScanJob(
	ctx context.Context,
	create store.ScanJobCreate,
) (store.ScanJob, error) {
	job, err := backend.client.CreateScanJob(ctx, data.ScanJobCreate{
		Target:   create.Target,
		Engines:  append([]string(nil), create.Engines...),
		Schedule: create.Schedule,
		Scope:    append([]string(nil), create.Scope...),
	})
	if err != nil {
		return store.ScanJob{}, mapError("create scan job", err)
	}

	return scanJobFrom(*job), nil
}

// ListScanJobs returns one page of scan jobs.
func (backend *Store) ListScanJobs(
	ctx context.Context,
	filter store.ScanJobFilter,
) (store.ScanJobPage, error) {
	limit := filter.Limit
	if limit <= 0 || limit > store.MaxLimit {
		limit = store.MaxLimit
	}

	items, next, err := backend.client.ListScanJobs(ctx, data.ScanJobFilter{
		Status: filter.Status,
		Limit:  limit,
		Cursor: filter.Cursor,
	})
	if err != nil {
		return store.ScanJobPage{}, mapError("list scan jobs", err)
	}

	page := store.ScanJobPage{
		Items:      make([]store.ScanJob, 0, len(items)),
		NextCursor: next,
	}
	for _, job := range items {
		page.Items = append(page.Items, scanJobFrom(job))
	}

	return page, nil
}

// PatchScanJob advances a job's lifecycle, and is how a job is claimed.
func (backend *Store) PatchScanJob(
	ctx context.Context,
	id, status string,
	stats map[string]any,
) (store.ScanJob, error) {
	if strings.TrimSpace(id) == "" {
		return store.ScanJob{}, store.Errorf(store.CodeInvalidRequest, "scan job id is required")
	}

	job, err := backend.client.UpdateScanJob(ctx, id, data.ScanJobUpdate{
		Status: status,
		Stats:  stats,
	})
	if err != nil {
		return store.ScanJob{}, mapError("patch scan job", err)
	}

	return scanJobFrom(*job), nil
}

func scanJobFrom(job data.ScanJob) store.ScanJob {
	return store.ScanJob{
		ID:         job.ID,
		Target:     job.Target,
		Engines:    append([]string(nil), job.Engines...),
		Schedule:   job.Schedule,
		Scope:      append([]string(nil), job.Scope...),
		Status:     job.Status,
		Stats:      nonNilAttributes(job.Stats),
		StartedAt:  job.StartedAt,
		FinishedAt: job.FinishedAt,
		ClaimedAt:  job.ClaimedAt,
		CreatedAt:  job.CreatedAt,
	}
}
