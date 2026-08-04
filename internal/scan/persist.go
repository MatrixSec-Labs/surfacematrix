// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"fmt"
	"strings"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/target"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
	"github.com/MatrixSec-Labs/surfacematrix/internal/lifecycle"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// certIdentityPrefix marks the certificate node identities the graph derives.
const certIdentityPrefix = "cert:"

// assetTypeFor maps a graph node value onto a data-model asset type.
//
// The scan produces three shapes of node: hostnames and addresses (real
// targets), service identities such as api.example.com:443/tcp, and
// certificate identities. The contract has an asset type for each, which is
// why services and certificates are stored as assets rather than invented
// entities: /v1/data v0.1.0 has no Services endpoint.
func assetTypeFor(value string) store.AssetType {
	trimmed := strings.TrimSpace(value)
	switch {
	case trimmed == "":
		return ""
	case strings.HasPrefix(trimmed, certIdentityPrefix):
		return store.AssetTypeCert
	case strings.Contains(trimmed, "/"):
		// A service identity, host:port/protocol.
		return store.AssetTypeService
	}

	parsed, err := target.ParseTarget(trimmed)
	if err != nil {
		return store.AssetTypeHost
	}

	switch parsed.Kind {
	case target.KindDomain:
		return store.AssetTypeDomain
	case target.KindSubdomain:
		return store.AssetTypeSubdomain
	case target.KindIP:
		return store.AssetTypeIP
	case target.KindASN:
		return store.AssetTypeASN
	default:
		return store.AssetTypeHost
	}
}

// statusFor maps a lifecycle state onto the contract's Finding.status enum,
// so the store itself carries the rescan history rather than a side file.
func statusFor(state lifecycle.State) store.FindingStatus {
	switch state {
	case lifecycle.StateRegression:
		return store.FindingStatusRegressed
	case lifecycle.StateFixed:
		return store.FindingStatusFixed
	default:
		return store.FindingStatusOpen
	}
}

// stateFor is the inverse of statusFor: it reads a stored status back as the
// lifecycle state a following scan compares against.
func stateFor(status store.FindingStatus) lifecycle.State {
	switch status {
	case store.FindingStatusFixed:
		return lifecycle.StateFixed
	case store.FindingStatusRegressed:
		return lifecycle.StateRegression
	default:
		return lifecycle.StateOpen
	}
}

// persist writes the scan through the store interface.
//
// Assets go first because everything else references them by id. Edges whose
// endpoints are both assets are stored; the derived exposes edge is not,
// because its target is a finding rather than an asset and the contract
// models that link as Finding.asset_id instead.
func (pipeline *Pipeline) persist(ctx context.Context, result *Result) error {
	assetIDs := make(map[string]string, len(result.Assets))

	for _, record := range result.Assets {
		id, err := pipeline.persistAsset(ctx, record.Asset.Value, record.Sources)
		if err != nil {
			return err
		}
		assetIDs[record.Asset.Value] = id
	}

	// Services and certificates are graph nodes too: they appear as edge
	// endpoints, so they need asset rows to point at.
	for _, record := range result.Services {
		identity := graph.ServiceIdentity(record.Service)
		id, err := pipeline.persistAsset(ctx, identity, record.Sources)
		if err != nil {
			return err
		}
		assetIDs[identity] = id
	}
	for _, record := range result.Relationships {
		value := record.Relationship.TargetAssetValue
		if !strings.HasPrefix(value, certIdentityPrefix) {
			continue
		}
		id, err := pipeline.persistAsset(ctx, value, record.Sources)
		if err != nil {
			return err
		}
		assetIDs[value] = id
	}

	for _, record := range result.Relationships {
		source, hasSource := assetIDs[record.Relationship.SourceAssetValue]
		destination, hasDestination := assetIDs[record.Relationship.TargetAssetValue]
		if !hasSource || !hasDestination {
			// An endpoint that is not an asset, which today means the
			// finding an exposes edge points at.
			continue
		}

		if _, _, err := pipeline.store.UpsertEdge(ctx, store.EdgeUpsert{
			SrcAssetID: source,
			DstAssetID: destination,
			RelType:    string(record.Relationship.RelType),
		}); err != nil {
			return fmt.Errorf("store edge %s: %w", record.Relationship.RelType, err)
		}
	}

	for _, scored := range result.Findings {
		if err := pipeline.persistFinding(ctx, assetIDs, scored); err != nil {
			return err
		}
	}
	// An exposure that disappeared is recorded as fixed rather than deleted,
	// so a later scan can tell a regression from something new.
	for _, entry := range result.Fixed {
		if err := pipeline.persistFixed(ctx, assetIDs, entry); err != nil {
			return err
		}
	}

	return nil
}

func (pipeline *Pipeline) persistAsset(
	ctx context.Context,
	value string,
	sources []string,
) (string, error) {
	assetType := assetTypeFor(value)
	if assetType == "" {
		return "", nil
	}

	asset, _, err := pipeline.store.UpsertAsset(ctx, store.AssetUpsert{
		Type:   assetType,
		Value:  value,
		Source: firstSource(sources),
	})
	if err != nil {
		return "", fmt.Errorf("store asset %q: %w", value, err)
	}

	return asset.ID, nil
}

func (pipeline *Pipeline) persistFinding(
	ctx context.Context,
	assetIDs map[string]string,
	scored ScannedFinding,
) error {
	assetID, known := assetIDs[scored.Record.Finding.AssetValue]
	if !known {
		return fmt.Errorf(
			"store finding %q: asset %q was not stored",
			scored.Record.DedupKey,
			scored.Record.Finding.AssetValue,
		)
	}

	upsert := store.FindingUpsert{
		AssetID:      assetID,
		Kind:         string(scored.Record.Finding.Kind),
		Title:        findingTitle(scored.Record.Finding),
		SourceEngine: findingEngine(scored.Record),
		DedupKey:     scored.Record.DedupKey,
		SeverityRaw:  scored.Record.Finding.Severity,
		TemplateID:   scored.Record.Finding.Template,
		Status:       statusFor(scored.Lifecycle.State),
		Factors:      factorAttributes(scored.Risk),
	}
	if cve := strings.TrimSpace(scored.Record.Finding.CVE); cve != "" {
		upsert.CVEID = &cve
	}
	score := scored.Risk.Score
	upsert.Score = &score

	if _, _, err := pipeline.store.UpsertFinding(ctx, upsert); err != nil {
		return fmt.Errorf("store finding %q: %w", scored.Record.DedupKey, err)
	}

	return nil
}

// persistFixed records an exposure that this scan did not find. Its asset may
// no longer be in the scan at all, so it is upserted from the remembered
// detail rather than looked up.
func (pipeline *Pipeline) persistFixed(
	ctx context.Context,
	assetIDs map[string]string,
	entry lifecycle.Entry,
) error {
	assetID, known := assetIDs[entry.Record.AssetValue]
	if !known {
		id, err := pipeline.persistAsset(ctx, entry.Record.AssetValue, nil)
		if err != nil {
			return err
		}
		if id == "" {
			return nil
		}
		assetID = id
		assetIDs[entry.Record.AssetValue] = id
	}

	score := entry.Record.Score
	upsert := store.FindingUpsert{
		AssetID:      assetID,
		Kind:         defaultText(entry.Record.Kind, string(graph.FindingKindInfo)),
		Title:        defaultText(entry.Record.Title, entry.Record.DedupKey),
		SourceEngine: SourceUnknownEngine,
		DedupKey:     entry.Record.DedupKey,
		SeverityRaw:  entry.Record.Severity,
		TemplateID:   entry.Record.Template,
		Status:       store.FindingStatusFixed,
		Score:        &score,
	}
	if cve := strings.TrimSpace(entry.Record.CVE); cve != "" {
		upsert.CVEID = &cve
	}

	if _, _, err := pipeline.store.UpsertFinding(ctx, upsert); err != nil {
		return fmt.Errorf("store fixed finding %q: %w", entry.Record.DedupKey, err)
	}

	return nil
}

// baselineFromStore reads the previous scans' state back through the store,
// which is what makes a rescan work against any backend rather than against a
// file this process happens to have.
//
// The contract carries state, first_seen and last_seen per finding, so the
// four-state diff is exact, and since data-model v0.2.2 it carries the
// counters too. Those are the server's to keep: two scanners writing the same
// exposure would each count their own view of it, and both would be wrong.
func (pipeline *Pipeline) historyFromStore(ctx context.Context) (history, error) {
	assets := make(map[string]store.Asset)
	cursor := ""
	for {
		page, err := pipeline.store.ListAssets(ctx, store.AssetFilter{
			Limit:  store.MaxLimit,
			Cursor: cursor,
		})
		if err != nil {
			return history{}, fmt.Errorf("read stored assets: %w", err)
		}
		for _, asset := range page.Items {
			assets[asset.ID] = asset
		}

		cursor = page.NextCursor
		if cursor == "" {
			break
		}
	}

	baseline := &lifecycle.Baseline{Entries: make(map[string]lifecycle.Entry)}
	verifications := make(map[string]prioritize.Verification)
	cursor = ""
	for {
		page, err := pipeline.store.ListFindings(ctx, store.FindingFilter{
			Limit:  store.MaxLimit,
			Cursor: cursor,
		})
		if err != nil {
			return history{}, fmt.Errorf("read stored findings: %w", err)
		}

		for _, finding := range page.Items {
			entry := lifecycle.Entry{
				Record: lifecycle.Record{
					DedupKey:   finding.DedupKey,
					AssetValue: assets[finding.AssetID].Value,
					Kind:       finding.Kind,
					Title:      finding.Title,
					Severity:   finding.SeverityRaw,
					Template:   finding.TemplateID,
					// v0.1.0 has no port on a Finding: the port belongs to the
					// Service entity, which /v1/data does not expose yet. A
					// history-only exposure therefore loses its port.
					Port:  0,
					Tier:  tierFromFactors(finding.Factors),
					Score: scoreOf(finding),
				},
				State:       stateFor(finding.Status),
				FirstSeen:   finding.FirstSeen,
				LastSeen:    finding.LastSeen,
				TimesSeen:   counterOf(finding.TimesSeen, 1),
				Regressions: counterOf(finding.Regressions, 0),
			}
			if finding.CVEID != nil {
				entry.Record.CVE = *finding.CVEID
			}
			if entry.State == lifecycle.StateFixed {
				entry.FixedAt = finding.LastSeen
			}
			if finding.LastSeen.After(baseline.ScannedAt) {
				baseline.ScannedAt = finding.LastSeen
			}

			baseline.Entries[finding.DedupKey] = entry
			if verification, ok := verificationFrom(finding.Verification); ok {
				verifications[finding.DedupKey] = verification
			}
		}

		cursor = page.NextCursor
		if cursor == "" {
			break
		}
	}

	if len(baseline.Entries) == 0 {
		// An empty store is a first scan, not a scan where everything
		// vanished.
		return history{}, nil
	}

	return history{baseline: baseline, verifications: verifications}, nil
}

// counterOf reads a server-kept counter, falling back for a backend that
// predates data-model v0.2.2.
//
// The fallback for times_seen is 1 rather than 0: this exposure is in the
// store because a scan saw it, so "never seen" would be the one answer that
// is certainly wrong.
func counterOf(value *int, fallback int) int {
	if value == nil {
		return fallback
	}

	return *value
}

// verificationFrom converts a stored verdict for the ranking engine, dropping
// one that carries no evidence.
//
// A verdict with no replay handle is refused rather than trusted: it claims
// somebody verified this and offers no way to check, and this is the input
// that overrides KEV. The same rule the AI layer applies to a model verdict
// applies here, for the same reason.
func verificationFrom(verification *store.Verification) (prioritize.Verification, bool) {
	if verification == nil {
		return prioritize.Verification{}, false
	}

	switch verification.State {
	case store.VerificationExploitable, store.VerificationNotExploitable:
	default:
		return prioritize.Verification{}, false
	}

	if strings.TrimSpace(verification.ReplayID) == "" ||
		strings.TrimSpace(verification.VerifiedBy) == "" {
		return prioritize.Verification{}, false
	}

	return prioritize.Verification{
		State:      verification.State,
		VerifiedBy: verification.VerifiedBy,
		ReplayID:   verification.ReplayID,
		VerifiedAt: verification.VerifiedAt,
	}, true
}

// SeedStore writes a baseline document into a store, which is how an
// in-memory backend is given the history a persistent backend would already
// hold. It is the bridge that keeps `--baseline previous.json` working while
// the pipeline itself only ever reads the store.
func SeedStore(ctx context.Context, backend store.Store, baseline *lifecycle.Baseline) error {
	if baseline == nil {
		return nil
	}

	for _, entry := range baseline.Entries {
		assetType := assetTypeFor(entry.Record.AssetValue)
		if assetType == "" {
			continue
		}

		asset, _, err := backend.UpsertAsset(ctx, store.AssetUpsert{
			Type:  assetType,
			Value: entry.Record.AssetValue,
		})
		if err != nil {
			return fmt.Errorf("seed asset %q: %w", entry.Record.AssetValue, err)
		}

		score := entry.Record.Score
		upsert := store.FindingUpsert{
			AssetID:      asset.ID,
			Kind:         defaultText(entry.Record.Kind, string(graph.FindingKindInfo)),
			Title:        defaultText(entry.Record.Title, entry.Record.DedupKey),
			SourceEngine: SourceUnknownEngine,
			DedupKey:     entry.Record.DedupKey,
			SeverityRaw:  entry.Record.Severity,
			TemplateID:   entry.Record.Template,
			Status:       statusFor(entry.State),
			Score:        &score,
		}
		if cve := strings.TrimSpace(entry.Record.CVE); cve != "" {
			upsert.CVEID = &cve
		}

		if _, _, err := backend.UpsertFinding(ctx, upsert); err != nil {
			return fmt.Errorf("seed finding %q: %w", entry.Record.DedupKey, err)
		}
	}

	return nil
}

// factorAttributes flattens the ranking factors for the contract's factors
// field, which exists so a stored score stays explainable.
func factorAttributes(risk prioritize.RiskScore) map[string]any {
	factors := make(map[string]any, len(risk.Factors)+2)
	factors["tier"] = risk.Tier.String()
	factors["reachable"] = risk.Reachable
	for _, factor := range risk.Factors {
		factors[factor.Name] = factor.Value
	}

	return factors
}

func findingTitle(finding graph.Finding) string {
	return defaultText(finding.Title, defaultText(finding.Template, string(finding.Kind)))
}

func findingEngine(record graph.FindingRecord) string {
	if engine := strings.TrimSpace(record.Finding.SourceEngine); engine != "" {
		return engine
	}

	return firstSource(record.Sources)
}

func firstSource(sources []string) string {
	for _, source := range sources {
		if trimmed := strings.TrimSpace(source); trimmed != "" {
			return trimmed
		}
	}

	return SourceUnknownEngine
}

func defaultText(value, fallback string) string {
	if trimmed := strings.TrimSpace(value); trimmed != "" {
		return trimmed
	}

	return fallback
}

// tierFromFactors reads the ranking tier back out of the contract's factors
// field, which is where the tier was written as part of the score's
// explanation rather than as a field the contract lacks.
func tierFromFactors(factors map[string]any) string {
	tier, _ := factors["tier"].(string)

	return tier
}

func scoreOf(finding store.Finding) float64 {
	if finding.Score == nil {
		return 0
	}

	return *finding.Score
}
