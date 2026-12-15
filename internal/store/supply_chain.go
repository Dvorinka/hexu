package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/hexu/internal/policy"
	"github.com/dvorinka/hexu/internal/supplychain"
)

// SupplyChainSignal is one persisted project supply-chain signal.
type SupplyChainSignal struct {
	ID          uuid.UUID       `json:"id"`
	OrgID       uuid.UUID       `json:"org_id"`
	ProjectID   uuid.UUID       `json:"project_id"`
	SignalKind  string          `json:"signal_kind"`
	PackagePURL string          `json:"package_purl"`
	PackageName string          `json:"package_name"`
	Ecosystem   string          `json:"ecosystem"`
	Severity    string          `json:"severity"`
	Title       string          `json:"title"`
	Detail      json.RawMessage `json:"detail"`
	Source      string          `json:"source"`
	ObservedAt  time.Time       `json:"observed_at"`
}

// SupplyChainSummary aggregates signal counts by kind.
type SupplyChainSummary struct {
	Total          int            `json:"total"`
	ByKind         map[string]int `json:"by_kind"`
	EOLRuntime     int            `json:"eol_runtime"`
	InstallScript  int            `json:"install_script"`
	Typosquat      int            `json:"typosquat_suspect"`
	Scorecard      int            `json:"scorecard"`
	ScorecardScore *float64       `json:"scorecard_score,omitempty"`
	LatestObserved *time.Time     `json:"latest_observed_at,omitempty"`
}

const supplyChainSignalCols = `id, org_id, project_id, signal_kind, package_purl, package_name, ecosystem, severity, title, detail, source, observed_at`

func scanSupplyChainSignal(row interface{ Scan(...any) error }) (SupplyChainSignal, error) {
	var s SupplyChainSignal
	err := row.Scan(&s.ID, &s.OrgID, &s.ProjectID, &s.SignalKind, &s.PackagePURL, &s.PackageName, &s.Ecosystem, &s.Severity, &s.Title, &s.Detail, &s.Source, &s.ObservedAt)
	if err == nil && len(s.Detail) == 0 {
		s.Detail = json.RawMessage(`{}`)
	}
	return s, err
}

// ReplaceProjectSupplyChainSignals atomically replaces a project's signal
// snapshot with the freshly evaluated set.
func (s *Store) ReplaceProjectSupplyChainSignals(ctx context.Context, orgID, projectID uuid.UUID, signals []supplychain.Signal) ([]SupplyChainSignal, SupplyChainSummary, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, SupplyChainSummary{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM project_supply_chain_signals WHERE org_id=$1 AND project_id=$2`, orgID, projectID); err != nil {
		return nil, SupplyChainSummary{}, err
	}
	rows := make([][]any, 0, len(signals))
	for _, sig := range signals {
		detail := "{}"
		if sig.Detail != nil {
			if raw, merr := json.Marshal(sig.Detail); merr == nil {
				detail = string(raw)
			}
		}
		severity := sig.Severity
		if severity == "" {
			severity = "info"
		}
		rows = append(rows, []any{orgID, projectID, sig.Kind, sig.PackagePURL, sig.PackageName, sig.Ecosystem, severity, sig.Title, detail, sig.Source})
	}
	if len(rows) > 0 {
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"project_supply_chain_signals"},
			[]string{"org_id", "project_id", "signal_kind", "package_purl", "package_name", "ecosystem", "severity", "title", "detail", "source"},
			pgx.CopyFromRows(rows)); err != nil {
			return nil, SupplyChainSummary{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, SupplyChainSummary{}, err
	}
	return s.ListProjectSupplyChainSignals(ctx, orgID, projectID)
}

// ListProjectSupplyChainSignals returns persisted signals newest first with summary counts.
func (s *Store) ListProjectSupplyChainSignals(ctx context.Context, orgID, projectID uuid.UUID) ([]SupplyChainSignal, SupplyChainSummary, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+supplyChainSignalCols+` FROM project_supply_chain_signals WHERE org_id=$1 AND project_id=$2 ORDER BY observed_at DESC, signal_kind, title`, orgID, projectID)
	if err != nil {
		return nil, SupplyChainSummary{}, err
	}
	defer rows.Close()
	out := []SupplyChainSignal{}
	summary := SupplyChainSummary{ByKind: map[string]int{}}
	for rows.Next() {
		sig, err := scanSupplyChainSignal(rows)
		if err != nil {
			return nil, SupplyChainSummary{}, err
		}
		out = append(out, sig)
		summary.Total++
		summary.ByKind[sig.SignalKind]++
		switch sig.SignalKind {
		case supplychain.KindEOLRuntime:
			summary.EOLRuntime++
		case supplychain.KindInstallScript:
			summary.InstallScript++
		case supplychain.KindTyposquat:
			summary.Typosquat++
		case supplychain.KindScorecard:
			summary.Scorecard++
			var detail struct {
				Score *float64 `json:"score"`
			}
			if len(sig.Detail) > 0 && json.Unmarshal(sig.Detail, &detail) == nil && detail.Score != nil {
				score := *detail.Score
				summary.ScorecardScore = &score
			}
		}
		if summary.LatestObserved == nil || sig.ObservedAt.After(*summary.LatestObserved) {
			t := sig.ObservedAt
			summary.LatestObserved = &t
		}
	}
	if err := rows.Err(); err != nil {
		return nil, SupplyChainSummary{}, err
	}
	return out, summary, nil
}

// SupplyChainPolicySignals converts persisted signals into policy inputs.
func (s *Store) SupplyChainPolicySignals(ctx context.Context, orgID, projectID uuid.UUID) ([]policy.SignalRef, error) {
	signals, _, err := s.ListProjectSupplyChainSignals(ctx, orgID, projectID)
	if err != nil {
		return nil, err
	}
	refs := make([]policy.SignalRef, 0, len(signals))
	for _, sig := range signals {
		ref := policy.SignalRef{
			Kind: sig.SignalKind, Title: sig.Title, PackageName: sig.PackageName,
			PURL: sig.PackagePURL, Severity: sig.Severity,
		}
		if sig.SignalKind == supplychain.KindEOLRuntime {
			var detail struct {
				EOL bool `json:"eol"`
			}
			if len(sig.Detail) > 0 {
				_ = json.Unmarshal(sig.Detail, &detail)
			}
			ref.IsEOL = detail.EOL
		}
		refs = append(refs, ref)
	}
	return refs, nil
}
