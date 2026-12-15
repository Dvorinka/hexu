package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ControlPlaneLease coordinates singleton leadership (such as scheduled pollers
// and lease-expiry reconciliation) across HA control-plane replicas.
type ControlPlaneLease struct {
	LeaseName      string    `json:"lease_name"`
	HolderID       string    `json:"holder_id"`
	Region         string    `json:"region"`
	LeaseExpiresAt time.Time `json:"lease_expires_at"`
	AcquiredAt     time.Time `json:"acquired_at"`
	RenewedAt      time.Time `json:"renewed_at"`
}

const controlPlaneLeaseCols = `lease_name, holder_id, region, lease_expires_at, acquired_at, renewed_at`

func scanControlPlaneLease(row interface{ Scan(...any) error }) (ControlPlaneLease, error) {
	var l ControlPlaneLease
	err := row.Scan(&l.LeaseName, &l.HolderID, &l.Region, &l.LeaseExpiresAt, &l.AcquiredAt, &l.RenewedAt)
	return l, err
}

// AcquireControlPlaneLease attempts to acquire or renew a named PostgreSQL lease.
// It returns (lease, true, nil) when holderID owns the lease, or (currentHolder, false, nil)
// when another active control-plane replica holds an unexpired lease.
func (s *Store) AcquireControlPlaneLease(ctx context.Context, leaseName, holderID, region string, ttl time.Duration) (ControlPlaneLease, bool, error) {
	leaseName = strings.TrimSpace(leaseName)
	holderID = strings.TrimSpace(holderID)
	if leaseName == "" || holderID == "" {
		return ControlPlaneLease{}, false, fmt.Errorf("lease name and holder id are required")
	}
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	ttlMS := ttl.Milliseconds()
	if ttlMS < 1000 {
		ttlMS = 1000
	}
	lease, err := scanControlPlaneLease(s.pool.QueryRow(ctx, `
		INSERT INTO control_plane_leases (lease_name, holder_id, region, lease_expires_at, acquired_at, renewed_at)
		VALUES ($1, $2, $3, now() + ($4 * interval '1 millisecond'), now(), now())
		ON CONFLICT (lease_name) DO UPDATE SET
			holder_id = EXCLUDED.holder_id,
			region = EXCLUDED.region,
			lease_expires_at = EXCLUDED.lease_expires_at,
			acquired_at = CASE WHEN control_plane_leases.holder_id = EXCLUDED.holder_id THEN control_plane_leases.acquired_at ELSE now() END,
			renewed_at = now()
		WHERE control_plane_leases.holder_id = EXCLUDED.holder_id OR control_plane_leases.lease_expires_at <= now()
		RETURNING `+controlPlaneLeaseCols,
		leaseName, holderID, strings.TrimSpace(region), ttlMS))
	if err == nil {
		return lease, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return ControlPlaneLease{}, false, err
	}
	current, lookupErr := s.ControlPlaneLeaseByName(ctx, leaseName)
	if errors.Is(lookupErr, ErrNotFound) {
		return ControlPlaneLease{}, false, nil
	}
	if lookupErr != nil {
		return ControlPlaneLease{}, false, lookupErr
	}
	return current, current.HolderID == holderID, nil
}

// ReleaseControlPlaneLease voluntarily releases a held lease during graceful shutdown.
func (s *Store) ReleaseControlPlaneLease(ctx context.Context, leaseName, holderID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM control_plane_leases WHERE lease_name=$1 AND holder_id=$2`, leaseName, holderID)
	return err
}

// ControlPlaneLeaseByName fetches the current lease row for observability and status reporting.
func (s *Store) ControlPlaneLeaseByName(ctx context.Context, leaseName string) (ControlPlaneLease, error) {
	l, err := scanControlPlaneLease(s.pool.QueryRow(ctx, `SELECT `+controlPlaneLeaseCols+` FROM control_plane_leases WHERE lease_name=$1`, leaseName))
	if errors.Is(err, pgx.ErrNoRows) {
		return ControlPlaneLease{}, ErrNotFound
	}
	return l, err
}

// ReconcileStaleWorkers transitions stale 'online' workers to 'offline' across
// scan, update, and agent fleets without modifying 'draining' or 'disabled' rows.
func (s *Store) ReconcileStaleWorkers(ctx context.Context, staleAfter time.Duration) (int64, error) {
	if staleAfter <= 0 {
		staleAfter = 90 * time.Second
	}
	cutoff := time.Now().UTC().Add(-staleAfter)
	var total int64
	for _, table := range []string{"scan_workers", "update_workers", "agent_workers"} {
		tag, err := s.pool.Exec(ctx,
			`UPDATE `+table+` SET status='offline', updated_at=now() WHERE status='online' AND (last_seen_at IS NULL OR last_seen_at < $1)`,
			cutoff,
		)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
	}
	return total, nil
}

// WorkerPoolSummary reports capacity, active load, and queued demand for one scan pool.
type WorkerPoolSummary struct {
	Pool            string   `json:"pool"`
	Regions         []string `json:"regions"`
	WorkersTotal    int      `json:"workers_total"`
	WorkersOnline   int      `json:"workers_online"`
	WorkersDraining int      `json:"workers_draining"`
	WorkersOffline  int      `json:"workers_offline"`
	WorkersDisabled int      `json:"workers_disabled"`
	TotalCapacity   int      `json:"total_capacity"`
	ActiveRuns      int      `json:"active_runs"`
	QueuedScans     int      `json:"queued_scans"`
}

// FleetScanWorker adds live active-slot counts to ScanWorker for operator inspection.
type FleetScanWorker struct {
	ScanWorker
	ActiveRuns int `json:"active_runs"`
}

// FleetStatus summarizes pool capacity/demand and scan workers for one organization.
func (s *Store) FleetStatus(ctx context.Context, orgID uuid.UUID) ([]WorkerPoolSummary, []FleetScanWorker, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT w.id, w.org_id, w.name, w.status, w.token_hash, w.token_prefix,
			w.capabilities, w.pool, w.region, w.max_concurrency, w.trust_tier,
			w.last_seen_at, w.registered_by, w.created_at, w.updated_at,
			COALESCE(a.active_runs, 0)::int
		FROM scan_workers w
		LEFT JOIN (
			SELECT worker_id, count(*)::int AS active_runs
			FROM scan_runs
			WHERE status = 'running'
			GROUP BY worker_id
		) a ON a.worker_id = w.id
		WHERE w.org_id = $1
		ORDER BY w.pool ASC, w.name ASC`, orgID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	workers := []FleetScanWorker{}
	type poolAcc struct {
		summary WorkerPoolSummary
		regions map[string]bool
	}
	poolsMap := map[string]*poolAcc{}
	ensurePool := func(name string) *poolAcc {
		if acc, ok := poolsMap[name]; ok {
			return acc
		}
		acc := &poolAcc{
			summary: WorkerPoolSummary{Pool: name, Regions: []string{}},
			regions: map[string]bool{},
		}
		poolsMap[name] = acc
		return acc
	}

	for rows.Next() {
		var item FleetScanWorker
		if err := rows.Scan(
			&item.ID, &item.OrgID, &item.Name, &item.Status, &item.TokenHash, &item.TokenPrefix,
			&item.Capabilities, &item.Pool, &item.Region, &item.MaxConcurrency, &item.TrustTier,
			&item.LastSeenAt, &item.RegisteredBy, &item.CreatedAt, &item.UpdatedAt, &item.ActiveRuns,
		); err != nil {
			return nil, nil, err
		}
		workers = append(workers, item)
		acc := ensurePool(item.Pool)
		acc.summary.WorkersTotal++
		acc.summary.ActiveRuns += item.ActiveRuns
		if item.Region != "" {
			acc.regions[item.Region] = true
		}
		switch item.Status {
		case "online":
			acc.summary.WorkersOnline++
			acc.summary.TotalCapacity += item.MaxConcurrency
		case "draining":
			acc.summary.WorkersDraining++
		case "offline":
			acc.summary.WorkersOffline++
		case "disabled":
			acc.summary.WorkersDisabled++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	qRows, err := s.pool.Query(ctx, `
		SELECT worker_pool, count(*)::int
		FROM scan_requests
		WHERE org_id=$1 AND status='queued'
		GROUP BY worker_pool`, orgID)
	if err != nil {
		return nil, nil, err
	}
	defer qRows.Close()
	for qRows.Next() {
		var poolName string
		var queued int
		if err := qRows.Scan(&poolName, &queued); err != nil {
			return nil, nil, err
		}
		acc := ensurePool(poolName)
		acc.summary.QueuedScans = queued
	}
	if err := qRows.Err(); err != nil {
		return nil, nil, err
	}

	pools := make([]WorkerPoolSummary, 0, len(poolsMap))
	// (extended fleet counts are available via FleetWorkerCounts)
	for _, acc := range poolsMap {
		for reg := range acc.regions {
			acc.summary.Regions = append(acc.summary.Regions, reg)
		}
		sort.Strings(acc.summary.Regions)
		pools = append(pools, acc.summary)
	}
	sort.Slice(pools, func(i, j int) bool {
		if pools[i].Pool == "default" && pools[j].Pool != "default" {
			return true
		}
		if pools[j].Pool == "default" && pools[i].Pool != "default" {
			return false
		}
		return pools[i].Pool < pools[j].Pool
	})
	return pools, workers, nil
}

// FleetWorkerCounts summarizes update and agent worker fleets for /fleet/status.
type FleetWorkerCounts struct {
	UpdateWorkers  []UpdateWorker `json:"update_workers"`
	AgentWorkers   []AgentWorker  `json:"agent_workers"`
	UpdateByStatus map[string]int `json:"update_by_status"`
	AgentByStatus  map[string]int `json:"agent_by_status"`
	UpdateTotal    int            `json:"update_total"`
	AgentTotal     int            `json:"agent_total"`
	UpdateOnline   int            `json:"update_online"`
	AgentOnline    int            `json:"agent_online"`
}

func (s *Store) FleetWorkerCounts(ctx context.Context, orgID uuid.UUID) (FleetWorkerCounts, error) {
	out := FleetWorkerCounts{UpdateWorkers: []UpdateWorker{}, AgentWorkers: []AgentWorker{}, UpdateByStatus: map[string]int{}, AgentByStatus: map[string]int{}}
	uw, err := s.UpdateWorkers(ctx, orgID)
	if err != nil {
		return out, err
	}
	aw, err := s.AgentWorkers(ctx, orgID)
	if err != nil {
		return out, err
	}
	out.UpdateWorkers = uw
	out.AgentWorkers = aw
	out.UpdateTotal = len(uw)
	out.AgentTotal = len(aw)
	for _, w := range uw {
		out.UpdateByStatus[w.Status]++
		if w.Status == "online" {
			out.UpdateOnline++
		}
	}
	for _, w := range aw {
		out.AgentByStatus[w.Status]++
		if w.Status == "online" {
			out.AgentOnline++
		}
	}
	return out, nil
}
