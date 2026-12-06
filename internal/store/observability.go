package store

import "context"

// OperationalMetrics aggregates live control-plane queue, worker, scan, update,
// governance, and intelligence mirror counts across all organizations.
type OperationalMetrics struct {
	Jobs                   map[string]int
	ScanRequests           map[string]int
	ScanWorkers            map[string]int
	UpdateRequests         map[string]int
	UpdateWorkers          map[string]int
	AgentTasks             map[string]int
	AgentWorkers           map[string]int
	RemediationPlans       map[string]int
	RiskAcceptances        map[string]int
	IntelligenceSources    map[string]int
	ScanArtifacts          map[string]int
	ActiveCredentialGrants int
}

// OperationalMetrics computes grouped control-plane operational counts in one query.
func (s *Store) OperationalMetrics(ctx context.Context) (OperationalMetrics, error) {
	out := OperationalMetrics{
		Jobs:                make(map[string]int),
		ScanRequests:        make(map[string]int),
		ScanWorkers:         make(map[string]int),
		UpdateRequests:      make(map[string]int),
		UpdateWorkers:       make(map[string]int),
		AgentTasks:          make(map[string]int),
		AgentWorkers:        make(map[string]int),
		RemediationPlans:    make(map[string]int),
		RiskAcceptances:     make(map[string]int),
		IntelligenceSources: make(map[string]int),
		ScanArtifacts:       make(map[string]int),
	}

	rows, err := s.pool.Query(ctx, `
		SELECT 'jobs' AS kind, status, count(*)::int FROM jobs GROUP BY status
		UNION ALL
		SELECT 'scan_requests', status, count(*)::int FROM scan_requests GROUP BY status
		UNION ALL
		SELECT 'scan_workers', status, count(*)::int FROM scan_workers GROUP BY status
		UNION ALL
		SELECT 'update_requests', status, count(*)::int FROM update_requests GROUP BY status
		UNION ALL
		SELECT 'update_workers', status, count(*)::int FROM update_workers GROUP BY status
		UNION ALL
		SELECT 'agent_tasks', status, count(*)::int FROM agent_tasks GROUP BY status
		UNION ALL
		SELECT 'agent_workers', status, count(*)::int FROM agent_workers GROUP BY status
		UNION ALL
		SELECT 'remediation_plans', status, count(*)::int FROM remediation_plans GROUP BY status
		UNION ALL
		SELECT 'risk_acceptances', status, count(*)::int FROM risk_acceptance_requests GROUP BY status
		UNION ALL
		SELECT 'intelligence_sources', status, count(*)::int FROM intelligence_sources GROUP BY status
		UNION ALL
		SELECT 'scan_artifacts', storage, count(*)::int FROM scan_artifacts GROUP BY storage
		UNION ALL
		SELECT 'active_credential_grants', 'active', count(*)::int
		FROM credential_grants WHERE revoked_at IS NULL AND expires_at > now()`)
	if err != nil {
		return OperationalMetrics{}, err
	}
	defer rows.Close()

	for rows.Next() {
		var kind, status string
		var count int
		if scanErr := rows.Scan(&kind, &status, &count); scanErr != nil {
			return OperationalMetrics{}, scanErr
		}
		switch kind {
		case "jobs":
			out.Jobs[status] = count
		case "scan_requests":
			out.ScanRequests[status] = count
		case "scan_workers":
			out.ScanWorkers[status] = count
		case "update_requests":
			out.UpdateRequests[status] = count
		case "update_workers":
			out.UpdateWorkers[status] = count
		case "agent_tasks":
			out.AgentTasks[status] = count
		case "agent_workers":
			out.AgentWorkers[status] = count
		case "remediation_plans":
			out.RemediationPlans[status] = count
		case "risk_acceptances":
			out.RiskAcceptances[status] = count
		case "intelligence_sources":
			out.IntelligenceSources[status] = count
		case "scan_artifacts":
			out.ScanArtifacts[status] = count
		case "active_credential_grants":
			out.ActiveCredentialGrants = count
		}
	}
	return out, rows.Err()
}
