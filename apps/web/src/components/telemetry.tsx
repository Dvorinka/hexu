import { Link } from "react-router-dom";
import type { ResponseOf } from "../lib/api";
import { StatusTag, Tag } from "./ui";

type PortfolioSummary = ResponseOf<"/reports/portfolio", "get">["summary"];
type ScanRequest = ResponseOf<"/scan-requests", "get">["scan_requests"][number];
type FleetStatus = ResponseOf<"/fleet/status", "get">["fleet"];

export function PostureRing({ summary }: { summary?: PortfolioSummary }) {
	const critical = summary?.critical_findings ?? 0;
	const high = summary?.high_findings ?? 0;
	const medium = summary?.medium_findings ?? 0;
	const low = summary?.low_findings ?? 0;
	const unknown = summary?.unknown_findings ?? 0;
	const total = summary?.total_findings ?? 0;
	const scanned = summary?.scanned_projects ?? 0;
	const activeProjects = summary?.active_projects ?? 0;
	const unscanned = scanned === 0;

	const size = 132;
	const center = size / 2;
	const radius = 48;
	const circumference = 2 * Math.PI * radius;

	const segments = [
		{ key: "critical", label: "Critical", count: critical, color: "var(--sev-critical)" },
		{ key: "high", label: "High", count: high, color: "var(--sev-high)" },
		{ key: "medium", label: "Medium", count: medium, color: "var(--sev-medium)" },
		{ key: "low", label: "Low", count: low, color: "var(--sev-low)" },
		{ key: "unknown", label: "Unknown", count: unknown, color: "var(--sev-unknown)" },
	];

	let runningOffset = 0;
	const arcs =
		!unscanned && total > 0
			? segments
					.filter((s) => s.count > 0)
					.map((s) => {
						const len = (s.count / total) * circumference;
						const dashOffset = -runningOffset;
						runningOffset += len;
						return { ...s, len, dashOffset };
					})
			: [];

	const dialTicks = Array.from({ length: 12 }, (_, idx) => {
		const angle = (idx * 30 * Math.PI) / 180;
		const r1 = 58;
		const r2 = 62;
		return {
			id: idx,
			x1: center + r1 * Math.cos(angle),
			y1: center + r1 * Math.sin(angle),
			x2: center + r2 * Math.cos(angle),
			y2: center + r2 * Math.sin(angle),
		};
	});

	return (
		<div className="posture-layout">
			<div className="posture-ring">
				<svg
					width={size}
					height={size}
					viewBox={`0 0 ${size} ${size}`}
					role="img"
					aria-label={
						unscanned
							? "Portfolio posture unscanned"
							: `${total} findings across ${scanned} scanned repositories`
					}
				>
					{dialTicks.map((t) => (
						<line
							key={t.id}
							x1={t.x1.toFixed(1)}
							y1={t.y1.toFixed(1)}
							x2={t.x2.toFixed(1)}
							y2={t.y2.toFixed(1)}
							stroke="var(--line-2)"
							strokeWidth={1.25}
						/>
					))}
					<circle
						cx={center}
						cy={center}
						r={radius}
						fill="none"
						stroke="var(--surface-3)"
						strokeWidth={10}
						strokeDasharray={unscanned ? "4 4" : undefined}
					/>
					{!unscanned && total === 0 && (
						<circle
							cx={center}
							cy={center}
							r={radius}
							fill="none"
							stroke="var(--ok)"
							strokeWidth={10}
							opacity={0.78}
						/>
					)}
					{arcs.map((arc) => (
						<circle
							key={arc.key}
							cx={center}
							cy={center}
							r={radius}
							fill="none"
							stroke={arc.color}
							strokeWidth={10}
							strokeLinecap="butt"
							strokeDasharray={`${arc.len.toFixed(2)} ${circumference.toFixed(2)}`}
							strokeDashoffset={arc.dashOffset.toFixed(2)}
							transform={`rotate(-90 ${center} ${center})`}
						/>
					))}
				</svg>
				<div className="posture-center">
					<span className="posture-value num">{unscanned ? "—" : total}</span>
					<span className="posture-caption">
						{unscanned ? "unscanned" : total === 0 ? "clean" : "findings"}
					</span>
				</div>
			</div>

			<div className="posture-meta">
				<div className="posture-legend">
					{segments.map((s) => (
						<div
							className={`posture-legend-row ${!unscanned && s.count === 0 ? "is-zero" : ""}`}
							key={s.key}
						>
							<span className="sev-dot" style={{ background: s.color }} aria-hidden="true" />
							<span className="posture-legend-label">{s.label}</span>
							<span className="posture-legend-val num">{unscanned ? "—" : s.count}</span>
						</div>
					))}
				</div>
				<div className="posture-pills">
					<span className="posture-pill">
						<span className="muted">Scanned</span>{" "}
						<strong className="num">
							{scanned}/{activeProjects}
						</strong>
					</span>
					<span className="posture-pill">
						<span className="muted">SBOM</span>{" "}
						<strong className="num">{summary?.sbom_covered_projects ?? 0}</strong>
					</span>
					<span className="posture-pill">
						<span className="muted">VEX</span>{" "}
						<strong className="num">{summary?.assessed_findings ?? 0}</strong>
					</span>
					<span
						className={`posture-pill ${(summary?.kev_exploited_findings ?? 0) > 0 ? "is-alert" : ""}`}
					>
						<span>KEV</span> <strong className="num">{summary?.kev_exploited_findings ?? 0}</strong>
					</span>
				</div>
			</div>
		</div>
	);
}

export function RiskSpectrumBar({
	critical,
	high,
	medium,
	low,
	unknown = 0,
	scanned = true,
	compact = false,
}: {
	critical: number;
	high: number;
	medium: number;
	low: number;
	unknown?: number;
	scanned?: boolean;
	compact?: boolean;
}) {
	if (!scanned) {
		return (
			<div className={`spectrum-wrap ${compact ? "is-compact" : ""}`}>
				<div className="spectrum-bar is-unscanned" title="No succeeded scan yet">
					<span className="spectrum-track" />
				</div>
				<span className="spectrum-note mono">unscanned</span>
			</div>
		);
	}
	const total = critical + high + medium + low + unknown;
	if (total === 0) {
		return (
			<div className={`spectrum-wrap ${compact ? "is-compact" : ""}`}>
				<div className="spectrum-bar is-clean" title="Scanned with 0 findings">
					<span className="spectrum-clean-fill" />
				</div>
				<span className="spectrum-note mono">0 clean</span>
			</div>
		);
	}
	const parts = [
		{ key: "c", count: critical, color: "var(--sev-critical)", label: "Critical" },
		{ key: "h", count: high, color: "var(--sev-high)", label: "High" },
		{ key: "m", count: medium, color: "var(--sev-medium)", label: "Medium" },
		{ key: "l", count: low, color: "var(--sev-low)", label: "Low" },
		{ key: "u", count: unknown, color: "var(--sev-unknown)", label: "Unknown" },
	].filter((p) => p.count > 0);
	const title = `Critical: ${critical} · High: ${high} · Medium: ${medium} · Low: ${low}${unknown > 0 ? ` · Unknown: ${unknown}` : ""}`;

	return (
		<div
			className={`spectrum-wrap ${compact ? "is-compact" : ""}`}
			title={title}
			aria-label={title}
		>
			<div className="spectrum-bar">
				{parts.map((p) => (
					<span
						key={p.key}
						className="spectrum-seg"
						style={{
							width: `${Math.max(4, (p.count / total) * 100)}%`,
							background: p.color,
						}}
					/>
				))}
			</div>
			<span className="spectrum-note num">
				{total}
				{critical > 0 ? ` (${critical}C)` : ""}
			</span>
		</div>
	);
}

interface DayBucket {
	iso: string;
	short: string;
	succeeded: number;
	failed: number;
	active: number;
	total: number;
}

export function ActivityMosaic({ scans }: { scans: ScanRequest[] }) {
	const today = new Date();
	const buckets: DayBucket[] = [];
	const byISO = new Map<string, DayBucket>();

	for (let offset = 13; offset >= 0; offset--) {
		const dt = new Date(
			Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() - offset),
		);
		const iso = dt.toISOString().slice(0, 10);
		const short = `${String(dt.getUTCMonth() + 1).padStart(2, "0")}/${String(dt.getUTCDate()).padStart(2, "0")}`;
		const bucket: DayBucket = { iso, short, succeeded: 0, failed: 0, active: 0, total: 0 };
		buckets.push(bucket);
		byISO.set(iso, bucket);
	}

	const typeCounts = new Map<string, number>();
	let windowTotal = 0;
	let windowSucceeded = 0;
	let windowFailed = 0;
	let windowActive = 0;

	for (const s of scans) {
		const dayKey = (s.created_at || "").slice(0, 10);
		const bucket = byISO.get(dayKey);
		if (!bucket) continue;
		windowTotal++;
		bucket.total++;
		if (s.status === "succeeded") {
			bucket.succeeded++;
			windowSucceeded++;
		} else if (s.status === "failed" || s.status === "cancelled") {
			bucket.failed++;
			windowFailed++;
		} else {
			bucket.active++;
			windowActive++;
		}
		typeCounts.set(s.scan_type, (typeCounts.get(s.scan_type) ?? 0) + 1);
	}

	const maxDay = Math.max(1, ...buckets.map((b) => b.total));
	const scanTypeLabels: [string, string][] = [
		["dependency-vulnerabilities", "deps"],
		["sbom-analysis", "sbom"],
		["secret-detection", "secrets"],
		["misconfiguration-detection", "misconfig"],
	];

	return (
		<div className="mosaic">
			<div className="mosaic-summary">
				<span className="mosaic-kpi">
					<strong className="num">{windowTotal}</strong> <span className="muted">14d runs</span>
				</span>
				<span className="mosaic-kpi">
					<span className="sev-dot" style={{ background: "var(--ok)" }} aria-hidden="true" />
					<strong className="num">{windowSucceeded}</strong> <span className="muted">ok</span>
				</span>
				{windowFailed > 0 && (
					<span className="mosaic-kpi">
						<span className="sev-dot" style={{ background: "var(--err)" }} aria-hidden="true" />
						<strong className="num">{windowFailed}</strong>{" "}
						<span className="muted">failed/cancelled</span>
					</span>
				)}
				{windowActive > 0 && (
					<span className="mosaic-kpi">
						<span className="sev-dot" style={{ background: "var(--live)" }} aria-hidden="true" />
						<strong className="num">{windowActive}</strong> <span className="muted">active</span>
					</span>
				)}
			</div>

			<div className="mosaic-grid" role="img" aria-label="14-day UTC scan activity histogram">
				{buckets.map((b, idx) => {
					const hPct = b.total > 0 ? Math.max(14, Math.round((b.total / maxDay) * 100)) : 0;
					const okPct = b.total > 0 ? (b.succeeded / b.total) * 100 : 0;
					const actPct = b.total > 0 ? (b.active / b.total) * 100 : 0;
					const errPct = b.total > 0 ? (b.failed / b.total) * 100 : 0;
					const summaryTitle = `${b.iso} (UTC): ${b.total} scans (${b.succeeded} succeeded, ${b.active} active, ${b.failed} failed/cancelled)`;
					return (
						<div className="mosaic-col" key={b.iso} title={summaryTitle}>
							<div className="mosaic-track">
								{b.total > 0 ? (
									<div className="mosaic-bar" style={{ height: `${hPct}%` }}>
										{errPct > 0 && (
											<span className="mosaic-seg-err" style={{ height: `${errPct}%` }} />
										)}
										{actPct > 0 && (
											<span className="mosaic-seg-live" style={{ height: `${actPct}%` }} />
										)}
										{okPct > 0 && (
											<span className="mosaic-seg-ok" style={{ height: `${okPct}%` }} />
										)}
									</div>
								) : (
									<span className="mosaic-empty-tick" aria-hidden="true" />
								)}
							</div>
							<span className="mosaic-axis num">
								{idx === 0 || idx === 6 || idx === 13 ? b.short : ""}
							</span>
						</div>
					);
				})}
			</div>

			<div className="mosaic-foot">
				{windowTotal === 0 ? (
					<span className="note">No scans executed in the last 14 days.</span>
				) : (
					<div className="flex flex-wrap gap-1.5">
						{scanTypeLabels.map(([key, label]) => {
							const count = typeCounts.get(key) ?? 0;
							if (count === 0) return null;
							return (
								<Tag key={key} tone="outline">
									{label}: <span className="num">{count}</span>
								</Tag>
							);
						})}
					</div>
				)}
				<Link className="link text-[12.5px]" to="/scans">
					Scan history
				</Link>
			</div>
		</div>
	);
}

export function FleetCapacityMeter({ fleet }: { fleet?: FleetStatus }) {
	if (!fleet) {
		return <div className="note">Fleet status unavailable cleanly for current session.</div>;
	}
	const pools = fleet.pools ?? [];
	const totalOnline = pools.reduce((acc, p) => acc + p.workers_online, 0);
	const totalCapacity = pools.reduce((acc, p) => acc + p.total_capacity, 0);
	const totalActive = pools.reduce((acc, p) => acc + p.active_runs, 0);
	const totalQueued = pools.reduce((acc, p) => acc + p.queued_scans, 0);

	return (
		<div className="fleet-compact">
			<div className="fleet-compact-head">
				<div className="flex flex-wrap items-center gap-2">
					<StatusTag
						status={fleet.instance.is_scheduler_leader ? "succeeded" : "online"}
						label={fleet.instance.is_scheduler_leader ? "scheduler leader" : "standby replica"}
					/>
					<span className="mono text-[12px] text-(--text-2)">
						{fleet.instance.instance_id}
						{fleet.instance.region ? ` · ${fleet.instance.region}` : ""}
					</span>
				</div>
				<Link className="link text-[12.5px]" to="/jobs">
					Manage fleet
				</Link>
			</div>

			{pools.length === 0 ? (
				<div className="note">
					No external scan workers registered yet. Connect workers or run standalone/connected CI
					via <code>hexu ci scan</code>.
				</div>
			) : (
				<div className="fleet-pools">
					{pools.map((pool) => {
						const pct =
							pool.total_capacity > 0
								? Math.min(100, Math.round((pool.active_runs / pool.total_capacity) * 100))
								: 0;
						return (
							<div className="fleet-pool-row" key={pool.pool}>
								<div className="fleet-pool-meta">
									<span className="mono font-medium">{pool.pool}</span>
									<span className="muted text-[12px]">
										{pool.regions.join(", ") || "global"} ·{" "}
										<span className="num">
											{pool.workers_online}/{pool.workers_total}
										</span>{" "}
										online
										{pool.workers_draining > 0 ? ` · ${pool.workers_draining} draining` : ""}
									</span>
								</div>
								<div className="fleet-meter-group">
									<div
										className="fleet-meter"
										title={`${pool.active_runs}/${pool.total_capacity} active slots, ${pool.queued_scans} queued`}
									>
										<div className="fleet-meter-fill" style={{ width: `${pct}%` }} />
									</div>
									<span className="mono text-[12px] num">
										{pool.active_runs}/{pool.total_capacity}
										{pool.queued_scans > 0 ? ` (+${pool.queued_scans}q)` : ""}
									</span>
								</div>
							</div>
						);
					})}
					<div className="note">
						Fleet total: <span className="num">{totalOnline}</span> online workers ·{" "}
						<span className="num">
							{totalActive}/{totalCapacity}
						</span>{" "}
						active slots · <span className="num">{totalQueued}</span> queued
					</div>
				</div>
			)}
		</div>
	);
}
