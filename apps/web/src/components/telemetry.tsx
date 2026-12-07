import { Link } from "react-router-dom";
import type { ResponseOf } from "../lib/api";
import { StatusTag, Tag } from "./ui";

type PortfolioSummary = ResponseOf<"/reports/portfolio", "get">["summary"];
type ScanRequest = ResponseOf<"/scan-requests", "get">["scan_requests"][number];
type FleetStatus = ResponseOf<"/fleet/status", "get">["fleet"];

export type EcosystemItem = {
	ecosystem: string;
	count: number;
	critical?: number;
	high?: number;
	vulnerable?: number;
};

const ECO_META: Record<string, { label: string; color: string }> = {
	golang: { label: "Go", color: "#00add8" },
	npm: { label: "npm", color: "#cb3837" },
	pypi: { label: "PyPI", color: "#3572a5" },
	cargo: { label: "Cargo", color: "#d96d27" },
	maven: { label: "Maven", color: "#8c4fd8" },
	gem: { label: "RubyGems", color: "#c23b4e" },
	composer: { label: "Composer", color: "#6874d8" },
	unknown: { label: "Other", color: "var(--sev-unknown)" },
};

export function ecosystemLabel(raw: string): string {
	const key = raw.trim().toLowerCase();
	return ECO_META[key]?.label ?? (raw || "unknown");
}

function ecosystemColor(raw: string): string {
	const key = raw.trim().toLowerCase();
	return ECO_META[key]?.color ?? "var(--text-3)";
}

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

	const size = 148;
	const center = size / 2;
	const radius = 50;
	const hexRadius = 67;
	const circumference = 2 * Math.PI * radius;

	const segments = [
		{
			key: "CRITICAL",
			label: "Critical",
			count: critical,
			color: "var(--sev-critical)",
		},
		{ key: "HIGH", label: "High", count: high, color: "var(--sev-high)" },
		{
			key: "MEDIUM",
			label: "Medium",
			count: medium,
			color: "var(--sev-medium)",
		},
		{ key: "LOW", label: "Low", count: low, color: "var(--sev-low)" },
		{
			key: "UNKNOWN",
			label: "Unknown",
			count: unknown,
			color: "var(--sev-unknown)",
		},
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

	// Outer precision hexagon frame echoing TorqueMark's open hexagonal geometry.
	const hexPoints = Array.from({ length: 6 }, (_, idx) => {
		const angle = ((idx * 60 - 90) * Math.PI) / 180;
		return `${(center + hexRadius * Math.cos(angle)).toFixed(1)},${(center + hexRadius * Math.sin(angle)).toFixed(1)}`;
	}).join(" ");

	const dialTicks = Array.from({ length: 6 }, (_, idx) => {
		const angle = ((idx * 60 - 90) * Math.PI) / 180;
		const r1 = 59;
		const r2 = 64;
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
					<polygon
						points={hexPoints}
						fill="none"
						stroke="var(--line)"
						strokeWidth={1}
						strokeDasharray="3 3"
					/>
					{dialTicks.map((t) => (
						<line
							key={t.id}
							x1={t.x1.toFixed(1)}
							y1={t.y1.toFixed(1)}
							x2={t.x2.toFixed(1)}
							y2={t.y2.toFixed(1)}
							stroke={t.id === 1 || t.id === 2 ? "var(--accent)" : "var(--line-2)"}
							strokeWidth={1.5}
							strokeLinecap="round"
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
							opacity={0.82}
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
						<Link
							to={`/vulnerabilities?severity=${s.key}`}
							className={`posture-legend-row posture-legend-link ${!unscanned && s.count === 0 ? "is-zero" : ""}`}
							key={s.key}
						>
							<span className="sev-dot" style={{ background: s.color }} aria-hidden="true" />
							<span className="posture-legend-label">{s.label}</span>
							<span className="posture-legend-val num">{unscanned ? "—" : s.count}</span>
						</Link>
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

export function LeverageMeter({
	fixable,
	total,
	assessed,
	openPRs,
	openIssues,
}: {
	fixable: number;
	total: number;
	assessed: number;
	openPRs: number;
	openIssues: number;
}) {
	const pct = total > 0 ? Math.round((fixable / total) * 100) : 0;
	return (
		<div className="leverage-box">
			<div className="leverage-head">
				<span className="instrument-kicker">Remediation leverage</span>
				<span className="leverage-stat num">
					<strong>{total > 0 ? `${pct}%` : "—"}</strong>{" "}
					<span className="muted">
						({fixable.toLocaleString()} / {total.toLocaleString()} fixable)
					</span>
				</span>
			</div>
			<div
				className="leverage-track"
				role="img"
				aria-label={
					total > 0
						? `${fixable} of ${total} findings (${pct}%) have a reported patch version`
						: "No active findings"
				}
			>
				<div className="leverage-fill" style={{ width: `${pct}%` }} />
			</div>
			<div className="leverage-meta num">
				<span>
					<strong>{assessed}</strong> OpenVEX assessed
				</span>
				<span>·</span>
				<span>
					<strong>{openPRs}</strong> PRs
				</span>
				<span>·</span>
				<span>
					<strong>{openIssues}</strong> issues
				</span>
			</div>
		</div>
	);
}

export function EcosystemSpectrum({
	items,
	active,
	onSelect,
	linkBase,
	unitLabel = "findings",
}: {
	items: EcosystemItem[];
	active?: string;
	onSelect?: (ecosystem: string) => void;
	linkBase?: string;
	unitLabel?: string;
}) {
	const clean = items.filter((item) => item.count > 0);
	const total = clean.reduce((sum, item) => sum + item.count, 0);
	if (clean.length === 0 || total === 0) {
		return <div className="note">No ecosystem distribution data yet.</div>;
	}

	return (
		<div className="eco-spectrum">
			<div className="eco-bar" role="img" aria-label={`Ecosystem breakdown by ${unitLabel}`}>
				{clean.map((item) => (
					<span
						key={item.ecosystem}
						className="eco-seg"
						title={`${ecosystemLabel(item.ecosystem)}: ${item.count.toLocaleString()} ${unitLabel}`}
						style={{
							width: `${Math.max(3, (item.count / total) * 100)}%`,
							background: ecosystemColor(item.ecosystem),
							opacity: active && active !== item.ecosystem ? 0.32 : 1,
						}}
					/>
				))}
			</div>
			<div className="eco-legend">
				{clean.map((item) => {
					const isActive = active === item.ecosystem;
					const content = (
						<>
							<span
								className="eco-dot"
								style={{ background: ecosystemColor(item.ecosystem) }}
								aria-hidden="true"
							/>
							<span>{ecosystemLabel(item.ecosystem)}</span>
							<span className="eco-count num">{item.count.toLocaleString()}</span>
							{item.vulnerable !== undefined && item.vulnerable > 0 && (
								<span className="eco-vuln num">{item.vulnerable}v</span>
							)}
						</>
					);
					if (onSelect) {
						return (
							<button
								key={item.ecosystem}
								type="button"
								className={`eco-chip ${isActive ? "is-active" : ""}`}
								aria-pressed={isActive}
								onClick={() => onSelect(isActive ? "" : item.ecosystem)}
							>
								{content}
							</button>
						);
					}
					if (linkBase) {
						return (
							<Link
								key={item.ecosystem}
								className={`eco-chip ${isActive ? "is-active" : ""}`}
								to={`${linkBase}?ecosystem=${encodeURIComponent(item.ecosystem)}`}
							>
								{content}
							</Link>
						);
					}
					return (
						<span key={item.ecosystem} className={`eco-chip ${isActive ? "is-active" : ""}`}>
							{content}
						</span>
					);
				})}
			</div>
		</div>
	);
}

export function EPSSMeter({
	score,
	percentile,
	compact = false,
}: {
	score: number | null | undefined;
	percentile?: number | null;
	compact?: boolean;
}) {
	if (score === null || score === undefined) {
		return <span className="muted text-[12px]">—</span>;
	}
	const pct = score * 100;
	// Perceptual power scale so real-world values (0.5% to 95%) remain visually distinct.
	const barWidth = Math.max(5, Math.min(100, Math.round(Math.pow(score, 0.45) * 100)));
	const tone = score >= 0.5 ? "err" : score >= 0.1 ? "warn" : "signal";
	return (
		<div className={`epss-meter ${compact ? "is-compact" : ""}`} data-tone={tone}>
			<div className="epss-top">
				<span className="epss-val num">{pct >= 1 ? pct.toFixed(1) : pct.toFixed(2)}%</span>
				{!compact && percentile !== null && percentile !== undefined && (
					<span className="muted num">p{Math.round(percentile * 100)}</span>
				)}
			</div>
			<div className="epss-track" aria-hidden="true">
				<div className="epss-fill" style={{ width: `${barWidth}%` }} />
			</div>
		</div>
	);
}

export function BlastRadiusBar({
	count,
	max,
	occurrences,
}: {
	count: number;
	max: number;
	occurrences: number;
}) {
	const denom = Math.max(1, max);
	const width = Math.max(8, Math.min(100, Math.round((count / denom) * 100)));
	return (
		<div className="blast-meter">
			<div className="blast-head num">
				<strong>
					{count} {count === 1 ? "repo" : "repos"}
				</strong>
				<span className="muted">{occurrences} refs</span>
			</div>
			<div className="blast-track" aria-hidden="true">
				<div className="blast-fill" style={{ width: `${width}%` }} />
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
		{
			key: "c",
			count: critical,
			color: "var(--sev-critical)",
			label: "Critical",
		},
		{ key: "h", count: high, color: "var(--sev-high)", label: "High" },
		{ key: "m", count: medium, color: "var(--sev-medium)", label: "Medium" },
		{ key: "l", count: low, color: "var(--sev-low)", label: "Low" },
		{
			key: "u",
			count: unknown,
			color: "var(--sev-unknown)",
			label: "Unknown",
		},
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
		const bucket: DayBucket = {
			iso,
			short,
			succeeded: 0,
			failed: 0,
			active: 0,
			total: 0,
		};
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
						<strong className="num">{windowFailed}</strong> <span className="muted">failed</span>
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
		return <div className="note">Fleet status unavailable for current session.</div>;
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
					No external scan workers registered. Built-in OSV scanner & CI CLI remain active.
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
						Fleet total: <span className="num">{totalOnline}</span> online ·{" "}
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
