import { useState } from "react";
import { Link } from "react-router-dom";
import type { ResponseOf } from "../lib/api";

type Fleet = ResponseOf<"/fleet/status", "get">["fleet"];
type ScanCadenceScan = { status: string; created_at?: string | null; updated_at?: string | null };

export type EcosystemItem = {
	ecosystem: string;
	count: number;
	critical?: number;
	high?: number;
	vulnerable?: number;
};

const ECO_META: Record<string, { label: string; color: string }> = {
	golang: { label: "Go", color: "#00add8" },
	npm: { label: "npm", color: "#e11d48" },
	pypi: { label: "PyPI", color: "#3b82f6" },
	cargo: { label: "Cargo", color: "#ea580c" },
	maven: { label: "Maven", color: "#8b5cf6" },
	gem: { label: "RubyGems", color: "#be123c" },
	composer: { label: "Composer", color: "#6366f1" },
	unknown: { label: "Other", color: "var(--sev-unknown)" },
	githubactions: { label: "GitHub Actions", color: "#71717a" },
	nuget: { label: ".NET / NuGet", color: "#4f46e5" },
	pub: { label: "Dart / Pub", color: "#0891b2" },
	terraform: { label: "Terraform", color: "#7c3aed" },
	docker: { label: "Docker", color: "#0284c7" },
	helm: { label: "Helm", color: "#0f766e" },
	oci: { label: "OCI", color: "#b45309" },
};

export function ecosystemLabel(raw: string): string {
	const key = raw.trim().toLowerCase();
	return ECO_META[key]?.label ?? (raw || "unknown");
}

export function ecosystemColor(raw: string): string {
	const key = raw.trim().toLowerCase();
	return ECO_META[key]?.color ?? "var(--text-3)";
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
	const [hovered, setHovered] = useState<string | null>(null);
	const clean = items.filter((item) => item.count > 0);
	const total = clean.reduce((sum, item) => sum + item.count, 0);
	if (clean.length === 0 || total === 0) {
		return <div className="note">No ecosystem distribution data yet.</div>;
	}
	const focusItem =
		clean.find((i) => i.ecosystem === hovered) ?? clean.find((i) => i.ecosystem === active);

	return (
		<div className="eco-spectrum">
			<div className="eco-readout" aria-live="polite">
				{focusItem ? (
					<>
						<strong>{ecosystemLabel(focusItem.ecosystem)}</strong>
						<span className="num">
							{focusItem.count.toLocaleString()} {unitLabel}
						</span>
						<span className="num">{((focusItem.count / total) * 100).toFixed(1)}%</span>
						{focusItem.vulnerable !== undefined && (
							<span className="num">{focusItem.vulnerable.toLocaleString()} vulnerable</span>
						)}
						{(focusItem.critical ?? 0) > 0 && (
							<span className="num">{(focusItem.critical ?? 0).toLocaleString()} critical</span>
						)}
					</>
				) : (
					<span className="muted">Hover or focus a segment for the exact breakdown.</span>
				)}
			</div>
			<div className="eco-bar" role="group" aria-label={`Ecosystem breakdown by ${unitLabel}`}>
				{clean.map((item) => {
					const seg = (
						<span
							className="eco-seg block h-full"
							style={{
								width: "100%",
								background: ecosystemColor(item.ecosystem),
								opacity: active && active !== item.ecosystem ? 0.28 : 1,
							}}
						/>
					);
					const common = {
						onMouseEnter: () => setHovered(item.ecosystem),
						onMouseLeave: () => setHovered(null),
						onFocus: () => setHovered(item.ecosystem),
						onBlur: () => setHovered(null),
						"aria-label": `${ecosystemLabel(item.ecosystem)}: ${item.count.toLocaleString()} ${unitLabel}, ${((item.count / total) * 100).toFixed(1)}%${item.vulnerable !== undefined ? `, ${item.vulnerable} vulnerable` : ""}`,
					} as const;
					const style = { width: `${Math.max(3, (item.count / total) * 100)}%` } as const;
					if (linkBase) {
						return (
							<Link
								key={item.ecosystem}
								to={`${linkBase}?ecosystem=${encodeURIComponent(item.ecosystem)}`}
								className="eco-seg-btn block h-full"
								style={style}
								{...common}
							>
								{seg}
							</Link>
						);
					}
					return (
						<button
							key={item.ecosystem}
							type="button"
							className="eco-seg-btn block h-full"
							style={style}
							onClick={() => onSelect?.(active === item.ecosystem ? "" : item.ecosystem)}
							{...common}
						>
							{seg}
						</button>
					);
				})}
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
								onMouseEnter={() => setHovered(item.ecosystem)}
								onMouseLeave={() => setHovered(null)}
								onFocus={() => setHovered(item.ecosystem)}
								onBlur={() => setHovered(null)}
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
								onMouseEnter={() => setHovered(item.ecosystem)}
								onMouseLeave={() => setHovered(null)}
								onFocus={() => setHovered(item.ecosystem)}
								onBlur={() => setHovered(null)}
							>
								{content}
							</Link>
						);
					}
					return (
						<span
							key={item.ecosystem}
							className={`eco-chip ${isActive ? "is-active" : ""}`}
							tabIndex={0}
							onMouseEnter={() => setHovered(item.ecosystem)}
							onMouseLeave={() => setHovered(null)}
							onFocus={() => setHovered(item.ecosystem)}
							onBlur={() => setHovered(null)}
						>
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
					<span className="spectrum-clean-fill" style={{ opacity: 0 }} />
				</div>
				<span className="spectrum-note muted">unscanned</span>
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
				<span className="spectrum-note muted">Clean</span>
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

function workerStatusCounts(workers: { status: string }[]) {
	return {
		online: workers.filter((w) => w.status === "online").length,
		draining: workers.filter((w) => w.status === "draining").length,
		offline: workers.filter((w) => w.status === "offline").length,
		disabled: workers.filter((w) => w.status === "disabled").length,
	};
}

export function FleetCapacityMeter({ fleet }: { fleet: Fleet }) {
	const [hoveredPool, setHoveredPool] = useState<string | null>(null);
	const scanWorkers = fleet.scan_workers ?? fleet.workers ?? [];
	const updateWorkers = fleet.update_workers ?? [];
	const agentWorkers = fleet.agent_workers ?? [];
	const pools = fleet.pools ?? [];
	const scanCounts = workerStatusCounts(scanWorkers);
	const updateCounts = workerStatusCounts(updateWorkers);
	const agentCounts = workerStatusCounts(agentWorkers);
	const wc = (fleet.worker_counts ?? {}) as Record<string, unknown>;
	const num = (v: unknown) => (typeof v === "number" ? v : undefined);
	const rows = [
		{
			key: "scan",
			label: "Scan workers",
			total: scanWorkers.length,
			counts: scanCounts,
			extra: num(wc.scan),
		},
		{
			key: "update",
			label: "Update workers",
			total: updateWorkers.length,
			counts: updateCounts,
			extra: num(wc.update),
		},
		{
			key: "agent",
			label: "Agent workers",
			total: agentWorkers.length,
			counts: agentCounts,
			extra: num(wc.agent),
		},
	];
	const focusedPool = pools.find((p) => p.pool === hoveredPool);
	return (
		<div className="fleet-meter">
			<div className="figures" role="group" aria-label="Fleet worker totals">
				{rows.map((r) => (
					<div className="figure" key={r.key}>
						<span>{r.label}</span>
						<strong>{r.total}</strong>
						<div className="cell-sub">
							{r.counts.online} online · {r.counts.draining} draining · {r.counts.offline} offline
							{r.counts.disabled > 0 ? ` · ${r.counts.disabled} disabled` : ""}
						</div>
					</div>
				))}
			</div>
			{pools.length === 0 ? (
				<p className="note">No worker pools reported yet.</p>
			) : (
				<>
					<div className="fleet-pools">
						{pools.map((p) => {
							const pct =
								p.total_capacity > 0 ? Math.round((p.active_runs / p.total_capacity) * 100) : 0;
							const tone = pct >= 90 ? "is-err" : pct >= 70 ? "is-warn" : "";
							return (
								<button
									key={p.pool}
									type="button"
									className="fleet-pool"
									onMouseEnter={() => setHoveredPool(p.pool)}
									onMouseLeave={() => setHoveredPool(null)}
									onFocus={() => setHoveredPool(p.pool)}
									onBlur={() => setHoveredPool(null)}
									aria-label={`${p.pool}: ${pct}% utilized, ${p.active_runs} active of ${p.total_capacity} slots, ${p.queued_scans} queued`}
								>
									<span className="fleet-pool-head">
										<code>{p.pool}</code>
										<span className="num">
											{p.active_runs}/{p.total_capacity} slots · {pct}% · {p.queued_scans} queued
										</span>
									</span>
									<span className="fleet-track" aria-hidden="true">
										<span
											className={`fleet-fill ${tone}`}
											style={{ width: `${Math.min(100, pct)}%` }}
										/>
									</span>
									<span className="fleet-detail">
										{p.workers_online}/{p.workers_total} workers online
										{p.workers_draining > 0 ? ` · ${p.workers_draining} draining` : ""}
										{p.workers_offline > 0 ? ` · ${p.workers_offline} offline` : ""}
										{p.regions.length > 0 ? ` · ${p.regions.join(", ")}` : ""}
									</span>
								</button>
							);
						})}
					</div>
					<div className="fleet-detail" aria-live="polite">
						{focusedPool
							? `${focusedPool.pool}: ${focusedPool.workers_online} online, ${focusedPool.workers_draining} draining, ${focusedPool.workers_offline} offline, ${focusedPool.workers_disabled} disabled — ${focusedPool.active_runs} active runs against ${focusedPool.total_capacity} slots, ${focusedPool.queued_scans} queued scans.`
							: "Hover or focus a pool for exact utilization."}
					</div>
				</>
			)}
		</div>
	);
}

export function ScanCadenceChart({ scans }: { scans: ScanCadenceScan[] }) {
	const [hovered, setHovered] = useState<number | null>(null);
	const days: { key: string; label: string; succeeded: number; failed: number; running: number }[] =
		[];
	const now = new Date();
	for (let offset = 13; offset >= 0; offset--) {
		const d = new Date(now);
		d.setDate(now.getDate() - offset);
		const key = d.toISOString().slice(0, 10);
		days.push({
			key,
			label: d.toLocaleDateString(undefined, { month: "short", day: "numeric" }),
			succeeded: 0,
			failed: 0,
			running: 0,
		});
	}
	const byKey = new Map(days.map((d, i) => [d.key, i]));
	for (const s of scans) {
		const raw = s.created_at || s.updated_at;
		if (!raw) continue;
		const key = raw.slice(0, 10);
		const idx = byKey.get(key);
		if (idx === undefined) continue;
		const day = days[idx]!;
		if (s.status === "succeeded") day.succeeded++;
		else if (s.status === "failed") day.failed++;
		else if (["queued", "running", "cancelling"].includes(s.status)) day.running++;
	}
	const max = Math.max(1, ...days.map((d) => d.succeeded + d.failed + d.running));
	const total = days.reduce((sum, d) => sum + d.succeeded + d.failed + d.running, 0);
	const W = 560;
	const H = 150;
	const padB = 22;
	const chartH = H - padB - 6;
	const bw = W / days.length;
	const focus = hovered !== null ? days[hovered] : null;
	if (total === 0) return <div className="note">No scan activity in the last 14 days.</div>;
	return (
		<div className="cadence-wrap">
			<div className="cadence-readout" aria-live="polite">
				{focus ? (
					<>
						<strong>{focus.label}</strong> ·{" "}
						<span className="num">
							{focus.succeeded} succeeded · {focus.failed} failed · {focus.running} running
						</span>
					</>
				) : (
					<span className="muted">
						Hover or focus a day for succeeded / failed / running counts.
					</span>
				)}
			</div>
			<svg
				className="cadence-svg"
				viewBox={`0 0 ${W} ${H}`}
				role="group"
				aria-label="Last 14 days scan cadence"
			>
				{days.map((d, i) => {
					const x = i * bw + bw * 0.18;
					const w = bw * 0.64;
					const hS = (d.succeeded / max) * chartH;
					const hF = (d.failed / max) * chartH;
					const hR = (d.running / max) * chartH;
					let y = H - padB;
					const rects: React.ReactNode[] = [];
					const push = (h: number, fill: string, k: string) => {
						if (h <= 0) return;
						y -= h;
						rects.push(
							<rect key={k} x={x} y={y} width={w} height={Math.max(1, h - 1)} rx={2} fill={fill} />,
						);
					};
					push(hS, "var(--ok)", "s");
					push(hF, "var(--err)", "f");
					push(hR, "var(--live)", "r");
					return (
						<g
							key={d.key}
							className="cadence-bar"
							tabIndex={0}
							role="button"
							aria-label={`${d.label}: ${d.succeeded} succeeded, ${d.failed} failed, ${d.running} running`}
							onMouseEnter={() => setHovered(i)}
							onMouseLeave={() => setHovered(null)}
							onFocus={() => setHovered(i)}
							onBlur={() => setHovered(null)}
						>
							<rect x={i * bw} y={0} width={bw} height={H - padB} fill="transparent" />
							{rects}
							<text x={x + w / 2} y={H - 6} textAnchor="middle" fontSize="9" fill="var(--text-3)">
								{d.label.split(" ")[1] ?? d.label}
							</text>
						</g>
					);
				})}
			</svg>
			<div className="eco-legend" aria-hidden="true">
				<span className="eco-chip">
					<span className="eco-dot" style={{ background: "var(--ok)" }} />
					Succeeded
				</span>
				<span className="eco-chip">
					<span className="eco-dot" style={{ background: "var(--err)" }} />
					Failed
				</span>
				<span className="eco-chip">
					<span className="eco-dot" style={{ background: "var(--live)" }} />
					Running
				</span>
			</div>
		</div>
	);
}

export type PostureSnapshotPoint = {
	snapshot_date: string;
	total_findings: number;
	critical: number;
	high: number;
	medium: number;
	low: number;
	kev_count: number;
	reachable_count: number;
};

const TREND_SERIES = [
	{ key: "critical", label: "Critical", color: "var(--sev-critical)" },
	{ key: "high", label: "High", color: "var(--sev-high)" },
	{ key: "medium", label: "Medium", color: "var(--sev-medium)" },
	{ key: "low", label: "Low", color: "var(--sev-low)" },
	{ key: "kev_count", label: "KEV", color: "#7c2d12" },
	{ key: "reachable_count", label: "Reachable", color: "var(--text-2)" },
] as const;

export function PostureTrendChart({ snapshots }: { snapshots: PostureSnapshotPoint[] }) {
	const [hovered, setHovered] = useState<number | null>(null);
	if (snapshots.length === 0) {
		return (
			<div className="note">
				No posture snapshots yet — snapshots are captured daily from latest scans.
			</div>
		);
	}
	const W = 560;
	const H = 150;
	const padB = 22;
	const padX = 8;
	const chartH = H - padB - 8;
	const max = Math.max(1, ...snapshots.flatMap((s) => TREND_SERIES.map((series) => s[series.key])));
	const x = (i: number) =>
		snapshots.length === 1 ? W / 2 : padX + (i / (snapshots.length - 1)) * (W - padX * 2);
	const y = (v: number) => H - padB - (v / max) * chartH;
	const focusIdx = hovered ?? snapshots.length - 1;
	const focus = snapshots[focusIdx]!;
	const first = snapshots[0]!;
	const delta = (v: number) => (v >= 0 ? `+${v}` : `${v}`);
	const line = (key: (typeof TREND_SERIES)[number]["key"]) =>
		snapshots
			.map((s, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(s[key]).toFixed(1)}`)
			.join(" ");
	return (
		<div className="cadence-wrap">
			<div className="cadence-readout" aria-live="polite">
				<strong>{focus.snapshot_date}</strong> ·{" "}
				<span className="num">
					{focus.total_findings} findings · {focus.critical}C · {focus.high}H · {focus.medium}M ·{" "}
					{focus.low}L · {focus.kev_count} KEV · {focus.reachable_count} reachable
				</span>
				{snapshots.length > 1 && (
					<span className="muted num">
						{" "}
						(Δ since {first.snapshot_date}: findings{" "}
						{delta(focus.total_findings - first.total_findings)}, critical{" "}
						{delta(focus.critical - first.critical)}, KEV {delta(focus.kev_count - first.kev_count)}
						)
					</span>
				)}
			</div>
			<svg
				className="cadence-svg"
				viewBox={`0 0 ${W} ${H}`}
				role="group"
				aria-label="Historical posture trends by severity, KEV and reachable findings"
			>
				{TREND_SERIES.map((series) => (
					<path
						key={series.key}
						d={line(series.key)}
						fill="none"
						stroke={series.color}
						strokeWidth={series.key === "kev_count" ? 2 : 1.6}
						strokeLinejoin="round"
						strokeLinecap="round"
					/>
				))}
				{snapshots.map((s, i) => (
					<g
						key={s.snapshot_date}
						tabIndex={0}
						role="button"
						aria-label={`${s.snapshot_date}: ${s.total_findings} findings, ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low, ${s.kev_count} KEV, ${s.reachable_count} reachable`}
						onMouseEnter={() => setHovered(i)}
						onMouseLeave={() => setHovered(null)}
						onFocus={() => setHovered(i)}
						onBlur={() => setHovered(null)}
					>
						<rect x={x(i) - 10} y={0} width={20} height={H - padB} fill="transparent" />
						{hovered === i && (
							<line
								x1={x(i)}
								x2={x(i)}
								y1={4}
								y2={H - padB}
								stroke="var(--border)"
								strokeWidth={1}
							/>
						)}
						<circle
							cx={x(i)}
							cy={y(s.critical)}
							r={hovered === i ? 3.5 : 2.5}
							fill="var(--sev-critical)"
						/>
						<text x={x(i)} y={H - 6} textAnchor="middle" fontSize="9" fill="var(--text-3)">
							{s.snapshot_date.slice(5)}
						</text>
					</g>
				))}
			</svg>
			<div className="eco-legend" aria-hidden="true">
				{TREND_SERIES.map((series) => (
					<span className="eco-chip" key={series.key}>
						<span className="eco-dot" style={{ background: series.color }} />
						{series.label}
					</span>
				))}
			</div>
		</div>
	);
}

type LicenseCategory = "permissive" | "weak_copyleft" | "strong_copyleft" | "unknown";
const LICENSE_META: Record<LicenseCategory, { label: string; color: string }> = {
	permissive: { label: "Permissive", color: "var(--ok)" },
	weak_copyleft: { label: "Weak copyleft", color: "var(--warn)" },
	strong_copyleft: { label: "Strong copyleft", color: "var(--err)" },
	unknown: { label: "Unknown", color: "var(--sev-unknown)" },
};
function licenseCategory(spdx: string): LicenseCategory {
	const s = spdx.trim().toUpperCase();
	if (!s || s === "UNKNOWN" || s === "NOASSERTION" || s === "NONE" || s === "UNLICENSED")
		return "unknown";
	if (/^(LGPL|MPL|EPL|CDDL|CPL|EUPL|MS-PL|ECL)/.test(s)) return "weak_copyleft";
	if (/^(GPL|AGPL|GFDL)/.test(s) || s.includes("GPL-") || s.includes("AGPL"))
		return "strong_copyleft";
	if (
		/^(MIT|APACHE|BSD|ISC|UNLIG?|CC0|0BSD|BSL|MS-PL|ZLIB|PYTHON|PSF|OPENSSL|FTL)/i.test(spdx) ||
		/^(MIT|APACHE|BSD|ISC)/.test(s)
	)
		return "permissive";
	if (s.includes("MIT") || s.includes("APACHE") || s.includes("BSD") || s.includes("ISC"))
		return "permissive";
	return "unknown";
}
export function LicenseBreakdownBar({ licenseCounts }: { licenseCounts: Record<string, number> }) {
	const [hovered, setHovered] = useState<LicenseCategory | null>(null);
	const [pinned, setPinned] = useState<LicenseCategory | null>(null);
	const entries = Object.entries(licenseCounts)
		.filter(([, n]) => n > 0)
		.sort((a, b) => b[1] - a[1]);
	const total = entries.reduce((sum, [, n]) => sum + n, 0);
	if (total === 0) return <div className="note">No license evidence in this snapshot.</div>;
	const byCat = new Map<LicenseCategory, { total: number; items: [string, number][] }>();
	for (const cat of Object.keys(LICENSE_META) as LicenseCategory[])
		byCat.set(cat, { total: 0, items: [] });
	for (const [lic, n] of entries) {
		const cat = licenseCategory(lic);
		const bucket = byCat.get(cat)!;
		bucket.total += n;
		bucket.items.push([lic, n]);
	}
	const cats = [...byCat.entries()].filter(([, v]) => v.total > 0);
	const focusCat = hovered ?? pinned;
	const focus = focusCat ? byCat.get(focusCat) : undefined;
	return (
		<div className="stack-xs">
			<div className="license-bar" role="group" aria-label="License composition by category">
				{cats.map(([cat, v]) => (
					<button
						key={cat}
						type="button"
						className="license-seg"
						style={{ width: `${(v.total / total) * 100}%`, background: LICENSE_META[cat].color }}
						aria-label={`${LICENSE_META[cat].label}: ${v.total} (${((v.total / total) * 100).toFixed(1)}%)`}
						onMouseEnter={() => setHovered(cat)}
						onMouseLeave={() => setHovered(null)}
						onFocus={() => setHovered(cat)}
						onBlur={() => setHovered(null)}
						onClick={() => setPinned(pinned === cat ? null : cat)}
					/>
				))}
			</div>
			<div className="eco-readout" aria-live="polite">
				{focus && focusCat ? (
					<>
						<strong>{LICENSE_META[focusCat].label}</strong>
						<span className="num">
							{focus.total.toLocaleString()} ({((focus.total / total) * 100).toFixed(1)}%)
						</span>
						<span>
							{focus.items
								.slice(0, 6)
								.map(([l, n]) => `${l} ${n}`)
								.join(" · ")}
							{focus.items.length > 6 ? ` +${focus.items.length - 6} more` : ""}
						</span>
					</>
				) : (
					<span className="muted">Hover, focus, or select a category for license detail.</span>
				)}
			</div>
			<div className="license-legend">
				{cats.map(([cat, v]) => (
					<button
						key={cat}
						type="button"
						className="eco-chip license-chip"
						aria-pressed={pinned === cat}
						onMouseEnter={() => setHovered(cat)}
						onMouseLeave={() => setHovered(null)}
						onFocus={() => setHovered(cat)}
						onBlur={() => setHovered(null)}
						onClick={() => setPinned(pinned === cat ? null : cat)}
					>
						<span className="eco-dot" style={{ background: LICENSE_META[cat].color }} />
						<span>{LICENSE_META[cat].label}</span>
						<span className="eco-count num">{v.total.toLocaleString()}</span>
						<span className="num">{((v.total / total) * 100).toFixed(1)}%</span>
					</button>
				))}
			</div>
		</div>
	);
}
