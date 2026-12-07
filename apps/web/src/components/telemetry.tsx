import { Link } from "react-router-dom";
import type { ResponseOf } from "../lib/api";

type ScanRequest = ResponseOf<"/scan-requests", "get">["scan_requests"][number];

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
							opacity: active && active !== item.ecosystem ? 0.28 : 1,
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

export type ActivityMosaicProps = { scans: ScanRequest[] };
