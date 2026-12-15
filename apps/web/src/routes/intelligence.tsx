import { useEffect, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { Eye, ExternalLink, RefreshCw } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { compactVersion, shortSHA } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import { Severity } from "../components/findings";
import { EPSSMeter, ecosystemLabel } from "../components/telemetry";
import {
	Button,
	ButtonLink,
	Card,
	CopyButton,
	EmptyState,
	Input,
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Segmented,
	SlideDrawer,
	Stat,
	Stats,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../components/ui";
import { useAuth } from "../lib/auth";

type Sources = ResponseOf<"/intelligence/sources", "get">;
type OSVMirror = ResponseOf<"/intelligence/osv-mirror", "get">;
type Matches = ResponseOf<"/intelligence/matches", "get">;
type ItemsResponse = ResponseOf<"/intelligence/items", "get">;
type PolicyResponse = ResponseOf<"/intelligence/policy", "get">;
type SeverityPolicy = PolicyResponse["policy"];
type SeverityFloor = SeverityPolicy["kev_min_severity"];
type Source = Sources["sources"][number];
type Match = Matches["matches"][number];
type FeedItem = ItemsResponse["items"][number];
type IntelligenceTab = "matches" | "feed" | "mirrors" | "policy";
type FeedKind = "advisories" | "all" | "kev" | "malware" | "scores";
type FeedSort = "recent" | "impact" | "due_date" | "epss" | "id";
type MatchSort = "priority" | "epss" | "severity" | "recent";
const DEFAULT_PAGE = 25;
const PAGE_OPTIONS = [25, 50, 100];

function likelihoodLabel(value: string): string {
	switch (value) {
		case "observed_exploitation":
			return "observed exploit";
		case "high_probability":
			return "high probability";
		case "elevated_probability":
			return "elevated EPSS";
		case "advisory_corroborated":
			return "corroborated";
		case "low_modeled_probability":
			return "low probability";
		default:
			return value.replaceAll("_", " ");
	}
}

const FLOOR_OPTIONS: { value: SeverityFloor; label: string }[] = [
	{ value: "", label: "No escalation floor" },
	{ value: "CRITICAL", label: "CRITICAL" },
	{ value: "HIGH", label: "HIGH" },
	{ value: "MEDIUM", label: "MEDIUM" },
	{ value: "LOW", label: "LOW" },
];

function likelihoodTone(value: string) {
	if (value === "observed_exploitation") return "err" as const;
	if (value === "high_probability" || value === "elevated_probability") return "warn" as const;
	if (value === "advisory_corroborated") return "live" as const;
	return "outline" as const;
}

function distributionTone(cls: string): "ok" | "live" | "warn" {
	if (cls === "green") return "ok";
	if (cls === "attribution") return "live";
	return "warn";
}

function sourceDefaultKind(key: string): FeedKind {
	if (key === "first-epss") return "scores";
	if (key === "cisa-kev") return "kev";
	if (key === "openssf-malicious") return "malware";
	return "advisories";
}

function safeHttpURL(value?: string | null): string | null {
	if (!value) return null;
	try {
		const parsed = new URL(value);
		if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
			return null;
		}
		return parsed.toString();
	} catch {
		return null;
	}
}

function hostLabel(url: string): string {
	try {
		return new URL(url).hostname.replace(/^www\./, "");
	} catch {
		return "evidence";
	}
}

function formatOriginLabel(url: string): string {
	try {
		const parsed = new URL(url);
		const path = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "";
		const combined = `${parsed.hostname.replace(/^www\./, "")}${path}`;
		return combined.length > 44 ? `${combined.slice(0, 41)}…` : combined;
	} catch {
		return url;
	}
}

function SourceCard({
	source,
	canSync,
	onSync,
	onBrowseFeed,
	pending,
}: {
	source: Source;
	canSync: boolean;
	onSync: (key: string) => void;
	onBrowseFeed: (key: string, defaultKind: FeedKind) => void;
	pending: boolean;
}) {
	const active = source.status === "queued" || source.status === "running";
	const originHref = safeHttpURL(source.upstream_url);
	const action = (
		<div className="actions-row">
			<Button
				size="sm"
				variant="ghost"
				disabled={source.item_count === 0}
				onClick={() => onBrowseFeed(source.key, sourceDefaultKind(source.key))}
			>
				<Eye size={13} strokeWidth={1.8} aria-hidden="true" />
				Browse feed
			</Button>
			{canSync && (
				<Button size="sm" disabled={pending || active} onClick={() => onSync(source.key)}>
					<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
					{active ? "Syncing…" : "Sync"}
				</Button>
			)}
		</div>
	);
	const rows: [string, ReactNode][] = [];
	if (originHref) {
		rows.push([
			"Upstream URL",
			<a
				key="url"
				className="link mono text-[12px] inline-flex items-center gap-1 max-w-full min-w-0"
				href={originHref}
				target="_blank"
				rel="noreferrer"
				title={originHref}
			>
				<span className="truncate">{formatOriginLabel(originHref)}</span>
				<ExternalLink size={11} strokeWidth={1.8} className="flex-none" aria-hidden="true" />
			</a>,
		]);
	}
	rows.push(
		["Attribution", source.attribution],
		[
			"Distribution",
			<Tag key="dist" tone={distributionTone(source.redistribution_class)}>
				{source.redistribution_class.replaceAll("_", " ")}
			</Tag>,
		],
	);
	if (source.upstream_revision) {
		rows.push(["Upstream revision", <code key="rev">{source.upstream_revision}</code>]);
	}
	if (source.last_finished_at) {
		rows.push(["Last sync", <Time key="sync" value={source.last_finished_at} />]);
	}
	return (
		<Card title={source.name} sub={source.license} actions={action}>
			<div className="pad stack-sm">
				<div className="figures">
					<div className="figure">
						<span>Items</span>
						<strong>{source.item_count.toLocaleString()}</strong>
					</div>
					<div className="figure" data-tone={source.matched_findings > 0 ? "warn" : undefined}>
						<span>Matched findings</span>
						<strong>{source.matched_findings.toLocaleString()}</strong>
					</div>
					<div className="figure">
						<span>Matched repos</span>
						<strong>{source.matched_projects.toLocaleString()}</strong>
					</div>
					<div className="figure" data-tone={source.status === "failed" ? "err" : undefined}>
						<span>Status</span>
						<strong className="figure-text">
							<StatusTag status={source.status} />
						</strong>
					</div>
				</div>
				<KV rows={rows} />
				{source.key === "osv" && (
					<div className="note">
						Full multi-GiB upstream OSV bundle — sync manually only when extra container memory is
						allocated.
					</div>
				)}
				{source.last_error && <Notice tone="err">{source.last_error}</Notice>}
			</div>
		</Card>
	);
}

function SeverityPolicyCard({
	policy,
	isLoading,
	error,
	canEdit,
	onChanged,
}: {
	policy?: SeverityPolicy;
	isLoading: boolean;
	error: Error | null;
	canEdit: boolean;
	onChanged: () => void;
}) {
	const [editing, setEditing] = useState(false);
	const [draft, setDraft] = useState<SeverityPolicy | null>(null);

	const save = useMutation({
		mutationFn: (next: SeverityPolicy) =>
			api.put<PolicyResponse>("/intelligence/policy", {
				epss_high_threshold: Number(next.epss_high_threshold),
				epss_elevated_threshold: Number(next.epss_elevated_threshold),
				kev_min_severity: next.kev_min_severity,
				epss_high_min_severity: next.epss_high_min_severity,
				epss_elevated_min_severity: next.epss_elevated_min_severity,
				base_weight_critical: Number(next.base_weight_critical),
				base_weight_high: Number(next.base_weight_high),
				base_weight_medium: Number(next.base_weight_medium),
				base_weight_low: Number(next.base_weight_low),
				base_weight_unknown: Number(next.base_weight_unknown),
				kev_bonus: Number(next.kev_bonus),
				epss_max_bonus: Number(next.epss_max_bonus),
				advisory_corroboration_bonus: Number(next.advisory_corroboration_bonus),
			}),
		onSuccess: () => {
			setEditing(false);
			onChanged();
		},
	});

	const reset = useMutation({
		mutationFn: () => api.delete<PolicyResponse>("/intelligence/policy"),
		onSuccess: () => {
			setEditing(false);
			onChanged();
		},
	});

	const openEditor = () => {
		if (!policy) return;
		if (editing) {
			setEditing(false);
			return;
		}
		setDraft({ ...policy });
		save.reset();
		reset.reset();
		setEditing(true);
	};

	return (
		<Card
			title="Severity & prioritization policy"
			sub="Deterministic org scoring weights (0-100), EPSS tiers, and monotonic escalation floors"
			testId="severity-policy-card"
			actions={
				canEdit && policy ? (
					<div className="actions-row">
						{policy.customized && (
							<Button
								size="sm"
								variant="danger"
								disabled={reset.isPending || save.isPending}
								onClick={() => reset.mutate()}
							>
								{reset.isPending ? "Resetting…" : "Reset to defaults"}
							</Button>
						)}
						<Button size="sm" variant={editing ? "default" : "primary"} onClick={openEditor}>
							{editing ? "Close" : "Edit policy"}
						</Button>
					</div>
				) : undefined
			}
		>
			{error ? (
				<div className="pad">
					<Notice tone="err">{error.message}</Notice>
				</div>
			) : isLoading || !policy ? (
				<PageLoading />
			) : (
				<div className="pad stack-sm">
					<KV
						rows={[
							[
								"Mode",
								<Tag key="mode" tone={policy.customized ? "live" : "outline"}>
									{policy.customized ? "Customized" : "Default"}
								</Tag>,
							],
							[
								"EPSS thresholds",
								`High >= ${policy.epss_high_threshold.toFixed(2)} · Elevated >= ${policy.epss_elevated_threshold.toFixed(2)}`,
							],
							[
								"Escalation floors",
								`KEV -> ${policy.kev_min_severity || "none"} · EPSS high -> ${policy.epss_high_min_severity || "none"} · EPSS elevated -> ${policy.epss_elevated_min_severity || "none"}`,
							],
							[
								"Base severity weights",
								`CRIT ${policy.base_weight_critical} · HIGH ${policy.base_weight_high} · MED ${policy.base_weight_medium} · LOW ${policy.base_weight_low} · UNK ${policy.base_weight_unknown}`,
							],
							[
								"Intelligence bonuses",
								`KEV +${policy.kev_bonus} · EPSS max +${policy.epss_max_bonus} · Advisory +${policy.advisory_corroboration_bonus}`,
							],
						]}
					/>
					{reset.isError && <Notice tone="err">{reset.error.message}</Notice>}
					{editing && draft && (
						<form
							className="stack-sm"
							onSubmit={(e) => {
								e.preventDefault();
								save.mutate(draft);
							}}
						>
							<div className="section-label">Thresholds & escalation floors</div>
							<div className="actions-row">
								<label className="w-44 max-w-full">
									EPSS high (&gt; 0..1)
									<input
										className="input"
										type="number"
										step="0.01"
										min="0.01"
										max="1"
										value={draft.epss_high_threshold}
										onChange={(e) =>
											setDraft({ ...draft, epss_high_threshold: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-44 max-w-full">
									EPSS elevated (&lt; high)
									<input
										className="input"
										type="number"
										step="0.01"
										min="0"
										max="0.99"
										value={draft.epss_elevated_threshold}
										onChange={(e) =>
											setDraft({ ...draft, epss_elevated_threshold: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-44 max-w-full">
									KEV min severity
									<select
										className="input"
										value={draft.kev_min_severity}
										onChange={(e) =>
											setDraft({ ...draft, kev_min_severity: e.target.value as SeverityFloor })
										}
									>
										{FLOOR_OPTIONS.map((opt) => (
											<option key={opt.value} value={opt.value}>
												{opt.label}
											</option>
										))}
									</select>
								</label>
								<label className="w-44 max-w-full">
									EPSS high floor
									<select
										className="input"
										value={draft.epss_high_min_severity}
										onChange={(e) =>
											setDraft({
												...draft,
												epss_high_min_severity: e.target.value as SeverityFloor,
											})
										}
									>
										{FLOOR_OPTIONS.map((opt) => (
											<option key={opt.value} value={opt.value}>
												{opt.label}
											</option>
										))}
									</select>
								</label>
								<label className="w-44 max-w-full">
									EPSS elevated floor
									<select
										className="input"
										value={draft.epss_elevated_min_severity}
										onChange={(e) =>
											setDraft({
												...draft,
												epss_elevated_min_severity: e.target.value as SeverityFloor,
											})
										}
									>
										{FLOOR_OPTIONS.map((opt) => (
											<option key={opt.value} value={opt.value}>
												{opt.label}
											</option>
										))}
									</select>
								</label>
							</div>
							<div className="section-label">Scoring weights (0-100, advisory 0-50)</div>
							<div className="actions-row">
								<label className="w-36 max-w-full">
									Critical base
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.base_weight_critical}
										onChange={(e) =>
											setDraft({ ...draft, base_weight_critical: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-36 max-w-full">
									High base
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.base_weight_high}
										onChange={(e) =>
											setDraft({ ...draft, base_weight_high: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-36 max-w-full">
									Medium base
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.base_weight_medium}
										onChange={(e) =>
											setDraft({ ...draft, base_weight_medium: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-36 max-w-full">
									Low base
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.base_weight_low}
										onChange={(e) =>
											setDraft({ ...draft, base_weight_low: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-36 max-w-full">
									Unknown base
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.base_weight_unknown}
										onChange={(e) =>
											setDraft({ ...draft, base_weight_unknown: Number(e.target.value) })
										}
									/>
								</label>
								<label className="w-36 max-w-full">
									KEV bonus
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.kev_bonus}
										onChange={(e) => setDraft({ ...draft, kev_bonus: Number(e.target.value) })}
									/>
								</label>
								<label className="w-36 max-w-full">
									EPSS max bonus
									<input
										className="input"
										type="number"
										min="0"
										max="100"
										value={draft.epss_max_bonus}
										onChange={(e) => setDraft({ ...draft, epss_max_bonus: Number(e.target.value) })}
									/>
								</label>
								<label className="w-36 max-w-full">
									Advisory bonus
									<input
										className="input"
										type="number"
										min="0"
										max="50"
										value={draft.advisory_corroboration_bonus}
										onChange={(e) =>
											setDraft({ ...draft, advisory_corroboration_bonus: Number(e.target.value) })
										}
									/>
								</label>
							</div>
							{save.isError && <Notice tone="err">{save.error.message}</Notice>}
							<div className="actions-row">
								<Button type="submit" variant="primary" size="sm" disabled={save.isPending}>
									{save.isPending ? "Saving…" : "Save policy"}
								</Button>
							</div>
						</form>
					)}
				</div>
			)}
		</Card>
	);
}

function feedItemHeadline(item: FeedItem): string {
	if (item.vulnerability_name) return item.vulnerability_name;
	if (item.vendor_project && item.product) return `${item.vendor_project} · ${item.product}`;
	if (item.product) return item.product;
	if (item.vendor_project) return item.vendor_project;
	if (item.notes) {
		const singleLine = item.notes.replace(/\s+/g, " ").trim();
		return singleLine.length > 140 ? `${singleLine.slice(0, 137)}…` : singleLine;
	}
	return "";
}

function FeedItemInspectorDrawer({
	item,
	onClose,
}: {
	item: FeedItem | null;
	onClose: () => void;
}) {
	const originHref = safeHttpURL(item?.source_upstream_url);
	const evidenceHref = safeHttpURL(item?.evidence_url);
	const refLinks = (item?.reference_urls ?? [])
		.map((u) => safeHttpURL(u))
		.filter((u): u is string => u !== null);
	const provenanceRows: [string, ReactNode][] = item
		? [
				[
					"Mirror",
					<span key="mirror">
						<strong>{item.source_name || item.source_key}</strong>{" "}
						<code className="muted text-[12px]">({item.source_key})</code>
					</span>,
				],
				...(originHref
					? ([
							[
								"Upstream origin",
								<a
									key="origin"
									className="link mono text-[12px] inline-flex items-center gap-1 break-all"
									href={originHref}
									target="_blank"
									rel="noreferrer"
								>
									{originHref}
									<ExternalLink size={11} strokeWidth={1.8} aria-hidden="true" />
								</a>,
							],
						] as [string, ReactNode][])
					: []),
				["License", item.source_license || "unspecified"],
				["Attribution", item.source_attribution || "unspecified"],
				[
					"Distribution",
					<Tag key="dist" tone={distributionTone(item.redistribution_class)}>
						{item.redistribution_class.replaceAll("_", " ")}
					</Tag>,
				],
				...(item.upstream_revision
					? ([["Upstream revision", <code key="rev">{item.upstream_revision}</code>]] as [
							string,
							ReactNode,
						][])
					: []),
				...(item.raw_sha256
					? ([
							[
								"Record SHA-256",
								<span key="sha" className="row-actions">
									<code>{shortSHA(item.raw_sha256, 16)}</code>
									<CopyButton value={item.raw_sha256} label="Copy hash" />
								</span>,
							],
						] as [string, ReactNode][])
					: []),
				...(item.date_added
					? ([["Date added", <Time key="added" value={item.date_added} />]] as [
							string,
							ReactNode,
						][])
					: []),
				...(item.due_date
					? ([["KEV due date", <Time key="due" value={item.due_date} />]] as [string, ReactNode][])
					: []),
				...(item.upstream_modified_at
					? ([["Upstream modified", <Time key="mod" value={item.upstream_modified_at} />]] as [
							string,
							ReactNode,
						][])
					: []),
			]
		: [];

	return (
		<SlideDrawer
			open={item !== null}
			onClose={onClose}
			testId="feed-item-inspector-drawer"
			title={
				item ? (
					<span className="inline-flex items-center gap-2 flex-wrap">
						<span className="mono">{item.external_id}</span>
						{item.severity && <Severity value={item.severity} />}
						{item.kev_exploited && <Tag tone="err">CISA KEV</Tag>}
					</span>
				) : (
					"Advisory item"
				)
			}
			subtitle={
				item && (
					<>
						{item.source_name || item.source_key}
						{item.source_license ? ` · ${item.source_license}` : ""}
					</>
				)
			}
		>
			{item && (
				<>
					<div className="figures">
						<div className="figure">
							<span>Severity</span>
							<strong className="figure-text">
								{item.severity ? (
									<Severity value={item.severity} />
								) : (
									<span className="muted">—</span>
								)}
							</strong>
						</div>
						<div className="figure">
							<span>EPSS</span>
							<strong className="figure-text">
								{item.epss_score !== null && item.epss_score !== undefined ? (
									<EPSSMeter score={item.epss_score} percentile={item.epss_percentile} />
								) : (
									<span className="muted">—</span>
								)}
							</strong>
						</div>
						<div className="figure" data-tone={item.matched_findings > 0 ? "warn" : undefined}>
							<span>Repo findings</span>
							<strong>{item.matched_findings.toLocaleString()}</strong>
						</div>
						<div className="figure">
							<span>Affected repos</span>
							<strong>{item.matched_projects.toLocaleString()}</strong>
						</div>
					</div>

					{(item.vulnerability_name || item.vendor_project || item.product) && (
						<div className="stack-xs">
							{item.vulnerability_name && (
								<div className="text-[14px] font-semibold">{item.vulnerability_name}</div>
							)}
							{(item.vendor_project || item.product) && (
								<div className="muted text-[13px]">
									{[item.vendor_project, item.product].filter(Boolean).join(" · ")}
								</div>
							)}
						</div>
					)}

					{item.aliases.length > 0 && (
						<div className="row-actions">
							{item.aliases.map((al) => (
								<Tag key={al}>{al}</Tag>
							))}
						</div>
					)}

					{item.required_action && (
						<Notice tone="warn">
							<strong>Required action:</strong> {item.required_action}
						</Notice>
					)}

					{item.notes && <p className="note whitespace-pre-wrap">{item.notes}</p>}

					{item.matched_project_ids.length > 0 && (
						<div className="stack-xs">
							<div className="section-label">
								Matched repositories ({item.matched_project_ids.length})
							</div>
							<div className="row-actions">
								{item.matched_project_ids.map((pid, idx) => (
									<ButtonLink key={pid} size="sm" to={`/projects/${pid}`}>
										{item.matched_project_names[idx] ?? shortSHA(pid, 8)}
									</ButtonLink>
								))}
								<ButtonLink
									size="sm"
									variant="primary"
									to={`/vulnerabilities?q=${encodeURIComponent(item.external_id)}`}
								>
									Triage in Vulnerabilities
								</ButtonLink>
							</div>
						</div>
					)}

					<div className="stack-xs">
						<div className="section-label">Source provenance</div>
						<KV rows={provenanceRows} />
					</div>

					{(evidenceHref || refLinks.length > 0) && (
						<div className="stack-xs">
							<div className="section-label">Upstream evidence &amp; references</div>
							<div className="row-actions">
								{evidenceHref && (
									<a className="btn btn-sm" href={evidenceHref} target="_blank" rel="noreferrer">
										Primary advisory ({item.source_key})
										<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
									</a>
								)}
								{refLinks.slice(0, 12).map((refHref) => (
									<a
										key={refHref}
										className="link text-[12.5px] inline-flex items-center gap-1"
										href={refHref}
										target="_blank"
										rel="noreferrer"
										title={refHref}
									>
										{hostLabel(refHref)}
										<ExternalLink size={11} strokeWidth={1.8} aria-hidden="true" />
									</a>
								))}
							</div>
						</div>
					)}
				</>
			)}
		</SlideDrawer>
	);
}

export function IntelligencePage() {
	const { user } = useAuth();
	const qc = useQueryClient();
	const [params, setParams] = useSearchParams();
	const rawTab = params.get("tab");
	const activeTab: IntelligenceTab =
		rawTab === "feed" || rawTab === "mirrors" || rawTab === "policy" ? rawTab : "matches";
	const sourceFilter = params.get("source") ?? "";
	const rawKind = params.get("kind");
	const feedKind: FeedKind =
		rawKind === "all" || rawKind === "kev" || rawKind === "malware" || rawKind === "scores"
			? rawKind
			: "advisories";
	const matchedOnly = params.get("matched") === "true";
	const urlQ = params.get("q") ?? "";

	const [searchInput, setSearchInput] = useState(() => urlQ);
	const debouncedQuery = useDebouncedValue(searchInput.trim(), 220);

	const [matchMode, setMatchMode] = useState<"all" | "kev" | "high_epss" | "crit_high">("all");
	const [matchEcosystem, setMatchEcosystem] = useState("");
	const [matchSort, setMatchSort] = useState<MatchSort>("priority");
	const [matchOffset, setMatchOffset] = useState(0);
	const [matchPageSize, setMatchPageSize] = useState(DEFAULT_PAGE);
	const [inspectedMatch, setInspectedMatch] = useState<Match | null>(null);

	const [feedSort, setFeedSort] = useState<FeedSort>("recent");
	const [feedOffset, setFeedOffset] = useState(0);
	const [feedPageSize, setFeedPageSize] = useState(DEFAULT_PAGE);
	const [inspectedFeedItem, setInspectedFeedItem] = useState<FeedItem | null>(null);

	useEffect(() => {
		setSearchInput(urlQ);
	}, [urlQ]);

	useEffect(() => {
		setMatchOffset(0);
		setFeedOffset(0);
	}, [sourceFilter, feedKind, matchedOnly, debouncedQuery]);

	const updateParams = (patch: Record<string, string | null>) => {
		const next = new URLSearchParams(params);
		for (const [k, v] of Object.entries(patch)) {
			if (!v) next.delete(k);
			else next.set(k, v);
		}
		setMatchOffset(0);
		setFeedOffset(0);
		setParams(next, { replace: true });
	};

	const sources = useQuery({
		queryKey: ["intelligence-sources"],
		queryFn: () => api.get<Sources>("/intelligence/sources"),
		refetchInterval: (q) =>
			q.state.data?.sources.some((s) => s.status === "queued" || s.status === "running")
				? 3000
				: 15000,
	});
	const policyQuery = useQuery({
		queryKey: ["intelligence-policy"],
		queryFn: () => api.get<PolicyResponse>("/intelligence/policy"),
	});
	const osvMirrorQuery = useQuery({
		queryKey: ["intelligence-osv-mirror"],
		queryFn: () => api.get<OSVMirror>("/intelligence/osv-mirror"),
		enabled: activeTab === "mirrors",
		refetchInterval: 30000,
	});
	const matches = useQuery({
		queryKey: [
			"intelligence-matches",
			matchMode,
			sourceFilter,
			matchEcosystem,
			matchSort,
			debouncedQuery,
			matchPageSize,
			matchOffset,
		],
		queryFn: () => {
			const qs = new URLSearchParams({
				limit: String(matchPageSize),
				offset: String(matchOffset),
				signal: matchMode,
				sort: matchSort,
			});
			if (sourceFilter) qs.set("source", sourceFilter);
			if (matchEcosystem) qs.set("ecosystem", matchEcosystem);
			if (debouncedQuery) qs.set("q", debouncedQuery);
			return api.get<Matches>(`/intelligence/matches?${qs.toString()}`);
		},
	});
	const feedQuery = useQuery({
		queryKey: [
			"intelligence-items",
			sourceFilter,
			feedKind,
			matchedOnly,
			feedSort,
			debouncedQuery,
			feedPageSize,
			feedOffset,
		],
		queryFn: () => {
			const qs = new URLSearchParams({
				limit: String(feedPageSize),
				offset: String(feedOffset),
				kind: feedKind,
				sort: feedSort,
			});
			if (sourceFilter) qs.set("source", sourceFilter);
			if (matchedOnly) qs.set("matched_only", "true");
			if (debouncedQuery) qs.set("q", debouncedQuery);
			return api.get<ItemsResponse>(`/intelligence/items?${qs.toString()}`);
		},
		enabled: activeTab === "feed",
	});

	const sync = useMutation({
		mutationFn: (key: string) => api.post(`/intelligence/sources/${key}/sync`),
		onSuccess: () => {
			void qc.invalidateQueries({ queryKey: ["intelligence-sources"] });
			void qc.invalidateQueries({ queryKey: ["jobs"] });
		},
	});
	const syncAll = useMutation({
		mutationFn: async (keys: string[]) => {
			for (const k of keys) {
				await api.post(`/intelligence/sources/${k}/sync`);
			}
		},
		onSuccess: () => {
			void qc.invalidateQueries({ queryKey: ["intelligence-sources"] });
			void qc.invalidateQueries({ queryKey: ["jobs"] });
		},
	});

	if (sources.isLoading && !sources.data) return <PageLoading />;

	const allSources = sources.data?.sources ?? [];
	const lightweightIdleSourceKeys = allSources
		.filter((s) => s.key !== "osv" && s.status !== "queued" && s.status !== "running")
		.map((s) => s.key);
	const syncedSources = allSources.filter((s) => s.status === "succeeded").length;
	const indexedAdvisories = allSources.reduce((acc, s) => acc + s.item_count, 0);
	const advisoryFeedEstimate = allSources
		.filter((s) => s.key !== "first-epss")
		.reduce((acc, s) => acc + s.item_count, 0);
	const canManage = user?.role === "admin" || user?.role === "owner";

	const rows = matches.data?.matches ?? [];
	const total = matches.data?.page.total ?? 0;
	const summary = matches.data?.summary;
	const matchTotal = summary?.total ?? total;
	const kevCount = summary?.kev ?? 0;
	const highEPSSCount = summary?.high_epss ?? 0;
	const critHighCount = summary?.crit_high ?? 0;
	const matchEcosystems = summary?.ecosystems ?? [];
	const epssThreshold = policyQuery.data?.policy?.epss_high_threshold ?? 0.5;

	const feedItems = feedQuery.data?.items ?? [];
	const feedTotal = feedQuery.data?.page.total ?? 0;
	const feedSummary = feedQuery.data?.summary;
	const feedSourceFacets = feedSummary?.sources ?? [];

	const matchFiltersActive =
		matchMode !== "all" ||
		sourceFilter !== "" ||
		matchEcosystem !== "" ||
		matchSort !== "priority" ||
		searchInput.trim() !== "";
	const feedFiltersActive =
		sourceFilter !== "" ||
		feedKind !== "advisories" ||
		matchedOnly ||
		feedSort !== "recent" ||
		searchInput.trim() !== "";

	return (
		<>
			<PageHeader
				title="Intelligence"
				desc="Matched threat signals, mirrored advisory feeds with upstream source provenance, and scoring policy."
				actions={
					<div className="projects-toolbar">
						<Segmented<IntelligenceTab>
							label="Intelligence workspace tabs"
							value={activeTab}
							onChange={(nextTab) => {
								updateParams({ tab: nextTab === "matches" ? null : nextTab });
							}}
							options={[
								{ id: "matches", label: "Threat matches", count: matchTotal },
								{
									id: "feed",
									label: "Advisory feed",
									count: feedSummary?.total_advisories ?? advisoryFeedEstimate,
								},
								{ id: "mirrors", label: "Sources & mirrors", count: allSources.length },
								{ id: "policy", label: "Scoring policy" },
							]}
						/>
						{canManage && (
							<Button
								size="sm"
								variant="primary"
								disabled={syncAll.isPending || lightweightIdleSourceKeys.length === 0}
								onClick={() => syncAll.mutate(lightweightIdleSourceKeys)}
							>
								<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
								{syncAll.isPending ? "Queuing syncs…" : "Sync core mirrors"}
							</Button>
						)}
					</div>
				}
			/>

			<Stats label="Intelligence correlation summary">
				<Stat label="Matched findings" value={matchTotal} tone={matchTotal > 0 ? "warn" : "ok"} />
				<Stat label="KEV exploited" value={kevCount} tone={kevCount > 0 ? "err" : undefined} />
				<Stat
					label={`High EPSS (>= ${(epssThreshold * 100).toFixed(0)}%)`}
					value={highEPSSCount}
					tone={highEPSSCount > 0 ? "warn" : undefined}
				/>
				<Stat
					label="Synced mirrors"
					value={`${syncedSources}/${allSources.length}`}
					hint={`${indexedAdvisories.toLocaleString()} indexed items`}
					tone={syncedSources > 0 ? "ok" : undefined}
				/>
			</Stats>

			{(sync.isError || syncAll.isError) && (
				<Notice tone="err">{(sync.error ?? syncAll.error)?.message}</Notice>
			)}

			{activeTab === "matches" && (
				<>
					{matches.isLoading && !matches.data ? (
						<PageLoading />
					) : matches.isError ? (
						<Card>
							<EmptyState
								title="Intelligence matches unavailable"
								hint="The control plane could not read the deterministic match index."
							/>
						</Card>
					) : (
						<Card
							title="Prioritized threat matches"
							sub={`${total.toLocaleString()} matching${debouncedQuery ? ` for "${debouncedQuery}"` : ""}`}
							actions={
								<Pager
									offset={matchOffset}
									total={total}
									page={matchPageSize}
									onChange={setMatchOffset}
									pageSizeOptions={PAGE_OPTIONS}
									onPageSizeChange={(n) => {
										setMatchOffset(0);
										setMatchPageSize(n);
									}}
								/>
							}
						>
							<div className="card-toolbar">
								<div className="toolbar-row">
									<div
										className="tab-strip"
										role="group"
										aria-label="Filter matches by risk signal"
									>
										{(
											[
												{ id: "all", label: "All", count: matchTotal },
												{ id: "kev", label: "KEV", count: kevCount },
												{ id: "high_epss", label: "High EPSS", count: highEPSSCount },
												{ id: "crit_high", label: "Crit / High", count: critHighCount },
											] as const
										).map((item) => (
											<button
												key={item.id}
												type="button"
												className="tab-btn"
												aria-pressed={matchMode === item.id}
												onClick={() => {
													setMatchOffset(0);
													setMatchMode(item.id);
												}}
											>
												<span>{item.label}</span>
												<span className="tab-count">{item.count.toLocaleString()}</span>
											</button>
										))}
									</div>
									<Input
										type="search"
										className="toolbar-search"
										placeholder="Search CVE, package, or repository…"
										aria-label="Filter intelligence matches"
										spellCheck={false}
										value={searchInput}
										onChange={(e) => {
											setMatchOffset(0);
											setSearchInput(e.target.value);
										}}
									/>
									{allSources.length > 0 && (
										<select
											className="input"
											aria-label="Filter matches by intelligence source"
											value={sourceFilter}
											onChange={(e) => updateParams({ source: e.target.value || null })}
										>
											<option value="">All sources</option>
											{allSources.map((src) => (
												<option key={src.key} value={src.key}>
													{src.name} ({src.matched_findings.toLocaleString()})
												</option>
											))}
										</select>
									)}
									{matchEcosystems.length > 0 && (
										<select
											className="input"
											aria-label="Filter matches by ecosystem"
											value={matchEcosystem}
											onChange={(e) => {
												setMatchOffset(0);
												setMatchEcosystem(e.target.value);
											}}
										>
											<option value="">All ecosystems</option>
											{matchEcosystems.map((eco) => (
												<option key={eco} value={eco}>
													{ecosystemLabel(eco)}
												</option>
											))}
										</select>
									)}
									<select
										className="input"
										aria-label="Sort threat matches"
										value={matchSort}
										onChange={(e) => {
											setMatchOffset(0);
											setMatchSort(e.target.value as MatchSort);
										}}
									>
										<option value="priority">Sort: Priority score</option>
										<option value="epss">Sort: Highest EPSS</option>
										<option value="severity">Sort: Severity</option>
										<option value="recent">Sort: Most recent</option>
									</select>
									{matchFiltersActive && (
										<Button
											size="sm"
											variant="ghost"
											onClick={() => {
												setMatchOffset(0);
												setMatchMode("all");
												setMatchEcosystem("");
												setMatchSort("priority");
												setSearchInput("");
												updateParams({ source: null, q: null });
											}}
										>
											Reset
										</Button>
									)}
								</div>
							</div>
							{rows.length === 0 ? (
								<EmptyState
									title={matchTotal === 0 ? "No intelligence matches" : "No matches pass filter"}
									hint={
										matchTotal === 0
											? "No scan finding IDs or aliases currently match synchronized threat mirrors."
											: "Clear filters or search query to inspect all matched signals."
									}
								/>
							) : (
								<Table<Match>
									rows={rows}
									rowKey={(m) => m.scan_finding_id}
									minWidth={0}
									columns={[
										{
											key: "advisory",
											label: "Advisory & package",
											primary: true,
											render: (m) => (
												<>
													<div className="row-actions">
														<button
															type="button"
															className="link mono text-left bg-transparent border-0 p-0 cursor-pointer"
															onClick={() => setInspectedMatch(m)}
														>
															{m.vulnerability_id}
														</button>
														{m.kev_exploited && <Tag tone="err">KEV</Tag>}
													</div>
													{m.summary && (
														<div className="cell-sub max-w-[40ch]" title={m.summary}>
															{m.summary}
														</div>
													)}
													<div className="cell-sub max-w-[40ch]">
														<span className="font-medium text-(--text-2)">{m.package_name}</span>{" "}
														<code title={m.package_version}>
															{compactVersion(m.package_version)}
														</code>{" "}
														·{" "}
														<Link className="link text-(--text-2)" to={`/projects/${m.project_id}`}>
															{m.project_name}
														</Link>
													</div>
												</>
											),
										},
										{
											key: "priority",
											label: "Priority",
											render: (m) => {
												const showLikelihood =
													m.exploitation_likelihood === "observed_exploitation" ||
													m.exploitation_likelihood === "high_probability" ||
													m.exploitation_likelihood === "elevated_probability";
												return (
													<div className="row-actions">
														<Severity value={m.effective_severity} />
														<div className="score-gauge" data-sev={m.effective_severity}>
															<strong className="num text-[12.5px]">{m.priority_score}</strong>
															<span className="score-track" aria-hidden="true">
																<span
																	className="score-fill block"
																	style={{
																		width: `${Math.min(100, Math.max(4, m.priority_score))}%`,
																	}}
																/>
															</span>
														</div>
														{showLikelihood && (
															<Tag tone={likelihoodTone(m.exploitation_likelihood)}>
																{likelihoodLabel(m.exploitation_likelihood)}
															</Tag>
														)}
													</div>
												);
											},
										},
										{
											key: "epss",
											label: "EPSS",
											nowrap: true,
											render: (m) => (
												<EPSSMeter score={m.max_epss} percentile={m.max_epss_percentile} compact />
											),
										},
										{
											key: "evidence",
											label: "Sources",
											align: "right" as const,
											nowrap: true,
											render: (m) => (
												<div className="actions-row">
													{m.signals.slice(0, 2).map((s) => (
														<Link
															key={`${s.source_key}-${s.external_id}`}
															className="tag mono text-[11px]"
															to={`/intelligence?tab=feed&source=${encodeURIComponent(s.source_key)}&q=${encodeURIComponent(s.external_id)}`}
															title={`View ${s.source_name || s.source_key} feed provenance`}
														>
															{s.source_key}
														</Link>
													))}
													{m.signals.length > 2 && (
														<span className="muted mono text-[12px]">+{m.signals.length - 2}</span>
													)}
													<Button
														size="sm"
														variant="ghost"
														data-testid={`inspect-match-${m.scan_finding_id}`}
														onClick={() => setInspectedMatch(m)}
													>
														<Eye size={13} strokeWidth={1.8} aria-hidden="true" />
														Inspect
													</Button>
												</div>
											),
										},
									]}
								/>
							)}
						</Card>
					)}
				</>
			)}

			{activeTab === "feed" && (
				<>
					{feedQuery.isLoading && !feedQuery.data ? (
						<PageLoading />
					) : feedQuery.isError ? (
						<Card>
							<EmptyState
								title="Advisory feed unavailable"
								hint="The control plane could not query customer-local mirrored intelligence records."
							/>
						</Card>
					) : (
						<Card
							title="Mirrored advisories & threat feeds"
							sub={`${feedTotal.toLocaleString()} matching records with upstream source provenance`}
							actions={
								<Pager
									offset={feedOffset}
									total={feedTotal}
									page={feedPageSize}
									onChange={setFeedOffset}
									pageSizeOptions={PAGE_OPTIONS}
									onPageSizeChange={(n) => {
										setFeedOffset(0);
										setFeedPageSize(n);
									}}
								/>
							}
						>
							<div className="card-toolbar">
								<div className="toolbar-row">
									<div className="tab-strip" role="group" aria-label="Filter feed by kind">
										{(
											[
												{
													id: "advisories",
													label: "Advisories",
													count: feedSummary?.total_advisories,
												},
												{ id: "kev", label: "KEV", count: feedSummary?.total_kev },
												{ id: "malware", label: "Malware", count: feedSummary?.total_malware },
												{ id: "scores", label: "EPSS scores", count: feedSummary?.total_scores },
												{ id: "all", label: "All" },
											] satisfies { id: FeedKind; label: string; count?: number }[]
										).map((item) => (
											<button
												key={item.id}
												type="button"
												className="tab-btn"
												aria-pressed={feedKind === item.id}
												onClick={() =>
													updateParams({ kind: item.id === "advisories" ? null : item.id })
												}
											>
												<span>{item.label}</span>
												{item.count !== undefined && (
													<span className="tab-count">{item.count.toLocaleString()}</span>
												)}
											</button>
										))}
									</div>
								</div>
								<div className="toolbar-row">
									<Input
										type="search"
										className="toolbar-search"
										placeholder="Search CVE, GHSA, vendor, product, or note…"
										aria-label="Search advisory feed"
										spellCheck={false}
										value={searchInput}
										onChange={(e) => {
											setFeedOffset(0);
											setSearchInput(e.target.value);
										}}
									/>
									<select
										className="input"
										aria-label="Filter feed by source mirror"
										value={sourceFilter}
										onChange={(e) => updateParams({ source: e.target.value || null })}
									>
										<option value="">All mirrors</option>
										{(feedSourceFacets.length > 0
											? feedSourceFacets
											: allSources.map((s) => ({
													key: s.key,
													name: s.name,
													item_count: s.item_count,
												}))
										).map((src) => (
											<option key={src.key} value={src.key}>
												{src.name} ({src.item_count.toLocaleString()})
											</option>
										))}
									</select>
									<button
										type="button"
										className="facet-chip"
										aria-pressed={matchedOnly}
										onClick={() => updateParams({ matched: matchedOnly ? null : "true" })}
									>
										<span>Matched in repos</span>
										{feedSummary && (
											<span className="facet-count">
												{feedSummary.matched_items.toLocaleString()}
											</span>
										)}
									</button>
									<select
										className="input"
										aria-label="Sort advisory feed"
										value={feedSort}
										onChange={(e) => {
											setFeedOffset(0);
											setFeedSort(e.target.value as FeedSort);
										}}
									>
										<option value="recent">Sort: Most recent</option>
										<option value="impact">Sort: Repo impact</option>
										<option value="due_date">Sort: KEV due date</option>
										<option value="epss">Sort: Highest EPSS</option>
										<option value="id">Sort: Advisory ID</option>
									</select>
									{feedFiltersActive && (
										<Button
											size="sm"
											variant="ghost"
											onClick={() => {
												setFeedOffset(0);
												setFeedSort("recent");
												setSearchInput("");
												updateParams({ source: null, kind: null, matched: null, q: null });
											}}
										>
											Reset
										</Button>
									)}
								</div>
							</div>

							{feedItems.length === 0 ? (
								<EmptyState
									title="No mirrored records match"
									hint="Sync upstream mirrors from Sources & mirrors or adjust your filters."
								/>
							) : (
								<Table<FeedItem>
									testId="advisory-feed-table"
									rows={feedItems}
									rowKey={(item) => item.id}
									minWidth={0}
									columns={[
										{
											key: "advisory",
											label: "Advisory",
											primary: true,
											render: (item) => {
												const headline = feedItemHeadline(item);
												return (
													<>
														<div className="row-actions">
															<button
																type="button"
																className="link mono text-left bg-transparent border-0 p-0 cursor-pointer"
																onClick={() => setInspectedFeedItem(item)}
															>
																{item.external_id}
															</button>
															{item.kev_exploited && <Tag tone="err">KEV</Tag>}
														</div>
														{headline && (
															<div className="cell-sub max-w-[44ch]" title={headline}>
																{headline}
															</div>
														)}
														{item.aliases.length > 0 && (
															<div className="cell-sub mono max-w-[44ch]">
																{item.aliases.slice(0, 3).join(" · ")}
																{item.aliases.length > 3 ? ` +${item.aliases.length - 3}` : ""}
															</div>
														)}
													</>
												);
											},
										},
										{
											key: "source",
											label: "Source & origin",
											render: (item) => {
												const originHref = safeHttpURL(item.source_upstream_url);
												return (
													<>
														<div className="cell-main">{item.source_name || item.source_key}</div>
														<div className="cell-sub max-w-[30ch]">
															{originHref ? (
																<a
																	className="link text-(--text-2) inline-flex items-center gap-1"
																	href={originHref}
																	target="_blank"
																	rel="noreferrer"
																	title={originHref}
																>
																	{hostLabel(originHref)}
																	<ExternalLink size={11} strokeWidth={1.8} aria-hidden="true" />
																</a>
															) : (
																<span>{item.source_key}</span>
															)}
															{item.source_license ? ` · ${item.source_license}` : ""}
														</div>
													</>
												);
											},
										},
										{
											key: "impact",
											label: "Signal & impact",
											render: (item) => (
												<div className="stack-xs">
													<div className="row-actions">
														{item.severity && <Severity value={item.severity} />}
														{item.epss_score !== null && item.epss_score !== undefined && (
															<EPSSMeter
																score={item.epss_score}
																percentile={item.epss_percentile}
																compact
															/>
														)}
													</div>
													<div>
														{item.matched_findings > 0 ? (
															<Link
																className="tag"
																data-tone="warn"
																to={`/vulnerabilities?q=${encodeURIComponent(item.external_id)}`}
															>
																{item.matched_projects}{" "}
																{item.matched_projects === 1 ? "repo" : "repos"} ·{" "}
																{item.matched_findings}{" "}
																{item.matched_findings === 1 ? "finding" : "findings"}
															</Link>
														) : (
															<span className="muted text-[12px]">Not in repos</span>
														)}
													</div>
												</div>
											),
										},
										{
											key: "updated",
											label: "Updated",
											align: "right" as const,
											nowrap: true,
											render: (item) => (
												<div className="actions-row">
													<span className="text-[12.5px]">
														{item.due_date ? (
															<>
																<span className="muted">due </span>
																<Time value={item.due_date} />
															</>
														) : (
															<Time value={item.upstream_modified_at || item.date_added} />
														)}
													</span>
													<Button
														size="sm"
														variant="ghost"
														data-testid={`inspect-feed-${item.external_id}`}
														onClick={() => setInspectedFeedItem(item)}
													>
														<Eye size={13} strokeWidth={1.8} aria-hidden="true" />
														Inspect
													</Button>
												</div>
											),
										},
									]}
								/>
							)}
						</Card>
					)}
				</>
			)}

			{activeTab === "mirrors" && osvMirrorQuery.data && (
				<Card
					title="Local OSV Mirror"
					sub="Customer-local OSV index — records stay on this instance"
					testId="osv-mirror-card"
					actions={
						<Tag tone={osvMirrorQuery.data.enabled ? "ok" : "outline"}>
							{osvMirrorQuery.data.enabled ? "enabled" : "disabled"}
						</Tag>
					}
				>
					<div className="pad stack-sm">
						<KV
							rows={[
								["Export source", <code key="src">{osvMirrorQuery.data.source || "—"}</code>],
								[
									"Sync interval",
									`${Math.round(osvMirrorQuery.data.interval_seconds / 3600)}h (${osvMirrorQuery.data.interval_seconds.toLocaleString()}s) · full refresh ${Math.round(osvMirrorQuery.data.full_refresh_seconds / 86400)}d`,
								],
							]}
						/>
						{osvMirrorQuery.data.ecosystems.length === 0 ? (
							<p className="note">No OSV ecosystems mirrored yet.</p>
						) : (
							<Table<OSVMirror["ecosystems"][number]>
								rows={osvMirrorQuery.data.ecosystems}
								rowKey={(r) => r.ecosystem}
								minWidth={0}
								columns={[
									{
										key: "eco",
										label: "Ecosystem",
										primary: true,
										render: (r) => (
											<>
												<span className="cell-main">{ecosystemLabel(r.ecosystem)}</span>
												<div className="cell-sub">
													<code>{r.ecosystem}</code>
													{!r.configured ? " · not currently configured" : ""}
												</div>
											</>
										),
									},
									{
										key: "status",
										label: "Status",
										nowrap: true,
										render: (r) => (
											<StatusTag
												status={
													r.status === "ready"
														? "succeeded"
														: r.status === "running"
															? "running"
															: r.status === "failed"
																? "failed"
																: "pending"
												}
												label={r.status}
											/>
										),
									},
									{
										key: "records",
										label: "Records",
										nowrap: true,
										render: (r) => <span className="num">{r.record_count.toLocaleString()}</span>,
									},
									{
										key: "skipped",
										label: "Skipped",
										nowrap: true,
										render: (r) => <span className="num">{r.skipped_count.toLocaleString()}</span>,
									},
									{
										key: "cursor",
										label: "Cursor / last sync",
										render: (r) => (
											<>
												<div>
													cursor <Time value={r.cursor_modified} />
												</div>
												<div className="cell-sub">
													synced <Time value={r.last_synced_at} />
													{r.bootstrapped_at ? ` · bootstrapped ` : ""}
													{r.bootstrapped_at && <Time value={r.bootstrapped_at} />}
												</div>
												{r.last_error && (
													<div className="cell-sub wrap errtext">{r.last_error}</div>
												)}
											</>
										),
									},
								]}
							/>
						)}
					</div>
				</Card>
			)}
			{activeTab === "mirrors" && (
				<div className="grid-2" data-testid="intelligence-sources-grid">
					{allSources.map((source) => (
						<SourceCard
							key={source.key}
							source={source}
							canSync={canManage}
							pending={sync.isPending || syncAll.isPending}
							onSync={(key) => sync.mutate(key)}
							onBrowseFeed={(key, defaultKind) =>
								updateParams({
									tab: "feed",
									source: key,
									kind: defaultKind === "advisories" ? null : defaultKind,
								})
							}
						/>
					))}
				</div>
			)}

			{activeTab === "policy" && (
				<SeverityPolicyCard
					policy={policyQuery.data?.policy}
					isLoading={policyQuery.isLoading}
					error={policyQuery.error instanceof Error ? policyQuery.error : null}
					canEdit={user?.role === "admin" || user?.role === "owner"}
					onChanged={() => {
						void qc.invalidateQueries({ queryKey: ["intelligence-policy"] });
						void qc.invalidateQueries({ queryKey: ["intelligence-matches"] });
					}}
				/>
			)}

			<SlideDrawer
				open={inspectedMatch !== null}
				onClose={() => setInspectedMatch(null)}
				testId="match-inspector-drawer"
				title={
					inspectedMatch ? (
						<span className="inline-flex items-center gap-2 flex-wrap">
							<span className="mono">{inspectedMatch.vulnerability_id}</span>
							<Severity value={inspectedMatch.effective_severity} />
							{inspectedMatch.kev_exploited && <Tag tone="err">CISA KEV</Tag>}
						</span>
					) : (
						"Match inspector"
					)
				}
				subtitle={
					inspectedMatch && (
						<>
							<Link className="link" to={`/projects/${inspectedMatch.project_id}`}>
								{inspectedMatch.project_name}
							</Link>{" "}
							·{" "}
							<code>
								{inspectedMatch.package_name}@{inspectedMatch.package_version}
							</code>{" "}
							· <code className="path">{inspectedMatch.source_path}</code>
						</>
					)
				}
			>
				{inspectedMatch && (
					<>
						<div className="figures">
							<div className="figure">
								<span>Priority score</span>
								<strong className="figure-text">
									<div className="score-gauge" data-sev={inspectedMatch.effective_severity}>
										<strong className="num text-[14px]">{inspectedMatch.priority_score}</strong>
										<span className="score-track" aria-hidden="true">
											<span
												className="score-fill block"
												style={{
													width: `${Math.min(100, Math.max(4, inspectedMatch.priority_score))}%`,
												}}
											/>
										</span>
									</div>
								</strong>
							</div>
							<div className="figure">
								<span>Effective severity</span>
								<strong className="figure-text">
									<Severity value={inspectedMatch.effective_severity} />
								</strong>
							</div>
							<div className="figure">
								<span>Scanner severity</span>
								<strong className="figure-text">
									<Severity value={inspectedMatch.severity} />
								</strong>
							</div>
							<div className="figure">
								<span>EPSS probability</span>
								<strong className="figure-text">
									<EPSSMeter
										score={inspectedMatch.max_epss}
										percentile={inspectedMatch.max_epss_percentile}
									/>
								</strong>
							</div>
						</div>

						{inspectedMatch.summary && <p className="note">{inspectedMatch.summary}</p>}

						<div className="row-actions">
							<ButtonLink
								size="sm"
								variant="primary"
								to={`/vulnerabilities?q=${encodeURIComponent(inspectedMatch.vulnerability_id)}`}
							>
								Triage in Vulnerabilities
							</ButtonLink>
							<ButtonLink size="sm" to={`/scans/${inspectedMatch.scan_request_id}`}>
								Inspect scan
							</ButtonLink>
							<ButtonLink size="sm" to={`/projects/${inspectedMatch.project_id}`}>
								Repository
							</ButtonLink>
						</div>

						{inspectedMatch.score_breakdown.length > 0 && (
							<div className="stack-xs">
								<div className="section-label">Score breakdown</div>
								<KV
									rows={inspectedMatch.score_breakdown.map((f) => [
										f.factor.replaceAll("_", " "),
										<span key={f.factor} className="num">
											+{f.points} · <span className="muted">{f.detail}</span>
										</span>,
									])}
								/>
							</div>
						)}

						{inspectedMatch.priority_explanation.length > 0 && (
							<div className="stack-xs">
								<div className="section-label">Priority rationale</div>
								<ul className="list">
									{inspectedMatch.priority_explanation.map((line) => (
										<li key={line} className="list-row">
											<span className="note">{line}</span>
										</li>
									))}
								</ul>
							</div>
						)}

						<div className="stack-xs">
							<div className="section-label">
								Matched intelligence signals ({inspectedMatch.signals.length})
							</div>
							<div>
								{inspectedMatch.signals.map((signal) => {
									const evidenceHref = safeHttpURL(signal.evidence_url);
									const refLinks = (signal.reference_urls ?? [])
										.map((u) => safeHttpURL(u))
										.filter((u): u is string => u !== null);
									return (
										<div key={`${signal.source_key}-${signal.external_id}`} className="drawer-item">
											<div className="row-actions">
												<strong>{signal.source_name || signal.source_key}</strong>
												<code className="muted text-[12px]">{signal.external_id}</code>
												<span className="muted text-[12px]">
													{signal.confidence.replaceAll("_", " ")}
												</span>
												{signal.kev_exploited && <Tag tone="err">KEV exploited</Tag>}
											</div>
											{signal.vulnerability_name && (
												<div className="text-[13px] font-medium">{signal.vulnerability_name}</div>
											)}
											{signal.due_date && (
												<div className="cell-sub wrap">
													Remediation due: <Time value={signal.due_date} />
												</div>
											)}
											{signal.required_action && (
												<div className="note">{signal.required_action}</div>
											)}
											<div className="row-actions">
												{evidenceHref && (
													<a
														className="link text-[12.5px] inline-flex items-center gap-1"
														href={evidenceHref}
														target="_blank"
														rel="noreferrer"
													>
														Source evidence ({signal.source_key})
														<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
													</a>
												)}
												{refLinks.map((refHref) => (
													<a
														key={refHref}
														className="link text-[12.5px] inline-flex items-center gap-1"
														href={refHref}
														target="_blank"
														rel="noreferrer"
														title={refHref}
													>
														{hostLabel(refHref)}
														<ExternalLink size={11} strokeWidth={1.8} aria-hidden="true" />
													</a>
												))}
											</div>
										</div>
									);
								})}
							</div>
						</div>
					</>
				)}
			</SlideDrawer>

			<FeedItemInspectorDrawer
				item={inspectedFeedItem}
				onClose={() => setInspectedFeedItem(null)}
			/>
		</>
	);
}
