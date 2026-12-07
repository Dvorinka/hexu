import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { RefreshCw } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { useDebouncedValue } from "../lib/hooks";
import { Severity } from "../components/findings";
import { EPSSMeter } from "../components/telemetry";
import {
	Button,
	Card,
	EmptyState,
	Input,
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Segmented,
	Stat,
	Stats,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../components/ui";
import { useAuth } from "../lib/auth";

type Sources = ResponseOf<"/intelligence/sources", "get">;
type Matches = ResponseOf<"/intelligence/matches", "get">;
type PolicyResponse = ResponseOf<"/intelligence/policy", "get">;
type SeverityPolicy = PolicyResponse["policy"];
type SeverityFloor = SeverityPolicy["kev_min_severity"];
type Source = Sources["sources"][number];
type Match = Matches["matches"][number];
const PAGE = 50;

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

function distributionTone(cls: Source["redistribution_class"]): "ok" | "live" | "warn" {
	if (cls === "green") return "ok";
	if (cls === "attribution") return "live";
	return "warn";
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

function SourceCard({
	source,
	canSync,
	onSync,
	pending,
}: {
	source: Source;
	canSync: boolean;
	onSync: (key: string) => void;
	pending: boolean;
}) {
	const active = source.status === "queued" || source.status === "running";
	const action = canSync ? (
		<Button size="sm" disabled={pending || active} onClick={() => onSync(source.key)}>
			<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
			{active ? "Syncing…" : "Sync"}
		</Button>
	) : undefined;
	const rows: [string, ReactNode][] = [
		["Attribution", source.attribution],
		[
			"Distribution",
			<Tag key="dist" tone={distributionTone(source.redistribution_class)}>
				{source.redistribution_class.replaceAll("_", " ")}
			</Tag>,
		],
	];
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

export function IntelligencePage() {
	const { user } = useAuth();
	const qc = useQueryClient();
	const [activeTab, setActiveTab] = useState<"matches" | "mirrors" | "policy">("matches");
	const [offset, setOffset] = useState(0);
	const [matchMode, setMatchMode] = useState<"all" | "kev" | "high_epss" | "crit_high">("all");
	const [matchQuery, setMatchQuery] = useState("");
	const debouncedQuery = useDebouncedValue(matchQuery.trim(), 220);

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
	const matches = useQuery({
		queryKey: ["intelligence-matches", matchMode, debouncedQuery, offset],
		queryFn: () => {
			const qs = new URLSearchParams({
				limit: String(PAGE),
				offset: String(offset),
				signal: matchMode,
			});
			if (debouncedQuery) qs.set("q", debouncedQuery);
			return api.get<Matches>(`/intelligence/matches?${qs.toString()}`);
		},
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
	const canManage = user?.role === "admin" || user?.role === "owner";

	const rows = matches.data?.matches ?? [];
	const total = matches.data?.page.total ?? 0;
	const summary = matches.data?.summary;
	const matchTotal = summary?.total ?? total;
	const kevCount = summary?.kev ?? 0;
	const highEPSSCount = summary?.high_epss ?? 0;
	const critHighCount = summary?.crit_high ?? 0;
	const epssScoredCount = summary?.epss_scored ?? 0;
	const epssThreshold = policyQuery.data?.policy?.epss_high_threshold ?? 0.5;

	return (
		<>
			<PageHeader
				title="Intelligence"
				desc="Customer-local KEV, EPSS, OSV, GHSA, NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious, and PyPA mirrors correlated deterministically against live findings."
				actions={
					<div className="projects-toolbar">
						<Segmented<"matches" | "mirrors" | "policy">
							label="Intelligence workspace tabs"
							value={activeTab}
							onChange={setActiveTab}
							options={[
								{ id: "matches", label: "Threat matches", count: matchTotal },
								{ id: "mirrors", label: "Mirrors", count: allSources.length },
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
				<Stat
					label="Observed exploitation (KEV)"
					value={kevCount}
					tone={kevCount > 0 ? "err" : undefined}
				/>
				<Stat
					label={`High EPSS (>= ${(epssThreshold * 100).toFixed(0)}%)`}
					value={highEPSSCount}
					tone={highEPSSCount > 0 ? "warn" : undefined}
				/>
				<Stat label="EPSS scored" value={epssScoredCount} />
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
								<div className="projects-toolbar">
									<Segmented<"all" | "kev" | "high_epss" | "crit_high">
										label="Filter matches by risk signal"
										value={matchMode}
										onChange={(next) => {
											setOffset(0);
											setMatchMode(next);
										}}
										options={[
											{ id: "all", label: "All", count: matchTotal },
											{ id: "kev", label: "KEV", count: kevCount },
											{ id: "high_epss", label: "High EPSS", count: highEPSSCount },
											{ id: "crit_high", label: "Crit/High", count: critHighCount },
										]}
									/>
									<Input
										type="search"
										className="w-52 max-w-full"
										placeholder="Search CVE, pkg, repo…"
										aria-label="Filter intelligence matches"
										spellCheck={false}
										value={matchQuery}
										onChange={(e) => {
											setOffset(0);
											setMatchQuery(e.target.value);
										}}
									/>
									<Pager offset={offset} total={total} page={PAGE} onChange={setOffset} />
								</div>
							}
						>
							{rows.length === 0 ? (
								<EmptyState
									title={matchTotal === 0 ? "No intelligence matches" : "No matches pass filter"}
									hint={
										matchTotal === 0
											? "No scan finding IDs or aliases currently match synchronized threat mirrors."
											: "Clear the search query or switch the signal filter tab."
									}
								/>
							) : (
								<Table<Match>
									rows={rows}
									rowKey={(m) => m.scan_finding_id}
									minWidth={980}
									columns={[
										{
											key: "risk",
											label: "Prioritization",
											primary: true,
											render: (m) => (
												<>
													<div className="row-actions">
														<div className="score-gauge" data-sev={m.effective_severity}>
															<strong className="num text-[13px]">{m.priority_score}</strong>
															<span className="score-track" aria-hidden="true">
																<span
																	className="score-fill block"
																	style={{
																		width: `${Math.min(100, Math.max(4, m.priority_score))}%`,
																	}}
																/>
															</span>
														</div>
														<Severity value={m.effective_severity} />
														<Tag tone={likelihoodTone(m.exploitation_likelihood)}>
															{m.exploitation_likelihood.replaceAll("_", " ")}
														</Tag>
													</div>
													<div className="cell-sub">{m.priority_explanation[0]}</div>
													{m.score_breakdown.length > 0 && (
														<div className="cell-sub mono">
															{m.score_breakdown
																.map((f) => `${f.factor.replaceAll("_", " ")} +${f.points}`)
																.join(" · ")}
														</div>
													)}
												</>
											),
										},
										{
											key: "vuln",
											label: "Vulnerability",
											render: (m) => (
												<>
													<div className="row-actions">
														<Link className="link mono" to={`/scans/${m.scan_request_id}`}>
															{m.vulnerability_id}
														</Link>
														<Severity value={m.severity} />
													</div>
													<div className="cell-sub" title={m.summary}>
														{m.summary}
													</div>
												</>
											),
										},
										{
											key: "package",
											label: "Package / repo",
											render: (m) => (
												<>
													<div className="cell-main">
														{m.package_name} <span className="muted">{m.package_version}</span>
													</div>
													<div className="cell-sub">
														<Link className="link" to={`/projects/${m.project_id}`}>
															{m.project_name}
														</Link>{" "}
														· <code>{m.source_path}</code>
													</div>
												</>
											),
										},
										{
											key: "epss",
											label: "EPSS",
											render: (m) => (
												<EPSSMeter score={m.max_epss} percentile={m.max_epss_percentile} />
											),
										},
										{
											key: "kev",
											label: "KEV",
											nowrap: true,
											render: (m) =>
												m.kev_exploited ? (
													<StatusTag status="failed" label="exploited" />
												) : (
													<span className="muted text-[12px]">—</span>
												),
										},
										{
											key: "evidence",
											label: "Match evidence",
											render: (m) => (
												<>
													{m.signals.map((signal) => {
														const evidenceHref = safeHttpURL(signal.evidence_url);
														const refLinks = (signal.reference_urls ?? [])
															.map((u) => safeHttpURL(u))
															.filter((u): u is string => u !== null)
															.slice(0, 2);
														return (
															<div
																key={`${signal.source_key}-${signal.external_id}`}
																className="cell-sub"
															>
																{evidenceHref ? (
																	<a
																		className="link font-semibold"
																		href={evidenceHref}
																		target="_blank"
																		rel="noreferrer"
																	>
																		{signal.source_key} ({signal.external_id})
																	</a>
																) : (
																	<b>{signal.source_key}</b>
																)}{" "}
																· {signal.confidence.replaceAll("_", " ")}
																{signal.due_date && (
																	<>
																		{" "}
																		· due <Time value={signal.due_date} />
																	</>
																)}
																{refLinks.length > 0 && (
																	<>
																		{" "}
																		·{" "}
																		{refLinks.map((refHref, idx) => (
																			<span key={refHref}>
																				{idx > 0 ? ", " : ""}
																				<a
																					className="link"
																					href={refHref}
																					target="_blank"
																					rel="noreferrer"
																					title={refHref}
																				>
																					{hostLabel(refHref)}
																				</a>
																			</span>
																		))}
																	</>
																)}
															</div>
														);
													})}
												</>
											),
										},
									]}
								/>
							)}
						</Card>
					)}
				</>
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
		</>
	);
}
