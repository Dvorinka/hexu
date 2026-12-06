import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { RefreshCw } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { Severity } from "../components/findings";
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
const PAGE = 100;

const FLOOR_OPTIONS: { value: SeverityFloor; label: string }[] = [
	{ value: "", label: "No escalation floor" },
	{ value: "CRITICAL", label: "CRITICAL" },
	{ value: "HIGH", label: "HIGH" },
	{ value: "MEDIUM", label: "MEDIUM" },
	{ value: "LOW", label: "LOW" },
];

function epss(value: number | null) {
	return value === null ? (
		<span className="muted">not scored</span>
	) : (
		<code className="num">{value.toFixed(3)}</code>
	);
}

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
	const [offset, setOffset] = useState(0);
	const [matchMode, setMatchMode] = useState<"all" | "kev" | "high_epss" | "crit_high">("all");
	const [matchQuery, setMatchQuery] = useState("");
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
		queryKey: ["intelligence-matches", offset],
		queryFn: () => api.get<Matches>(`/intelligence/matches?limit=${PAGE}&offset=${offset}`),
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
	if (sources.isLoading) return <PageLoading />;
	const allSources = sources.data?.sources ?? [];
	const idleSourceKeys = allSources
		.filter((s) => s.status !== "queued" && s.status !== "running")
		.map((s) => s.key);
	const syncedSources = allSources.filter((s) => s.status === "succeeded").length;
	const indexedAdvisories = allSources.reduce((acc, s) => acc + s.item_count, 0);
	const canManage = user?.role === "admin" || user?.role === "owner";

	const rows = matches.data?.matches ?? [];
	const total = matches.data?.page.total ?? 0;
	const epssThreshold = policyQuery.data?.policy?.epss_high_threshold ?? 0.5;
	const needle = matchQuery.trim().toLowerCase();
	const filteredRows = rows.filter((m) => {
		if (matchMode === "kev" && !m.kev_exploited) return false;
		if (matchMode === "high_epss" && (m.max_epss === null || m.max_epss < epssThreshold)) {
			return false;
		}
		if (
			matchMode === "crit_high" &&
			m.effective_severity !== "CRITICAL" &&
			m.effective_severity !== "HIGH"
		) {
			return false;
		}
		if (
			needle &&
			!m.vulnerability_id.toLowerCase().includes(needle) &&
			!m.package_name.toLowerCase().includes(needle) &&
			!m.project_name.toLowerCase().includes(needle)
		) {
			return false;
		}
		return true;
	});

	return (
		<>
			<PageHeader
				title="Intelligence"
				desc="Customer-local KEV, EPSS, OSV, GHSA, NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, PyPA Advisory Database, and optional research mirrors matched deterministically against latest scan findings."
				actions={
					canManage && (
						<Button
							size="sm"
							variant="primary"
							disabled={syncAll.isPending || idleSourceKeys.length === 0}
							onClick={() => syncAll.mutate(idleSourceKeys)}
						>
							<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
							{syncAll.isPending ? "Queuing syncs…" : "Sync all mirrors"}
						</Button>
					)
				}
			/>
			<Stats label="Intelligence mirror summary">
				<Stat
					label="Synced mirrors"
					value={`${syncedSources}/${allSources.length}`}
					tone={syncedSources > 0 ? "ok" : undefined}
				/>
				<Stat label="Indexed advisories" value={indexedAdvisories} />
				<Stat label="Matched findings" value={total} tone={total > 0 ? "warn" : undefined} />
				<Stat
					label="Observed exploitation"
					value={rows.filter((m) => m.kev_exploited).length}
					tone={rows.some((m) => m.kev_exploited) ? "err" : undefined}
				/>
			</Stats>
			{(sync.isError || syncAll.isError) && (
				<Notice tone="err">{(sync.error ?? syncAll.error)?.message}</Notice>
			)}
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
			{matches.isLoading && <PageLoading />}
			{matches.isError && (
				<Card>
					<EmptyState
						title="Intelligence matches unavailable"
						hint="The control plane could not read the deterministic match index."
					/>
				</Card>
			)}
			{matches.data && (
				<>
					<Stats label="Match summary">
						<Stat label="Matched findings" value={total} tone={total > 0 ? "warn" : "ok"} />
						<Stat
							label="Observed exploitation"
							value={rows.filter((m) => m.kev_exploited).length}
							tone={rows.some((m) => m.kev_exploited) ? "err" : undefined}
						/>
						<Stat label="EPSS scored" value={rows.filter((m) => m.max_epss !== null).length} />
						<Stat label="Evidence scope" value="Latest scans" />
					</Stats>
					<Card
						title="Prioritized matches"
						sub={
							filteredRows.length === rows.length
								? `${total} deterministic matches`
								: `${filteredRows.length} shown on page (${total} total)`
						}
						actions={
							<div className="projects-toolbar">
								<Segmented<"all" | "kev" | "high_epss" | "crit_high">
									label="Filter matches by risk signal"
									value={matchMode}
									onChange={setMatchMode}
									options={[
										{ id: "all", label: "All", count: rows.length },
										{ id: "kev", label: "KEV", count: rows.filter((m) => m.kev_exploited).length },
										{
											id: "high_epss",
											label: "High EPSS",
											count: rows.filter((m) => m.max_epss !== null && m.max_epss >= epssThreshold)
												.length,
										},
										{
											id: "crit_high",
											label: "Crit/High",
											count: rows.filter(
												(m) =>
													m.effective_severity === "CRITICAL" || m.effective_severity === "HIGH",
											).length,
										},
									]}
								/>
								<Input
									type="search"
									className="w-48"
									placeholder="Filter CVE, pkg, repo…"
									aria-label="Filter intelligence matches"
									spellCheck={false}
									value={matchQuery}
									onChange={(e) => setMatchQuery(e.target.value)}
								/>
								<Pager offset={offset} total={total} page={PAGE} onChange={setOffset} />
							</div>
						}
					>
						{filteredRows.length === 0 ? (
							<EmptyState
								title={rows.length === 0 ? "No intelligence matches" : "No matches pass filter"}
								hint={
									rows.length === 0
										? "This can mean no scan finding IDs or aliases match synchronized KEV, EPSS, OSV, GHSA, NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, PyPA Advisory Database, or research feeds. It does not prove repositories are clean."
										: "Clear the search box or switch the signal filter tab."
								}
							/>
						) : (
							<Table<Match>
								rows={filteredRows}
								rowKey={(m) => m.scan_finding_id}
								minWidth={1060}
								columns={[
									{
										key: "risk",
										label: "Prioritization",
										primary: true,
										render: (m) => (
											<>
												<div className="actions-row">
													<Tag tone="outline">score {m.priority_score}/100</Tag>
													<Tag tone={likelihoodTone(m.exploitation_likelihood)}>
														{m.exploitation_likelihood.replaceAll("_", " ")}
													</Tag>
													<Severity value={m.effective_severity} />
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
												<Link className="link mono" to={`/scans/${m.scan_request_id}`}>
													{m.vulnerability_id}
												</Link>
												<div className="cell-sub" title={m.summary}>
													{m.summary}
												</div>
												<Severity value={m.severity} />
											</>
										),
									},
									{
										key: "package",
										label: "Package / project",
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
											<>
												{epss(m.max_epss)}
												{m.max_epss_percentile !== null && (
													<div className="cell-sub">
														p{(m.max_epss_percentile * 100).toFixed(1)}
													</div>
												)}
											</>
										),
									},
									{
										key: "kev",
										label: "KEV",
										render: (m) =>
											m.kev_exploited ? (
												<StatusTag status="failed" label="exploited" />
											) : (
												<span className="muted">not listed</span>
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
				</>
			)}
		</>
	);
}
