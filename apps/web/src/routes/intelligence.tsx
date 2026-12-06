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
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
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
type Source = Sources["sources"][number];
type Match = Matches["matches"][number];
const PAGE = 100;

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

export function IntelligencePage() {
	const { user } = useAuth();
	const qc = useQueryClient();
	const [offset, setOffset] = useState(0);
	const sources = useQuery({
		queryKey: ["intelligence-sources"],
		queryFn: () => api.get<Sources>("/intelligence/sources"),
		refetchInterval: (q) =>
			q.state.data?.sources.some((s) => s.status === "queued" || s.status === "running")
				? 3000
				: 15000,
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
	if (sources.isLoading) return <PageLoading />;
	const rows = matches.data?.matches ?? [];
	const total = matches.data?.page.total ?? 0;
	return (
		<>
			<PageHeader
				title="Intelligence"
				desc="Customer-local KEV, EPSS, OSV, GHSA, and NVD mirrors matched deterministically against findings from each repository's latest succeeded scan. No intelligence is fabricated or bundled."
			/>
			{sync.isError && <Notice tone="err">{sync.error.message}</Notice>}
			<div className="grid-2">
				{(sources.data?.sources ?? []).map((source) => (
					<SourceCard
						key={source.key}
						source={source}
						canSync={user?.role === "admin" || user?.role === "owner"}
						pending={sync.isPending}
						onSync={(key) => sync.mutate(key)}
					/>
				))}
			</div>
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
						sub={`${total} deterministic matches`}
						actions={<Pager offset={offset} total={total} page={PAGE} onChange={setOffset} />}
					>
						{rows.length === 0 ? (
							<EmptyState
								title="No intelligence matches"
								hint="This can mean no scan finding IDs or aliases match synchronized KEV, EPSS, OSV, GHSA, or NVD records. It does not prove repositories are clean."
							/>
						) : (
							<Table<Match>
								rows={rows}
								rowKey={(m) => m.scan_finding_id}
								minWidth={1060}
								columns={[
									{
										key: "risk",
										label: "Exploitation",
										primary: true,
										render: (m) => (
											<>
												<Tag tone={likelihoodTone(m.exploitation_likelihood)}>
													{m.exploitation_likelihood.replaceAll("_", " ")}
												</Tag>
												<div className="cell-sub">{m.priority_explanation[0]}</div>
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
												{m.signals.map((signal) => (
													<div
														key={`${signal.source_key}-${signal.external_id}`}
														className="cell-sub"
													>
														<b>{signal.source_key}</b> · {signal.confidence.replaceAll("_", " ")}
														{signal.due_date && (
															<>
																{" "}
																· due <Time value={signal.due_date} />
															</>
														)}
													</div>
												))}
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
