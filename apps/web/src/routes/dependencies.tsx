import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Boxes } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { compactVersion } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import { Severity } from "../components/findings";
import { BlastRadiusBar, EcosystemSpectrum } from "../components/telemetry";
import {
	Button,
	Card,
	EmptyState,
	Input,
	PageHeader,
	PageLoading,
	Pager,
	Table,
	Tag,
	Time,
} from "../components/ui";

type IndexResponse = ResponseOf<"/dependency-index", "get">;
type IndexEntry = IndexResponse["entries"][number];
const PAGE = 25;

export function DependenciesPage() {
	const [q, setQ] = useState("");
	const debouncedQ = useDebouncedValue(q.trim(), 220);
	const [ecosystem, setEcosystem] = useState("");
	const [vulnerableOnly, setVulnerableOnly] = useState(false);
	const [sortBy, setSortBy] = useState<"projects" | "vulns" | "occurrences" | "name">("projects");
	const [offset, setOffset] = useState(0);

	const params = new URLSearchParams({
		limit: String(PAGE),
		offset: String(offset),
		sort: sortBy,
	});
	if (debouncedQ) params.set("q", debouncedQ);
	if (ecosystem) params.set("ecosystem", ecosystem);
	if (vulnerableOnly) params.set("vulnerable_only", "true");

	const query = useQuery({
		queryKey: ["dependency-index", debouncedQ, ecosystem, vulnerableOnly, sortBy, offset],
		queryFn: () => api.get<IndexResponse>(`/dependency-index?${params}`),
	});

	if (query.isLoading && !query.data) return <PageLoading />;

	const entries = query.data?.entries ?? [];
	const total = query.data?.page.total ?? 0;
	const summary = query.data?.summary;
	const ecoItems = (summary?.ecosystems ?? []).map((e) => ({
		ecosystem: e.ecosystem,
		count: e.packages,
		vulnerable: e.vulnerable,
	}));
	const maxProjects = Math.max(1, ...entries.map((e) => e.project_count));

	return (
		<>
			<PageHeader
				title="Dependencies"
				desc="Cross-repository package blast radius from active inventory snapshots, joined with live vulnerability state."
				meta={
					summary && (
						<>
							<Tag tone="outline">
								<span className="num">{summary.total_packages.toLocaleString()}</span> unique
								versions
							</Tag>
							{summary.vulnerable_packages > 0 && (
								<Tag tone="err">
									<span className="num">{summary.vulnerable_packages.toLocaleString()}</span>{" "}
									vulnerable
								</Tag>
							)}
						</>
					)
				}
			/>

			<Card
				title="Ecosystem distribution & blast radius"
				sub={
					ecosystem
						? `Filtered to ${ecosystem} · ${total.toLocaleString()} matching packages`
						: `${total.toLocaleString()} matching packages`
				}
				actions={<Pager offset={offset} total={total} page={PAGE} onChange={setOffset} />}
			>
				<div className="card-toolbar">
					{ecoItems.length > 0 && (
						<EcosystemSpectrum
							items={ecoItems}
							active={ecosystem}
							unitLabel="packages"
							onSelect={(next) => {
								setOffset(0);
								setEcosystem(next);
							}}
						/>
					)}
					<div className="inline-controls">
						<Input
							type="search"
							className="w-72 max-w-full"
							value={q}
							onChange={(event) => {
								setOffset(0);
								setQ(event.target.value);
							}}
							placeholder="Search package, namespace, or PURL…"
							aria-label="Dependency search"
							spellCheck={false}
						/>
						<select
							className="input"
							value={sortBy}
							onChange={(event) => {
								setOffset(0);
								setSortBy(event.target.value as "projects" | "vulns" | "occurrences" | "name");
							}}
							aria-label="Sort dependencies"
						>
							<option value="projects">Sort: Blast radius</option>
							<option value="vulns">Sort: Vulnerabilities</option>
							<option value="occurrences">Sort: Occurrences</option>
							<option value="name">Sort: Package A-Z</option>
						</select>
						<button
							type="button"
							className="facet-chip"
							aria-pressed={vulnerableOnly}
							data-testid="deps-vulnerable-toggle"
							onClick={() => {
								setOffset(0);
								setVulnerableOnly((prev) => !prev);
							}}
						>
							<span>Vulnerable only</span>
							{summary && (
								<span className="facet-count">{summary.vulnerable_packages.toLocaleString()}</span>
							)}
						</button>
						{(ecosystem || debouncedQ || vulnerableOnly) && (
							<Button
								size="sm"
								variant="ghost"
								onClick={() => {
									setOffset(0);
									setQ("");
									setEcosystem("");
									setVulnerableOnly(false);
								}}
							>
								Clear filters
							</Button>
						)}
					</div>
				</div>

				{query.isError ? (
					<EmptyState
						title="Package index unavailable"
						hint="The control plane could not read the cross-repository dependency index."
					/>
				) : entries.length === 0 ? (
					<EmptyState
						icon={<Boxes size={18} strokeWidth={1.6} aria-hidden="true" />}
						title="No matching indexed dependencies"
						hint="Adjust filters or ensure inventory parsing has completed for active repositories."
					/>
				) : (
					<Table<IndexEntry>
						rows={entries}
						rowKey={(entry) => entry.package.id}
						minWidth={0}
						columns={[
							{
								key: "package",
								label: "Package",
								primary: true,
								render: (entry) => (
									<>
										<div className="cell-main wrap-break-word">
											{entry.package.namespace ? `${entry.package.namespace}/` : ""}
											{entry.package.name}{" "}
											{entry.package.version ? (
												<code title={entry.package.version}>
													{compactVersion(entry.package.version)}
												</code>
											) : (
												<span className="muted text-[12px]">manifest range</span>
											)}
										</div>
										<div className="cell-sub max-w-[44ch]">
											<Tag tone="outline">{entry.package.ecosystem}</Tag>{" "}
											<code className="mono" title={entry.package.purl}>
												{entry.package.purl}
											</code>
										</div>
									</>
								),
							},
							{
								key: "security",
								label: "Security",
								nowrap: true,
								render: (entry) => {
									const fullPkgName = entry.package.namespace
										? `${entry.package.namespace}/${entry.package.name}`
										: entry.package.name;
									return entry.vuln_count > 0 ? (
										<Link
											className="row-actions"
											to={`/vulnerabilities?q=${encodeURIComponent(fullPkgName)}&ecosystem=${encodeURIComponent(entry.package.ecosystem)}`}
										>
											<Severity value={entry.max_severity} />
											<Tag tone="outline">
												{entry.vuln_count} {entry.vuln_count === 1 ? "CVE" : "CVEs"}
											</Tag>
											{entry.kev_exploited && <Tag tone="err">KEV</Tag>}
										</Link>
									) : (
										<span className="muted text-[12px]">clean</span>
									);
								},
							},
							{
								key: "blast",
								label: "Blast radius",
								render: (entry) => (
									<div className="stack-xs">
										<BlastRadiusBar
											count={entry.project_count}
											max={maxProjects}
											occurrences={entry.occurrences}
										/>
										<div className="row-actions text-[12.5px]">
											{entry.project_names.slice(0, 3).map((name, idx) => {
												const pid = entry.project_ids[idx];
												return (
													<Link
														key={pid ?? name}
														className="link"
														to={pid ? `/projects/${pid}` : "/projects"}
													>
														{name}
													</Link>
												);
											})}
											{entry.project_names.length > 3 && (
												<span className="muted">+{entry.project_names.length - 3} more</span>
											)}
										</div>
									</div>
								),
							},
							{
								key: "updated",
								label: "Updated",
								nowrap: true,
								render: (entry) => <Time value={entry.last_updated_at} />,
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
