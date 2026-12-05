import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { Button, Card, EmptyState, Input, PageHeader, Tag, Time } from "../components/ui";

type IndexResponse = ResponseOf<"/dependency-index", "get">;
const PAGE = 100;

export function DependenciesPage() {
	const [q, setQ] = useState("");
	const [search, setSearch] = useState("");
	const [ecosystem, setEcosystem] = useState("");
	const [offset, setOffset] = useState(0);
	const params = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
	if (search) params.set("q", search);
	if (ecosystem) params.set("ecosystem", ecosystem);
	const query = useQuery({
		queryKey: ["dependency-index", search, ecosystem, offset],
		queryFn: () => api.get<IndexResponse>(`/dependency-index?${params}`),
	});
	const entries = query.data?.entries ?? [];
	const total = query.data?.page.total ?? 0;
	return (
		<>
			<PageHeader
				title="Dependencies"
				meta={<Tag tone="outline">cross-repository blast radius</Tag>}
			/>
			<Card
				title="Package index"
				sub="Exact package versions from the latest inventory snapshot of every active project"
			>
				<div className="pad stack-sm">
					<form
						className="inline-form"
						onSubmit={(event) => {
							event.preventDefault();
							setOffset(0);
							setSearch(q.trim());
						}}
					>
						<Input
							value={q}
							onChange={(event) => setQ(event.target.value)}
							placeholder="Search package, namespace, or PURL"
							aria-label="Dependency search"
						/>
						<select
							className="input"
							value={ecosystem}
							onChange={(event) => {
								setOffset(0);
								setEcosystem(event.target.value);
							}}
							aria-label="Ecosystem"
						>
							<option value="">all ecosystems</option>
							<option value="npm">npm</option>
							<option value="golang">Go</option>
							<option value="pypi">PyPI</option>
							<option value="cargo">Cargo</option>
						</select>
						<Button type="submit">Search</Button>
					</form>
					{query.isLoading ? (
						<p className="note">Loading package index.</p>
					) : entries.length === 0 ? (
						<EmptyState
							title="No indexed dependencies"
							hint="Inventory parsing must complete on at least one active project before blast radius can be calculated."
						/>
					) : (
						<div className="table-wrap">
							<table className="table">
								<thead>
									<tr>
										<th>Package</th>
										<th>Projects</th>
										<th>Occurrences</th>
										<th>Blast radius</th>
										<th>Updated</th>
									</tr>
								</thead>
								<tbody>
									{entries.map((entry) => (
										<tr key={entry.package.id}>
											<td>
												<div className="cell-main">
													<b>
														{entry.package.namespace ? `${entry.package.namespace}/` : ""}
														{entry.package.name}
													</b>
													<code>{entry.package.version}</code>
												</div>
												<div className="cell-sub">
													<Tag tone="outline">{entry.package.ecosystem}</Tag>{" "}
													<code>{entry.package.purl}</code>
												</div>
											</td>
											<td>
												<b>{entry.project_count}</b>
											</td>
											<td>{entry.occurrences}</td>
											<td>
												{entry.project_names.slice(0, 4).map((name) => (
													<div key={name}>
														<Link className="link" to="/projects">
															{name}
														</Link>
													</div>
												))}
												{entry.project_names.length > 4 && (
													<span className="muted">+{entry.project_names.length - 4} more</span>
												)}
											</td>
											<td>
												<Time value={entry.last_updated_at} />
											</td>
										</tr>
									))}
								</tbody>
							</table>
						</div>
					)}
					{total > PAGE && (
						<div className="pager">
							<Button
								size="sm"
								disabled={offset === 0}
								onClick={() => setOffset(Math.max(0, offset - PAGE))}
							>
								Previous
							</Button>
							<span>
								{offset + 1}–{Math.min(offset + PAGE, total)} of {total}
							</span>
							<Button
								size="sm"
								disabled={offset + PAGE >= total}
								onClick={() => setOffset(offset + PAGE)}
							>
								Next
							</Button>
						</div>
					)}
				</div>
			</Card>
		</>
	);
}
