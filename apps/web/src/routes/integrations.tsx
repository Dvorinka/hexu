import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import {
	Button,
	ButtonLink,
	Card,
	CopyButton,
	EmptyState,
	Notice,
	PageHeader,
	PageLoading,
	Stat,
	Stats,
	StatusTag,
	Table,
	Time,
} from "../components/ui";

type Connections = ResponseOf<"/connections", "get">;
type Connection = Connections["connections"][number];
type Apps = ResponseOf<"/github-app/status", "get">;
type Manifest = ResponseOf<"/github-app/manifest", "get">;
type Deliveries = ResponseOf<"/webhook-deliveries", "get">;
type Delivery = Deliveries["deliveries"][number];

export function IntegrationsPage() {
	const qc = useQueryClient();
	const connections = useQuery({
		queryKey: ["connections"],
		queryFn: () => api.get<Connections>("/connections"),
		refetchInterval: 10000,
	});
	const apps = useQuery({
		queryKey: ["github-apps"],
		queryFn: () => api.get<Apps>("/github-app/status"),
	});
	const deliveries = useQuery({
		queryKey: ["deliveries"],
		queryFn: () => api.get<Deliveries>("/webhook-deliveries?limit=8"),
		refetchInterval: 10000,
	});
	const manifest = useMutation({ mutationFn: () => api.get<Manifest>("/github-app/manifest") });
	const sync = useMutation({
		mutationFn: (id: string) => api.post(`/connections/${id}/sync`),
		onSuccess: () => qc.invalidateQueries(),
	});
	const disconnect = useMutation({
		mutationFn: (id: string) => api.delete(`/connections/${id}`),
		onSuccess: () => qc.invalidateQueries({ queryKey: ["connections"] }),
	});
	if (connections.isLoading) return <PageLoading />;
	const rows = connections.data?.connections ?? [];
	const deliveryRows = deliveries.data?.deliveries ?? [];
	const connected = rows.filter((c) => c.status === "connected").length;
	const errors = rows.filter((c) => c.status === "error").length;
	const pending = rows.filter((c) => c.status === "setup_pending" || !c.installation_id).length;
	const deliveryFailures = deliveryRows.filter((d) => d.status === "failed").length;
	const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost:18080";
	const connectCmd = `hexu connect --url ${origin}`;
	const standaloneCmd = "hexu ci scan . --fail-on high --sarif hexu.sarif --sbom hexu.cdx.json";
	const ghaSnippet = `- uses: Dvorinka/hexu@main\n  with:\n    upload: "true"\n    url: \${{ vars.HEXU_URL }}\n    token: \${{ secrets.HEXU_TOKEN }}\n    fail-on: "high"`;
	return (
		<>
			<PageHeader
				title="Integrations"
				desc="Least-privilege provider connections. Credentials are encrypted at rest and never rendered."
			/>
			<Stats label="Integration summary">
				<Stat label="Connections" value={rows.length} />
				<Stat label="Connected" value={connected} tone={connected > 0 ? "ok" : undefined} />
				<Stat label="Pending install" value={pending} tone={pending > 0 ? "warn" : undefined} />
				<Stat
					label="Errors / hook faults"
					value={`${errors}/${deliveryFailures}`}
					tone={errors + deliveryFailures > 0 ? "err" : undefined}
				/>
			</Stats>
			<Card title="CI/CD & CLI Quick-Connect" sub="Serverless or connected">
				<div className="pad stack-sm">
					<p className="note">
						Run <code>hexu ci scan</code> standalone in any pipeline with zero infrastructure, or
						connect the CLI via browser device auth to stream CI results, SARIF/SBOM evidence, and
						OpenVEX policy gates into this dashboard.
					</p>
					<div className="grid-2">
						<div className="stack-sm">
							<div className="flex items-center justify-between gap-2">
								<span className="text-[13px] font-medium">1. Authorize developer workstation</span>
								<CopyButton value={connectCmd} label="Copy" />
							</div>
							<pre className="pre">{connectCmd}</pre>
							<div>
								<ButtonLink to="/cli-auth" variant="primary" size="sm">
									Approve CLI device code
								</ButtonLink>
							</div>
						</div>
						<div className="stack-sm">
							<div className="flex items-center justify-between gap-2">
								<span className="text-[13px] font-medium">2. Standalone CI scan</span>
								<CopyButton value={standaloneCmd} label="Copy" />
							</div>
							<pre className="pre">{standaloneCmd}</pre>
							<div className="flex items-center justify-between gap-2 pt-1">
								<span className="text-[13px] font-medium">3. GitHub Actions workflow step</span>
								<CopyButton value={ghaSnippet} label="Copy" />
							</div>
							<pre className="pre">{ghaSnippet}</pre>
						</div>
					</div>
				</div>
			</Card>
			<div className="grid-2">
				<Card title="GitHub App setup" sub="Manifest flow">
					<div className="pad stack-sm">
						<p className="note">
							Creates a private GitHub App with read-only contents and metadata permissions.
							Pull-request write access is deliberately not requested until remediation exists.
						</p>
						{manifest.data ? (
							<form action={manifest.data.url} method="post" className="stack-sm">
								<input
									type="hidden"
									name="manifest"
									value={JSON.stringify(manifest.data.manifest)}
								/>
								<div>
									<Button variant="primary" type="submit">
										Create GitHub App
									</Button>
								</div>
								<p className="note">
									GitHub returns here, stores encrypted credentials, then asks which repositories to
									install on.
								</p>
							</form>
						) : (
							<div>
								<Button
									variant="primary"
									onClick={() => manifest.mutate()}
									disabled={manifest.isPending}
								>
									{manifest.isPending ? "Preparing…" : "Prepare GitHub App"}
								</Button>
							</div>
						)}
						{manifest.isError && <Notice tone="err">Could not prepare the manifest.</Notice>}
						{(apps.data?.apps ?? []).length > 0 && (
							<ul className="list">
								{(apps.data?.apps ?? []).map((a) => (
									<li className="list-row" key={a.id}>
										<span className="list-main">
											<span className="list-title">{a.slug}</span>
											<span className="list-sub">registered GitHub App</span>
										</span>
										<a
											className="link text-[13px]"
											href={a.html_url}
											target="_blank"
											rel="noreferrer"
										>
											Manage
										</a>
									</li>
								))}
							</ul>
						)}
					</div>
				</Card>
				<Card title="Connection health" sub="Live database state">
					{rows.length === 0 ? (
						<EmptyState
							title="No GitHub App registered"
							hint="Prepare the manifest flow to create and install an app."
						/>
					) : (
						<Table<Connection>
							rows={rows}
							rowKey={(c) => c.id}
							columns={[
								{
									key: "account",
									label: "Installation",
									primary: true,
									render: (c) => (
										<>
											<span className="cell-main">{c.account_login || "installation pending"}</span>
											<div className="cell-sub">
												{c.provider} · installation {c.installation_id ?? "not installed"} ·
												selection {c.repository_selection || "unknown"}
											</div>
											{c.error && <div className="cell-sub wrap errtext">{c.error}</div>}
										</>
									),
								},
								{
									key: "status",
									label: "Status",
									nowrap: true,
									render: (c) => <StatusTag status={c.status} />,
								},
								{
									key: "actions",
									label: "Actions",
									hideLabel: true,
									align: "right",
									render: (c) => (
										<span className="row-actions">
											<Button
												size="sm"
												onClick={() => sync.mutate(c.id)}
												disabled={!c.installation_id || sync.isPending}
											>
												Sync
											</Button>
											<Button
												size="sm"
												variant="danger"
												onClick={() => {
													if (window.confirm("Disconnect this provider installation?")) {
														disconnect.mutate(c.id);
													}
												}}
											>
												Disconnect
											</Button>
										</span>
									),
								},
							]}
						/>
					)}
				</Card>
			</div>
			<Card title="Recent webhook deliveries" sub="Signature-verified only">
				{deliveryRows.length === 0 ? (
					<EmptyState
						title="No verified webhook deliveries yet"
						hint="Push, repository and installation events appear here after the app is installed."
					/>
				) : (
					<Table<Delivery>
						rows={deliveryRows}
						rowKey={(d) => d.id}
						minWidth={680}
						columns={[
							{
								key: "event",
								label: "Event",
								primary: true,
								render: (d) => <code>{d.event}</code>,
							},
							{
								key: "status",
								label: "Status",
								nowrap: true,
								render: (d) => <StatusTag status={d.status} />,
							},
							{
								key: "received",
								label: "Received",
								nowrap: true,
								render: (d) => <Time value={d.received_at} />,
							},
							{
								key: "detail",
								label: "Detail",
								render: (d) => d.detail || <span className="muted">—</span>,
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
