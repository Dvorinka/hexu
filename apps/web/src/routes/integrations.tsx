import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
	Button,
	ButtonLink,
	Card,
	CopyButton,
	EmptyState,
	Input,
	Notice,
	PageHeader,
	PageLoading,
	Segmented,
	Stat,
	Stats,
	StatusTag,
	Table,
	Time,
} from "../components/ui";
import { APIError, api, type ResponseOf } from "../lib/api";

type Connections = ResponseOf<"/connections", "get">;
type Connection = Connections["connections"][number];
type OAuthProviders = ResponseOf<"/oauth/providers", "get">;
type ProviderConnectWrite = ResponseOf<"/connections/provider", "post">;
type Apps = ResponseOf<"/github-app/status", "get">;
type Manifest = ResponseOf<"/github-app/manifest", "get">;
type Deliveries = ResponseOf<"/webhook-deliveries", "get">;
type Delivery = Deliveries["deliveries"][number];

type TokenProvider = "gitlab" | "gitea" | "forgejo";

const PROVIDER_DEFAULTS: Record<
	TokenProvider,
	{
		label: string;
		defaultBaseURL: string;
		placeholderURL: string;
		tokenHint: string;
		envHint: string;
		webhookHeader: string;
	}
> = {
	gitlab: {
		label: "GitLab",
		defaultBaseURL: "https://gitlab.com",
		placeholderURL: "https://gitlab.com",
		tokenHint: "Personal or Group Access Token with read_api scope.",
		envHint: "HEXU_GITLAB_CLIENT_ID / HEXU_GITLAB_CLIENT_SECRET",
		webhookHeader: "X-Gitlab-Token",
	},
	gitea: {
		label: "Gitea",
		defaultBaseURL: "",
		placeholderURL: "https://gitea.example.com",
		tokenHint: "Personal Access Token with read:repository, read:user, and read:organization.",
		envHint: "HEXU_GITEA_URL / HEXU_GITEA_CLIENT_ID / HEXU_GITEA_CLIENT_SECRET",
		webhookHeader: "X-Gitea-Signature (HMAC-SHA256)",
	},
	forgejo: {
		label: "Forgejo",
		defaultBaseURL: "https://codeberg.org",
		placeholderURL: "https://codeberg.org",
		tokenHint: "Personal Access Token with read:repository and read:user scopes.",
		envHint: "HEXU_FORGEJO_URL / HEXU_FORGEJO_CLIENT_ID / HEXU_FORGEJO_CLIENT_SECRET",
		webhookHeader: "X-Forgejo-Signature (HMAC-SHA256)",
	},
};

export function IntegrationsPage() {
	const qc = useQueryClient();
	const [searchParams] = useSearchParams();
	const connectedParam = searchParams.get("connected");

	const [providerKind, setProviderKind] = useState<TokenProvider>("gitlab");
	const [baseURL, setBaseURL] = useState<string>(PROVIDER_DEFAULTS.gitlab.defaultBaseURL);
	const [token, setToken] = useState("");
	const [namespace, setNamespace] = useState("");
	const [issuedWebhook, setIssuedWebhook] = useState<ProviderConnectWrite | null>(null);

	const connections = useQuery({
		queryKey: ["connections"],
		queryFn: () => api.get<Connections>("/connections"),
		refetchInterval: 10000,
	});
	const oauthProviders = useQuery({
		queryKey: ["oauth-providers"],
		queryFn: () => api.get<OAuthProviders>("/oauth/providers"),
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
	const connectProvider = useMutation({
		mutationFn: () =>
			api.post<ProviderConnectWrite>("/connections/provider", {
				provider: providerKind,
				base_url: baseURL.trim(),
				token: token.trim(),
				external_namespace: namespace.trim(),
			}),
		onSuccess: (res) => {
			setIssuedWebhook(res);
			setToken("");
			qc.invalidateQueries({ queryKey: ["connections"] });
			qc.invalidateQueries({ queryKey: ["deliveries"] });
		},
	});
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
	const oauthStatus = (oauthProviders.data?.providers ?? []).find(
		(p) => p.provider === providerKind,
	);
	const providerMeta = PROVIDER_DEFAULTS[providerKind];

	const selectProvider = (next: TokenProvider) => {
		setProviderKind(next);
		connectProvider.reset();
		const serverBase = (oauthProviders.data?.providers ?? []).find(
			(p) => p.provider === next,
		)?.base_url;
		setBaseURL(serverBase || PROVIDER_DEFAULTS[next].defaultBaseURL);
	};

	const submitProvider = (e: FormEvent) => {
		e.preventDefault();
		connectProvider.mutate();
	};

	const connected = rows.filter((c) => c.status === "connected").length;
	const errors = rows.filter((c) => c.status === "error").length;
	const pending = rows.filter(
		(c) => c.status === "setup_pending" || (c.provider === "github" && !c.installation_id),
	).length;
	const deliveryFailures = deliveryRows.filter((d) => d.status === "failed").length;
	const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost:18080";
	const connectCmd = `hexu connect --url ${origin}`;
	const standaloneCmd = "hexu ci scan . --fail-on high --sarif hexu.sarif --sbom hexu.cdx.json";
	const ghaSnippet = `- uses: Dvorinka/hexu@main\n  with:\n    upload: "true"\n    url: \${{ vars.HEXU_URL }}\n    token: \${{ secrets.HEXU_TOKEN }}\n    fail-on: "high"`;
	return (
		<>
			<PageHeader
				title="Integrations"
				desc="Least-privilege GitHub, GitLab, Gitea, Forgejo, and CI/CD connections. Credentials are encrypted at rest and never rendered."
			/>
			{connectedParam && (
				<Notice tone="ok">
					Connected <strong>{connectedParam}</strong> via OAuth2. Initial repository synchronization
					has been queued.
				</Notice>
			)}
			{issuedWebhook && (
				<Notice tone="ok">
					<div className="stack-sm" data-testid="provider-webhook-notice">
						<div>
							Connected <strong>{issuedWebhook.connection.provider}</strong> account{" "}
							<code>{issuedWebhook.connection.account_login}</code>. Repository sync job queued.
						</div>
						<div className="secret-row">
							<span>
								Webhook URL: <code>{issuedWebhook.webhook_url}</code>
							</span>
							<CopyButton value={issuedWebhook.webhook_url} label="Copy URL" />
						</div>
						<div className="secret-row">
							<span>
								Webhook secret (shown once):{" "}
								<code data-testid="provider-webhook-secret">{issuedWebhook.webhook_secret}</code>
							</span>
							<CopyButton value={issuedWebhook.webhook_secret} label="Copy secret" />
						</div>
						<span className="note">
							Configure Push events with header{" "}
							<code>
								{PROVIDER_DEFAULTS[issuedWebhook.connection.provider as TokenProvider]
									?.webhookHeader ?? "signature header"}
							</code>
							.
						</span>
					</div>
				</Notice>
			)}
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
				<Card
					title="GitLab, Gitea & Forgejo"
					sub="Token or OAuth2"
					actions={
						<Segmented<TokenProvider>
							label="Select repository provider"
							value={providerKind}
							onChange={selectProvider}
							options={[
								{ id: "gitlab", label: "GitLab" },
								{ id: "gitea", label: "Gitea" },
								{ id: "forgejo", label: "Forgejo" },
							]}
						/>
					}
				>
					<form
						className="pad stack-sm"
						onSubmit={submitProvider}
						data-testid="provider-connect-form"
					>
						<p className="note">{providerMeta.tokenHint}</p>
						<div className="inline-form">
							<Input
								value={baseURL}
								onChange={(e) => setBaseURL(e.target.value)}
								placeholder={providerMeta.placeholderURL}
								aria-label="Provider instance base URL"
								type="url"
								spellCheck={false}
								required={providerKind !== "gitlab"}
							/>
							<Input
								value={namespace}
								onChange={(e) => setNamespace(e.target.value)}
								placeholder="Group / org filter (optional)"
								aria-label="Namespace or group filter"
								spellCheck={false}
								maxLength={200}
							/>
						</div>
						<div className="inline-form">
							<Input
								value={token}
								onChange={(e) => setToken(e.target.value)}
								placeholder={`${providerMeta.label} read-only access token`}
								aria-label="Provider access token"
								type="password"
								autoComplete="off"
								maxLength={512}
								required
							/>
							<Button type="submit" variant="primary" disabled={connectProvider.isPending}>
								{connectProvider.isPending ? "Verifying…" : `Connect ${providerMeta.label}`}
							</Button>
						</div>
						{connectProvider.isError && (
							<Notice tone="err">
								{connectProvider.error instanceof APIError
									? connectProvider.error.message
									: `Could not connect ${providerMeta.label}.`}
							</Notice>
						)}
						<div className="flex flex-wrap items-center justify-between gap-2 pt-1">
							{oauthStatus?.configured ? (
								<a className="btn btn-sm" href={`/api/v1/oauth/${providerKind}/start`}>
									Connect via {providerMeta.label} OAuth
								</a>
							) : (
								<span className="note">
									OAuth2 button appears when <code>{providerMeta.envHint}</code> are configured.
								</span>
							)}
						</div>
					</form>
				</Card>
			</div>
			<Card title="Connection health" sub="Live database state">
				{rows.length === 0 ? (
					<EmptyState
						title="No provider connection registered"
						hint="Prepare the GitHub App manifest or connect a GitLab, Gitea, or Forgejo instance."
					/>
				) : (
					<Table<Connection>
						rows={rows}
						rowKey={(c) => c.id}
						minWidth={680}
						columns={[
							{
								key: "account",
								label: "Connection",
								primary: true,
								render: (c) => (
									<>
										<span className="cell-main">{c.account_login || "installation pending"}</span>
										<div className="cell-sub">
											{c.provider === "github"
												? `${c.provider} · installation ${c.installation_id ?? "not installed"} · selection ${c.repository_selection || "unknown"}`
												: `${c.provider} · ${c.base_url || "custom instance"} · ${
														c.external_namespace
															? `namespace ${c.external_namespace}`
															: "all accessible repos"
													}${c.has_webhook_secret ? " · webhook configured" : ""}`}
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
											disabled={
												c.status === "disconnected" ||
												(c.provider === "github" && !c.installation_id) ||
												sync.isPending
											}
										>
											Sync
										</Button>
										<Button
											size="sm"
											variant="danger"
											onClick={() => {
												if (window.confirm("Disconnect this provider connection?")) {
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
			<Card title="Recent webhook deliveries" sub="Verified deliveries only">
				{deliveryRows.length === 0 ? (
					<EmptyState
						title="No verified webhook deliveries yet"
						hint="Push, repository and installation events appear here once webhooks are delivered."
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
								render: (d) => (
									<code>
										{d.provider} · {d.event}
									</code>
								),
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
