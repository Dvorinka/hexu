import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import { Button, Loading, PageHeader, Panel, StatusTag, Time } from "../components/ui";

type Connections = ResponseOf<"/connections", "get">;
type Apps = ResponseOf<"/github-app/status", "get">;
type Manifest = ResponseOf<"/github-app/manifest", "get">;
type Deliveries = ResponseOf<"/webhook-deliveries", "get">;

export function IntegrationsPage() {
	const qc = useQueryClient();
	const connections = useQuery({ queryKey: ["connections"], queryFn: () => api.get<Connections>("/connections"), refetchInterval: 10000 });
	const apps = useQuery({ queryKey: ["github-apps"], queryFn: () => api.get<Apps>("/github-app/status") });
	const deliveries = useQuery({ queryKey: ["deliveries"], queryFn: () => api.get<Deliveries>("/webhook-deliveries?limit=8"), refetchInterval: 10000 });
	const manifest = useMutation({ mutationFn: () => api.get<Manifest>("/github-app/manifest") });
	const sync = useMutation({ mutationFn: (id: string) => api.post(`/connections/${id}/sync`), onSuccess: () => qc.invalidateQueries() });
	const disconnect = useMutation({ mutationFn: (id: string) => api.delete(`/connections/${id}`), onSuccess: () => qc.invalidateQueries() });
	if (connections.isLoading) return <Loading><div className="h-64" /></Loading>;
	const rows = connections.data?.connections ?? [];
	const connected = rows.filter((c) => c.status === "connected").length;
	const errors = rows.filter((c) => c.status === "error").length;
	const pending = rows.filter((c) => c.status === "setup_pending" || !c.installation_id).length;
	const deliveryFailures = (deliveries.data?.deliveries ?? []).filter((d) => d.status === "failed").length;
	return (
		<div className="stack">
			<PageHeader title="Integrations" sub="Least-privilege provider connections. Credentials are encrypted at rest and never rendered." />
			<div className="count-rail rail-4" aria-label="Integration summary"><div className="count-cell"><span>connections</span><strong>{rows.length}</strong></div><div className="count-cell"><span>connected</span><strong>{connected}</strong></div><div className="count-cell"><span>pending install</span><strong>{pending}</strong></div><div className="count-cell" data-alert={errors + deliveryFailures > 0}><span>errors/recent hook faults</span><strong>{errors}/{deliveryFailures}</strong></div></div>
			<div className="grid2">
				<Panel title="GitHub App setup" sub="manifest flow">
					<div className="pad stack-sm">
						<p>The manifest flow creates a private GitHub App with read-only contents and metadata permissions. Pull-request write access is deliberately not requested until remediation exists.</p>
						{manifest.data ? (
							<form action={manifest.data.url} method="post">
								<input type="hidden" name="manifest" value={JSON.stringify(manifest.data.manifest)} />
								<Button variant="primary" type="submit">Create GitHub App</Button>
								<p className="muted">GitHub will return here, store encrypted credentials, then ask which repositories to install on.</p>
							</form>
						) : <Button variant="primary" onClick={() => manifest.mutate()} disabled={manifest.isPending}>Prepare GitHub App</Button>}
						<div className="applist">{(apps.data?.apps ?? []).map((a) => <div key={a.id}><b>{a.slug}</b><a href={a.html_url} target="_blank" rel="noreferrer">manage on GitHub</a></div>)}</div>
					</div>
				</Panel>
				<Panel title="Connection health" sub="live database state">
					<div className="rows">{rows.map((c) => (
						<div className="row connrow" key={c.id}>
							<span><b>{c.provider}</b> {c.account_login || "installation pending"}<small>installation {c.installation_id ?? "not installed"} · selection {c.repository_selection || "unknown"}</small>{c.error && <small className="errtext">{c.error}</small>}</span>
							<span className="rowactions"><StatusTag status={c.status} /><Button onClick={() => sync.mutate(c.id)} disabled={!c.installation_id || sync.isPending}>Sync</Button><Button variant="danger" onClick={() => disconnect.mutate(c.id)}>Disconnect</Button></span>
						</div>
					))}
						{rows.length === 0 && <div className="row muted">No GitHub App has been registered.</div>}
					</div>
				</Panel>
			</div>
			<Panel title="Recent webhook deliveries" sub="signature-verified only">
				<table><thead><tr><th>Event</th><th>Status</th><th>Received</th><th>Detail</th></tr></thead><tbody>
					{(deliveries.data?.deliveries ?? []).map((d) => <tr key={d.id}><td className="mono">{d.event}</td><td><StatusTag status={d.status} /></td><td><Time value={d.received_at} /></td><td>{d.detail}</td></tr>)}
					{(deliveries.data?.deliveries.length ?? 0) === 0 && <tr><td colSpan={4} className="muted">No verified webhook deliveries yet.</td></tr>}
				</tbody></table>
			</Panel>
		</div>
	);
}
