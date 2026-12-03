import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Button, Input, PageHeader, Panel, Time } from "../components/ui";

type Tokens = { tokens: ResponseOf<"/auth/tokens", "get">["tokens"] };
type Created = ResponseOf<"/auth/tokens", "post">;

export function SettingsPage() {
	const { user } = useAuth();
	const qc = useQueryClient();
	const [name, setName] = useState("torq-cli");
	const [created, setCreated] = useState("");
	const tokens = useQuery({ queryKey: ["tokens"], queryFn: () => api.get<Tokens>("/auth/tokens") });
	const create = useMutation({
		mutationFn: () => api.post<Created>("/auth/tokens", { name, scopes: ["read", "write"], days: 30 }),
		onSuccess: (data) => { setCreated(data.token); setName(""); void qc.invalidateQueries({ queryKey: ["tokens"] }); },
	});
	const revoke = useMutation({ mutationFn: (id: string) => api.delete(`/auth/tokens/${id}`), onSuccess: () => qc.invalidateQueries({ queryKey: ["tokens"] }) });
	return (
		<div className="stack">
			<PageHeader title="Settings" sub="Instance identity and access tokens." />
			<div className="grid2">
				<Panel title="Account"><div className="pad kv"><span>Email</span><b>{user?.email}</b><span>Organization role</span><b>{user?.role}</b><span>User ID</span><code>{user?.id}</code></div></Panel>
				<Panel title="Create API token" sub="30 day expiry">
					<div className="pad stack-sm">
						<Input placeholder="Token name" value={name} onChange={(e) => setName(e.target.value)} />
						<Button variant="primary" onClick={() => create.mutate()} disabled={!name || create.isPending}>Create token</Button>
						{created && <div className="secretbox"><span>Copy now; it is shown once.</span><code>{created}</code></div>}
					</div>
				</Panel>
			</div>
			<Panel title="API tokens"><table><thead><tr><th>Name</th><th>Prefix</th><th>Scopes</th><th>Created</th><th>Expires</th><th /></tr></thead><tbody>
				{(tokens.data?.tokens ?? []).map((t) => <tr key={t.id}><td>{t.name}</td><td className="mono">{t.prefix}</td><td>{t.scopes.join(", ")}</td><td><Time value={t.created_at} /></td><td><Time value={t.expires_at} /></td><td>{!t.revoked_at && <Button variant="danger" onClick={() => revoke.mutate(t.id)}>Revoke</Button>}</td></tr>)}
				{(tokens.data?.tokens.length ?? 0) === 0 && <tr><td colSpan={6} className="muted">No tokens created.</td></tr>}
			</tbody></table></Panel>
		</div>
	);
}
