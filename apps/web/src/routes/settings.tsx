import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import {
	Button,
	Card,
	EmptyState,
	Input,
	KV,
	PageHeader,
	Stat,
	Stats,
	Table,
	Time,
} from "../components/ui";

type Tokens = { tokens: ResponseOf<"/auth/tokens", "get">["tokens"] };
type Token = Tokens["tokens"][number];
type Created = ResponseOf<"/auth/tokens", "post">;

export function SettingsPage() {
	const { user } = useAuth();
	const qc = useQueryClient();
	const [name, setName] = useState("hexu-cli");
	const [created, setCreated] = useState("");
	const tokens = useQuery({ queryKey: ["tokens"], queryFn: () => api.get<Tokens>("/auth/tokens") });
	const create = useMutation({
		mutationFn: () =>
			api.post<Created>("/auth/tokens", { name, scopes: ["read", "write"], days: 30 }),
		onSuccess: (data) => {
			setCreated(data.token);
			setName("");
			void qc.invalidateQueries({ queryKey: ["tokens"] });
		},
	});
	const revoke = useMutation({
		mutationFn: (id: string) => api.delete(`/auth/tokens/${id}`),
		onSuccess: () => qc.invalidateQueries({ queryKey: ["tokens"] }),
	});
	const rows = tokens.data?.tokens ?? [];
	const active = rows.filter((t) => !t.revoked_at).length;
	return (
		<>
			<PageHeader title="Settings" desc="Instance identity and operator API access." />
			<Stats label="Access summary">
				<Stat label="API tokens" value={rows.length} />
				<Stat label="Active" value={active} tone={active > 0 ? "ok" : undefined} />
				<Stat label="Role" value={user?.role ?? "unknown"} />
			</Stats>
			<div className="grid-2">
				<Card title="Account">
					<div className="pad">
						<KV
							rows={[
								["Email", user?.email],
								["Organization role", user?.role],
								["User ID", <code key="id">{user?.id}</code>],
							]}
						/>
					</div>
				</Card>
				<Card title="Create API token" sub="30 day expiry">
					<div className="pad stack-sm">
						<Input
							placeholder="Token name"
							aria-label="Token name"
							value={name}
							onChange={(e) => setName(e.target.value)}
						/>
						<div>
							<Button
								variant="primary"
								onClick={() => create.mutate()}
								disabled={!name || create.isPending}
							>
								Create token
							</Button>
						</div>
						{created && (
							<div className="secret">
								<span>Copy now; it is shown once.</span>
								<code>{created}</code>
							</div>
						)}
					</div>
				</Card>
			</div>
			<Card title="API tokens" sub={`${rows.length} issued`}>
				{rows.length === 0 ? (
					<EmptyState
						title="No tokens created"
						hint="Create a scoped token for CLI or automation use."
					/>
				) : (
					<Table<Token>
						rows={rows}
						rowKey={(t) => t.id}
						minWidth={720}
						columns={[
							{
								key: "name",
								label: "Name",
								primary: true,
								render: (t) => (
									<>
										<span className="cell-main">{t.name}</span>
										<div className="cell-sub mono">{t.prefix}</div>
									</>
								),
							},
							{ key: "scopes", label: "Scopes", render: (t) => t.scopes.join(", ") },
							{
								key: "created",
								label: "Created",
								nowrap: true,
								render: (t) => <Time value={t.created_at} />,
							},
							{
								key: "expires",
								label: "Expires",
								nowrap: true,
								render: (t) => <Time value={t.expires_at} />,
							},
							{
								key: "actions",
								label: "Actions",
								hideLabel: true,
								align: "right",
								render: (t) =>
									!t.revoked_at ? (
										<Button size="sm" variant="danger" onClick={() => revoke.mutate(t.id)}>
											Revoke
										</Button>
									) : (
										<span className="muted">revoked</span>
									),
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
