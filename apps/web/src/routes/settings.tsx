import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { APIError, api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import {
	Button,
	Card,
	CopyButton,
	EmptyState,
	Input,
	KV,
	Notice,
	PageHeader,
	PageLoading,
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
	if (tokens.isLoading) return <PageLoading />;
	const rows = tokens.data?.tokens ?? [];
	const active = rows.filter((t) => !t.revoked_at).length;
	const onCreate = (e: FormEvent) => {
		e.preventDefault();
		if (name.trim()) create.mutate();
	};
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
					<form className="pad stack-sm" onSubmit={onCreate}>
						<Input
							placeholder="Token name…"
							aria-label="Token name"
							value={name}
							onChange={(e) => setName(e.target.value)}
							spellCheck={false}
							required
						/>
						<div>
							<Button type="submit" variant="primary" disabled={!name.trim() || create.isPending}>
								{create.isPending ? "Creating…" : "Create token"}
							</Button>
						</div>
						{create.isError && (
							<Notice tone="err">
								{create.error instanceof APIError
									? create.error.message
									: "Could not create token."}
							</Notice>
						)}
						{created && (
							<div className="secret">
								<div className="secret-row">
									<span>Copy now; it is shown once.</span>
									<CopyButton value={created} label="Copy token" />
								</div>
								<code>{created}</code>
							</div>
						)}
					</form>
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
										<Button
											size="sm"
											variant="danger"
											onClick={() => {
												if (
													window.confirm(
														"Revoke this API token? Active scripts using it will fail.",
													)
												) {
													revoke.mutate(t.id);
												}
											}}
										>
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
