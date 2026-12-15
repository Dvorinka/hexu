import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { APIError, api, type ResponseOf } from "../../lib/api";
import {
	Button,
	Card,
	CheckRow,
	EmptyState,
	Field,
	FormGrid,
	Input,
	Notice,
	Table,
	Tag,
} from "../ui";

type Providers = ResponseOf<"/auth/sso/providers", "get">;
type Provider = Providers["providers"][number];
type DefaultRole = Provider["default_role"];

function parseGroupTeamMap(text: string): { map?: Record<string, string>; error?: string } {
	const map: Record<string, string> = {};
	for (const line of text.split(/\r?\n/)) {
		const trimmed = line.trim();
		if (!trimmed) continue;
		const eq = trimmed.indexOf("=");
		if (eq <= 0 || eq === trimmed.length - 1) {
			return { error: `Each line must be group=team_slug (got "${trimmed}").` };
		}
		map[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
	}
	return { map };
}

export function SsoPanel() {
	const qc = useQueryClient();
	const providers = useQuery({
		queryKey: ["sso-providers"],
		queryFn: () => api.get<Providers>("/auth/sso/providers"),
	});

	const [slug, setSlug] = useState("");
	const [displayName, setDisplayName] = useState("");
	const [issuerURL, setIssuerURL] = useState("");
	const [clientID, setClientID] = useState("");
	const [clientSecret, setClientSecret] = useState("");
	const [scopes, setScopes] = useState("openid profile email");
	const [jitEnabled, setJitEnabled] = useState(true);
	const [enabled, setEnabled] = useState(true);
	const [defaultRole, setDefaultRole] = useState<DefaultRole>("member");
	const [groupClaim, setGroupClaim] = useState("");
	const [groupTeamMapText, setGroupTeamMapText] = useState("");
	const [mapError, setMapError] = useState<string | null>(null);

	const create = useMutation({
		mutationFn: (groupTeamMap: Record<string, string>) =>
			api.post<ResponseOf<"/auth/sso/providers", "post">>("/auth/sso/providers", {
				slug: slug.trim(),
				display_name: displayName.trim() || undefined,
				issuer_url: issuerURL.trim(),
				client_id: clientID.trim(),
				client_secret: clientSecret || undefined,
				scopes: scopes.split(/[\s,]+/).filter(Boolean),
				jit_enabled: jitEnabled,
				default_role: defaultRole,
				group_claim: groupClaim.trim(),
				group_team_map: groupTeamMap,
				enabled,
			}),
		onSuccess: () => {
			setSlug("");
			setDisplayName("");
			setIssuerURL("");
			setClientID("");
			setClientSecret("");
			setGroupClaim("");
			setGroupTeamMapText("");
			void qc.invalidateQueries({ queryKey: ["sso-providers"] });
		},
	});
	const remove = useMutation({
		mutationFn: (id: string) => api.delete(`/auth/sso/providers/${id}`),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["sso-providers"] }),
	});

	const submit = (e: FormEvent) => {
		e.preventDefault();
		const parsed = parseGroupTeamMap(groupTeamMapText);
		if (parsed.error || !parsed.map) {
			setMapError(parsed.error ?? "Invalid group/team map.");
			return;
		}
		setMapError(null);
		create.mutate(parsed.map);
	};

	const rows = providers.data?.providers ?? [];

	return (
		<Card
			title="SSO providers (OIDC)"
			sub="Federated sign-in for this organization"
			testId="sso-panel"
		>
			<form className="pad stack-sm" onSubmit={submit}>
				<FormGrid>
					<Field label="Slug" hint="Stable identifier, e.g. okta-prod.">
						<Input
							value={slug}
							onChange={(e) => setSlug(e.target.value)}
							placeholder="okta-prod"
							required
							spellCheck={false}
						/>
					</Field>
					<Field label="Display name">
						<Input
							value={displayName}
							onChange={(e) => setDisplayName(e.target.value)}
							placeholder="Okta (Production)"
						/>
					</Field>
					<Field label="Issuer URL">
						<Input
							type="url"
							value={issuerURL}
							onChange={(e) => setIssuerURL(e.target.value)}
							placeholder="https://your-org.okta.com"
							required
							spellCheck={false}
						/>
					</Field>
					<Field label="Client ID">
						<Input
							value={clientID}
							onChange={(e) => setClientID(e.target.value)}
							required
							spellCheck={false}
							autoComplete="off"
						/>
					</Field>
					<Field label="Client secret" hint="Stored encrypted; never returned by the API.">
						<Input
							type="password"
							value={clientSecret}
							onChange={(e) => setClientSecret(e.target.value)}
							autoComplete="new-password"
						/>
					</Field>
					<Field label="Scopes" hint="Space or comma separated.">
						<Input
							value={scopes}
							onChange={(e) => setScopes(e.target.value)}
							placeholder="openid profile email groups"
							spellCheck={false}
						/>
					</Field>
					<Field label="Default role for JIT users">
						<select
							className="input"
							value={defaultRole}
							onChange={(e) => setDefaultRole(e.target.value as DefaultRole)}
						>
							<option value="member">member</option>
							<option value="admin">admin</option>
						</select>
					</Field>
					<Field label="Group claim" hint="OIDC claim carrying group names, e.g. groups.">
						<Input
							value={groupClaim}
							onChange={(e) => setGroupClaim(e.target.value)}
							placeholder="groups"
							spellCheck={false}
						/>
					</Field>
				</FormGrid>
				<Field
					label="Group → team map"
					hint="One IdP group per line as group=team_slug. Team must already exist."
					error={mapError ?? undefined}
				>
					<textarea
						className="input"
						rows={3}
						value={groupTeamMapText}
						onChange={(e) => setGroupTeamMapText(e.target.value)}
						placeholder={"appsec=security\ndevelopers=engineering"}
						spellCheck={false}
					/>
				</Field>
				<div className="grid-2">
					<CheckRow
						label="Just-in-time provisioning"
						hint="Create users on first federated sign-in."
					>
						<input
							type="checkbox"
							checked={jitEnabled}
							onChange={(e) => setJitEnabled(e.target.checked)}
						/>
					</CheckRow>
					<CheckRow label="Enabled" hint="Disabled providers cannot start a sign-in flow.">
						<input
							type="checkbox"
							checked={enabled}
							onChange={(e) => setEnabled(e.target.checked)}
						/>
					</CheckRow>
				</div>
				{create.isSuccess && <Notice tone="ok">SSO provider created.</Notice>}
				{create.isError && (
					<Notice tone="err">
						{create.error instanceof APIError ? create.error.message : "Could not create provider."}
					</Notice>
				)}
				<div>
					<Button type="submit" variant="primary" disabled={create.isPending}>
						{create.isPending ? "Creating…" : "Create provider"}
					</Button>
				</div>
			</form>
			{providers.isError && (
				<div className="pad">
					<Notice tone="err">
						{providers.error instanceof APIError
							? providers.error.message
							: "Could not load SSO providers."}
					</Notice>
				</div>
			)}
			{remove.isError && (
				<div className="pad">
					<Notice tone="err">
						{remove.error instanceof APIError ? remove.error.message : "Could not delete provider."}
					</Notice>
				</div>
			)}
			{!providers.isLoading && rows.length === 0 ? (
				<EmptyState title="No SSO providers" hint="Register an OIDC provider above." />
			) : (
				<Table<Provider>
					rows={rows}
					rowKey={(p) => p.id}
					minWidth={760}
					columns={[
						{
							key: "provider",
							label: "Provider",
							primary: true,
							render: (p) => (
								<>
									<span className="cell-main">{p.display_name || p.slug}</span>
									<div className="cell-sub mono">{p.slug}</div>
								</>
							),
						},
						{
							key: "issuer",
							label: "Issuer",
							render: (p) => <span className="cell-sub mono">{p.issuer_url}</span>,
						},
						{
							key: "role",
							label: "JIT role",
							render: (p) => <Tag>{p.default_role}</Tag>,
						},
						{
							key: "state",
							label: "State",
							nowrap: true,
							render: (p) => (
								<Tag tone={p.enabled ? "ok" : "outline"}>
									{p.enabled ? "enabled" : "disabled"}
									{p.has_secret ? " · secret set" : " · no secret"}
								</Tag>
							),
						},
						{
							key: "actions",
							label: "Actions",
							hideLabel: true,
							align: "right",
							render: (p) => (
								<Button
									size="sm"
									variant="danger"
									disabled={remove.isPending}
									onClick={() => {
										if (window.confirm(`Delete SSO provider "${p.slug}"?`)) remove.mutate(p.id);
									}}
								>
									Delete
								</Button>
							),
						},
					]}
				/>
			)}
		</Card>
	);
}
