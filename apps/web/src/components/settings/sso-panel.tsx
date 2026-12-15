import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { APIError, api, type ResponseOf } from "../../lib/api";
import {
	Button,
	Card,
	CheckRow,
	CopyButton,
	EmptyState,
	Field,
	FormGrid,
	Input,
	Notice,
	Table,
	Tag,
	Time,
} from "../ui";

type Providers = ResponseOf<"/auth/sso/providers", "get">;
type Provider = Providers["providers"][number];
type DefaultRole = Provider["default_role"];
type SamlProviders = ResponseOf<"/auth/sso/saml/providers", "get">;
type SamlProvider = SamlProviders["providers"][number];
type ScimTokens = ResponseOf<"/scim/tokens", "get">;
type ScimToken = ScimTokens["tokens"][number];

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

	// Wave 8A: SAML 2.0 providers
	const samlProviders = useQuery({
		queryKey: ["saml-providers"],
		queryFn: () => api.get<SamlProviders>("/auth/sso/saml/providers"),
	});
	const [samlSlug, setSamlSlug] = useState("");
	const [samlDisplayName, setSamlDisplayName] = useState("");
	const [samlIdpEntity, setSamlIdpEntity] = useState("");
	const [samlSsoUrl, setSamlSsoUrl] = useState("");
	const [samlCert, setSamlCert] = useState("");
	const [samlJit, setSamlJit] = useState(true);
	const [samlRole, setSamlRole] = useState<"member" | "admin">("member");
	const [samlMapText, setSamlMapText] = useState("");
	const [samlMapError, setSamlMapError] = useState<string | null>(null);
	const createSaml = useMutation({
		mutationFn: (groupTeamMap: Record<string, string>) =>
			api.post<ResponseOf<"/auth/sso/saml/providers", "post">>("/auth/sso/saml/providers", {
				slug: samlSlug.trim(),
				display_name: samlDisplayName.trim() || undefined,
				idp_entity_id: samlIdpEntity.trim(),
				idp_sso_url: samlSsoUrl.trim(),
				idp_certificate_pem: samlCert,
				jit_enabled: samlJit,
				default_role: samlRole,
				group_team_map: groupTeamMap,
				enabled: true,
			}),
		onSuccess: () => {
			setSamlSlug("");
			setSamlDisplayName("");
			setSamlIdpEntity("");
			setSamlSsoUrl("");
			setSamlCert("");
			setSamlMapText("");
			void qc.invalidateQueries({ queryKey: ["saml-providers"] });
		},
	});
	const removeSaml = useMutation({
		mutationFn: (id: string) => api.delete(`/auth/sso/saml/providers/${id}`),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["saml-providers"] }),
	});
	const submitSaml = (e: FormEvent) => {
		e.preventDefault();
		const parsed = parseGroupTeamMap(samlMapText);
		if (parsed.error || !parsed.map) {
			setSamlMapError(parsed.error ?? "Invalid group/team map.");
			return;
		}
		setSamlMapError(null);
		createSaml.mutate(parsed.map);
	};
	const samlRows = samlProviders.data?.providers ?? [];

	// Wave 8A: SCIM 2.0 provisioning tokens
	const scimTokens = useQuery({
		queryKey: ["scim-tokens"],
		queryFn: () => api.get<ScimTokens>("/scim/tokens"),
	});
	const scimBaseUrl = `${window.location.origin}/api/v1/scim/v2`;
	const [scimName, setScimName] = useState("");
	const [scimPlaintext, setScimPlaintext] = useState<string | null>(null);
	const createScim = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/scim/tokens", "post">>("/scim/tokens", {
				name: scimName.trim() || undefined,
			}),
		onSuccess: (data) => {
			setScimName("");
			setScimPlaintext(data.token);
			void qc.invalidateQueries({ queryKey: ["scim-tokens"] });
		},
	});
	const revokeScim = useMutation({
		mutationFn: (id: string) => api.delete(`/scim/tokens/${id}`),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["scim-tokens"] }),
	});
	const scimRows = scimTokens.data?.tokens ?? [];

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
		<>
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
							{create.error instanceof APIError
								? create.error.message
								: "Could not create provider."}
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
							{remove.error instanceof APIError
								? remove.error.message
								: "Could not delete provider."}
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
			<Card
				title="SAML 2.0 providers"
				sub="Federated SAML sign-in for this organization"
				testId="saml-panel"
			>
				<form className="pad stack-sm" onSubmit={submitSaml}>
					<FormGrid>
						<Field label="Slug" hint="Stable identifier, e.g. okta-prod.">
							<Input
								value={samlSlug}
								onChange={(e) => setSamlSlug(e.target.value)}
								placeholder="okta-prod"
								required
								spellCheck={false}
							/>
						</Field>
						<Field label="Display name">
							<Input
								value={samlDisplayName}
								onChange={(e) => setSamlDisplayName(e.target.value)}
								placeholder="Okta (SAML)"
							/>
						</Field>
						<Field label="IdP Entity ID">
							<Input
								value={samlIdpEntity}
								onChange={(e) => setSamlIdpEntity(e.target.value)}
								placeholder="https://idp.example.com"
								required
								spellCheck={false}
							/>
						</Field>
						<Field label="IdP SSO URL">
							<Input
								type="url"
								value={samlSsoUrl}
								onChange={(e) => setSamlSsoUrl(e.target.value)}
								placeholder="https://idp.example.com/sso"
								required
								spellCheck={false}
							/>
						</Field>
						<Field label="Default role for JIT users">
							<select
								className="input"
								value={samlRole}
								onChange={(e) => setSamlRole(e.target.value as "member" | "admin")}
							>
								<option value="member">member</option>
								<option value="admin">admin</option>
							</select>
						</Field>
					</FormGrid>
					<Field
						label="IdP X.509 certificate (PEM)"
						hint="Public signing certificate used to verify SAML assertions."
					>
						<textarea
							className="input"
							rows={5}
							value={samlCert}
							onChange={(e) => setSamlCert(e.target.value)}
							placeholder={"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"}
							required
							spellCheck={false}
						/>
					</Field>
					<Field
						label="Group → team map"
						hint="One IdP group per line as group=team_slug. Team must already exist."
						error={samlMapError ?? undefined}
					>
						<textarea
							className="input"
							rows={3}
							value={samlMapText}
							onChange={(e) => setSamlMapText(e.target.value)}
							placeholder={"appsec=security\ndevelopers=engineering"}
							spellCheck={false}
						/>
					</Field>
					<CheckRow
						label="Just-in-time provisioning"
						hint="Create users on first federated sign-in."
					>
						<input
							type="checkbox"
							checked={samlJit}
							onChange={(e) => setSamlJit(e.target.checked)}
						/>
					</CheckRow>
					{createSaml.isSuccess && <Notice tone="ok">SAML provider created.</Notice>}
					{createSaml.isError && (
						<Notice tone="err">
							{createSaml.error instanceof APIError
								? createSaml.error.message
								: "Could not create SAML provider."}
						</Notice>
					)}
					<div>
						<Button type="submit" variant="primary" disabled={createSaml.isPending}>
							{createSaml.isPending ? "Creating…" : "Create SAML provider"}
						</Button>
					</div>
				</form>
				{samlProviders.isError && (
					<div className="pad">
						<Notice tone="err">
							{samlProviders.error instanceof APIError
								? samlProviders.error.message
								: "Could not load SAML providers."}
						</Notice>
					</div>
				)}
				{removeSaml.isError && (
					<div className="pad">
						<Notice tone="err">
							{removeSaml.error instanceof APIError
								? removeSaml.error.message
								: "Could not delete SAML provider."}
						</Notice>
					</div>
				)}
				{!samlProviders.isLoading && samlRows.length === 0 ? (
					<EmptyState title="No SAML providers" hint="Register a SAML IdP above." />
				) : (
					<Table<SamlProvider>
						rows={samlRows}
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
								key: "idp",
								label: "IdP Entity ID",
								render: (p) => <span className="cell-sub mono">{p.idp_entity_id}</span>,
							},
							{
								key: "role",
								label: "JIT role",
								render: (p) => <Tag>{p.default_role}</Tag>,
							},
							{
								key: "actions",
								label: "Actions",
								hideLabel: true,
								align: "right",
								render: (p) => (
									<span className="row-actions">
										<a
											className="btn btn-sm"
											href={`/api/v1/auth/saml/${p.slug}/metadata`}
											target="_blank"
											rel="noreferrer"
										>
											SP metadata XML
										</a>
										<Button
											size="sm"
											variant="danger"
											disabled={removeSaml.isPending}
											onClick={() => {
												if (window.confirm(`Delete SAML provider "${p.slug}"?`))
													removeSaml.mutate(p.id);
											}}
										>
											Delete
										</Button>
									</span>
								),
							},
						]}
					/>
				)}
			</Card>
			<Card
				title="SCIM 2.0 provisioning"
				sub="Bearer-token user and group provisioning for this organization"
				testId="scim-panel"
			>
				<div className="pad stack-sm">
					<Field
						label="SCIM base URL"
						hint="Configure your IdP SCIM client with this base URL and a token below."
					>
						<span className="row-actions">
							<span className="mono">{scimBaseUrl}</span>
							<CopyButton value={scimBaseUrl} label="Copy URL" />
						</span>
					</Field>
					<form
						className="actions-row"
						onSubmit={(e) => {
							e.preventDefault();
							createScim.mutate();
						}}
					>
						<Input
							value={scimName}
							onChange={(e) => setScimName(e.target.value)}
							placeholder="Token name (e.g. Okta provisioning)"
							aria-label="SCIM token name"
							className="flex-1 min-w-44"
						/>
						<Button type="submit" variant="primary" disabled={createScim.isPending}>
							{createScim.isPending ? "Creating…" : "Create token"}
						</Button>
					</form>
					{scimPlaintext && (
						<Notice tone="ok">
							<span>New SCIM token (shown once — copy it now): </span>
							<code className="mono">{scimPlaintext}</code>{" "}
							<CopyButton value={scimPlaintext} label="Copy token" />
						</Notice>
					)}
					{createScim.isError && (
						<Notice tone="err">
							{createScim.error instanceof APIError
								? createScim.error.message
								: "Could not create SCIM token."}
						</Notice>
					)}
					{revokeScim.isError && (
						<Notice tone="err">
							{revokeScim.error instanceof APIError
								? revokeScim.error.message
								: "Could not revoke SCIM token."}
						</Notice>
					)}
				</div>
				{scimTokens.isError && (
					<div className="pad">
						<Notice tone="err">
							{scimTokens.error instanceof APIError
								? scimTokens.error.message
								: "Could not load SCIM tokens."}
						</Notice>
					</div>
				)}
				{!scimTokens.isLoading && scimRows.length === 0 ? (
					<EmptyState title="No SCIM tokens" hint="Create a token above to enable provisioning." />
				) : (
					<Table<ScimToken>
						rows={scimRows}
						rowKey={(t) => t.id}
						minWidth={760}
						columns={[
							{
								key: "name",
								label: "Token",
								primary: true,
								render: (t) => (
									<>
										<span className="cell-main">{t.name}</span>
										<div className="cell-sub mono">{t.token_prefix}…</div>
									</>
								),
							},
							{
								key: "last_used",
								label: "Last used",
								render: (t) => <Time value={t.last_used_at} />,
							},
							{
								key: "created",
								label: "Created",
								render: (t) => <Time value={t.created_at} />,
							},
							{
								key: "state",
								label: "State",
								nowrap: true,
								render: (t) => (
									<Tag tone={t.revoked_at ? "outline" : "ok"}>
										{t.revoked_at ? "revoked" : "active"}
									</Tag>
								),
							},
							{
								key: "actions",
								label: "Actions",
								hideLabel: true,
								align: "right",
								render: (t) => (
									<Button
										size="sm"
										variant="danger"
										disabled={revokeScim.isPending || !!t.revoked_at}
										onClick={() => {
											if (window.confirm(`Revoke SCIM token "${t.name}"?`)) revokeScim.mutate(t.id);
										}}
									>
										Revoke
									</Button>
								),
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
