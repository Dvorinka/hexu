import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { AuditPanel } from "../components/settings/audit-panel";
import { PolicyPanel } from "../components/settings/policy-panel";
import { SessionsPanel } from "../components/settings/sessions-panel";
import { SsoPanel } from "../components/settings/sso-panel";
import { APIError, api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import {
	Button,
	ButtonLink,
	Card,
	CopyButton,
	EmptyState,
	Input,
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Segmented,
	Stat,
	Stats,
	StatusTag,
	Table,
	Tag,
	Time,
	type Tone,
} from "../components/ui";

type Tokens = { tokens: ResponseOf<"/auth/tokens", "get">["tokens"] };
type Token = Tokens["tokens"][number];
type Created = ResponseOf<"/auth/tokens", "post">;
type OrgMembersResponse = ResponseOf<"/org/members", "get">;
type OrgMember = OrgMembersResponse["members"][number];
type TeamsResponse = ResponseOf<"/teams", "get">;
type Team = TeamsResponse["teams"][number];
type TeamDetailResponse = ResponseOf<"/teams/{id}", "get">;
type TeamMember = TeamDetailResponse["members"][number];
type TeamProjectGrant = TeamDetailResponse["project_grants"][number];
type ProjectsResponse = ResponseOf<"/projects", "get">;
type ObservabilityResponse = ResponseOf<"/observability/status", "get">;
type FleetResponse = ResponseOf<"/fleet/status", "get">;

type SettingsTab =
	| "tokens"
	| "sessions"
	| "access"
	| "sso"
	| "policy"
	| "audit"
	| "mcp"
	| "instance";

const ADMIN_ONLY_TABS: SettingsTab[] = ["sso", "policy", "audit"];

function parseSettingsTab(raw: string | null): SettingsTab {
	switch (raw) {
		case "sessions":
		case "access":
		case "sso":
		case "policy":
		case "audit":
		case "mcp":
		case "instance":
			return raw;
		default:
			return "tokens";
	}
}

type NewMemberRole = "member" | "admin";
type EditableOrgRole = "member" | "admin" | "owner";
type TeamRole = "member" | "maintainer";
type RepoPermission = "read" | "triage" | "maintain";

function orgRoleTone(role: string): Tone {
	switch (role) {
		case "owner":
			return "live";
		case "admin":
			return "ok";
		default:
			return "outline";
	}
}

function repoPermissionTone(permission: string): Tone {
	switch (permission) {
		case "maintain":
			return "ok";
		case "triage":
			return "live";
		default:
			return "outline";
	}
}

function toNewMemberRole(value: string): NewMemberRole {
	return value === "admin" ? "admin" : "member";
}

function toEditableOrgRole(value: string): EditableOrgRole {
	if (value === "owner") return "owner";
	return value === "admin" ? "admin" : "member";
}

function toTeamRole(value: string): TeamRole {
	return value === "maintainer" ? "maintainer" : "member";
}

function toRepoPermission(value: string): RepoPermission {
	if (value === "maintain") return "maintain";
	if (value === "triage") return "triage";
	return "read";
}

export function SettingsPage() {
	const { user } = useAuth();
	const qc = useQueryClient();
	const isAdmin = user?.role === "owner" || user?.role === "admin";
	const isOwner = user?.role === "owner";
	const [searchParams, setSearchParams] = useSearchParams();
	const requestedTab = parseSettingsTab(searchParams.get("tab"));
	const activeTab: SettingsTab =
		!isAdmin && ADMIN_ONLY_TABS.includes(requestedTab) ? "tokens" : requestedTab;

	const [name, setName] = useState("hexu-cli");
	const [tokenScopes, setTokenScopes] = useState<string[]>(["read", "write"]);
	const [tokenDays, setTokenDays] = useState("30");
	const [mcpWriteEnabled, setMcpWriteEnabled] = useState(false);
	const [created, setCreated] = useState("");

	const [memberEmail, setMemberEmail] = useState("");
	const [memberName, setMemberName] = useState("");
	const [memberPassword, setMemberPassword] = useState("");
	const [memberRole, setMemberRole] = useState<NewMemberRole>("member");
	const [roleEdits, setRoleEdits] = useState<Record<string, EditableOrgRole>>({});
	const [memberNotice, setMemberNotice] = useState<string | null>(null);

	const [teamName, setTeamName] = useState("");
	const [teamSlug, setTeamSlug] = useState("");
	const [teamDescription, setTeamDescription] = useState("");
	const [selectedTeamId, setSelectedTeamId] = useState<string | null>(null);
	const [teamNotice, setTeamNotice] = useState<string | null>(null);

	const [assignUserId, setAssignUserId] = useState("");
	const [assignTeamRole, setAssignTeamRole] = useState<TeamRole>("member");
	const [grantProjectId, setGrantProjectId] = useState("");
	const [grantPerm, setGrantPerm] = useState<RepoPermission>("read");

	const tokens = useQuery({ queryKey: ["tokens"], queryFn: () => api.get<Tokens>("/auth/tokens") });
	const orgMembers = useQuery({
		queryKey: ["org-members"],
		queryFn: () => api.get<OrgMembersResponse>("/org/members"),
	});
	const teamsQuery = useQuery({
		queryKey: ["teams"],
		queryFn: () => api.get<TeamsResponse>("/teams"),
	});
	const projectsQuery = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<ProjectsResponse>("/projects"),
	});
	const teamDetail = useQuery({
		queryKey: ["team-detail", selectedTeamId],
		queryFn: () => api.get<TeamDetailResponse>(`/teams/${selectedTeamId}`),
		enabled: selectedTeamId !== null,
	});
	const observabilityQuery = useQuery({
		queryKey: ["observability-status"],
		queryFn: () => api.get<ObservabilityResponse>("/observability/status"),
		enabled: activeTab === "instance",
	});
	const fleetQuery = useQuery({
		queryKey: ["fleet-status"],
		queryFn: () => api.get<FleetResponse>("/fleet/status"),
		enabled: activeTab === "instance",
	});

	const create = useMutation({
		mutationFn: () => {
			const daysNum = Number.parseInt(tokenDays, 10);
			return api.post<Created>("/auth/tokens", {
				name,
				scopes: tokenScopes,
				days: Number.isFinite(daysNum) && daysNum >= 0 ? daysNum : 30,
			});
		},
		onSuccess: (data) => {
			setCreated(data.token);
			setName("");
			void qc.invalidateQueries({ queryKey: ["tokens"] });
		},
	});
	const toggleTokenScope = (scope: string) => {
		setTokenScopes((prev) =>
			prev.includes(scope)
				? prev.length > 1
					? prev.filter((item) => item !== scope)
					: prev
				: [...prev, scope],
		);
	};
	const revoke = useMutation({
		mutationFn: (id: string) => api.delete(`/auth/tokens/${id}`),
		onSuccess: () => qc.invalidateQueries({ queryKey: ["tokens"] }),
	});

	const createOrgMember = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/org/members", "post">>("/org/members", {
				email: memberEmail.trim(),
				name: memberName.trim(),
				password: memberPassword,
				role: memberRole,
			}),
		onSuccess: (res) => {
			setMemberNotice(`Created member ${res.member.email} (${res.member.role}).`);
			setMemberEmail("");
			setMemberName("");
			setMemberPassword("");
			setMemberRole("member");
			void qc.invalidateQueries({ queryKey: ["org-members"] });
		},
		onError: () => setMemberNotice(null),
	});

	const updateOrgMemberRole = useMutation({
		mutationFn: ({ userId, role }: { userId: string; role: EditableOrgRole }) =>
			api.patch<ResponseOf<"/org/members/{user_id}", "patch">>(`/org/members/${userId}`, { role }),
		onSuccess: (res) => {
			setMemberNotice(`Updated ${res.member.email} to ${res.member.role}.`);
			void qc.invalidateQueries({ queryKey: ["org-members"] });
		},
		onError: () => setMemberNotice(null),
	});

	const createTeam = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/teams", "post">>("/teams", {
				name: teamName.trim(),
				slug: teamSlug.trim(),
				description: teamDescription.trim(),
			}),
		onSuccess: (res) => {
			setTeamNotice(`Created team ${res.team.name} (${res.team.slug}).`);
			setTeamName("");
			setTeamSlug("");
			setTeamDescription("");
			setSelectedTeamId(res.team.id);
			void qc.invalidateQueries({ queryKey: ["teams"] });
		},
		onError: () => setTeamNotice(null),
	});

	const deleteTeam = useMutation({
		mutationFn: (teamId: string) =>
			api.delete<ResponseOf<"/teams/{id}", "delete">>(`/teams/${teamId}`),
		onSuccess: (_, teamId) => {
			setTeamNotice("Deleted team.");
			if (selectedTeamId === teamId) setSelectedTeamId(null);
			void qc.invalidateQueries({ queryKey: ["teams"] });
		},
		onError: () => setTeamNotice(null),
	});

	const upsertTeamMember = useMutation({
		mutationFn: ({ teamId, userId, role }: { teamId: string; userId: string; role: TeamRole }) =>
			api.put<ResponseOf<"/teams/{id}/members/{user_id}", "put">>(
				`/teams/${teamId}/members/${userId}`,
				{ role },
			),
		onSuccess: (res) => {
			setTeamNotice(`Saved ${res.member.email} as team ${res.member.role}.`);
			void qc.invalidateQueries({ queryKey: ["teams"] });
			void qc.invalidateQueries({ queryKey: ["team-detail", selectedTeamId] });
		},
		onError: () => setTeamNotice(null),
	});

	const removeTeamMember = useMutation({
		mutationFn: ({ teamId, userId }: { teamId: string; userId: string }) =>
			api.delete(`/teams/${teamId}/members/${userId}`),
		onSuccess: () => {
			setTeamNotice("Removed team member.");
			void qc.invalidateQueries({ queryKey: ["teams"] });
			void qc.invalidateQueries({ queryKey: ["team-detail", selectedTeamId] });
		},
		onError: () => setTeamNotice(null),
	});

	const upsertProjectGrant = useMutation({
		mutationFn: ({
			teamId,
			projectId,
			permission,
		}: {
			teamId: string;
			projectId: string;
			permission: RepoPermission;
		}) =>
			api.put<ResponseOf<"/teams/{id}/projects/{project_id}", "put">>(
				`/teams/${teamId}/projects/${projectId}`,
				{ permission },
			),
		onSuccess: (res) => {
			setTeamNotice(`Granted ${res.grant.permission} access on ${res.grant.repo_full_name}.`);
			void qc.invalidateQueries({ queryKey: ["teams"] });
			void qc.invalidateQueries({ queryKey: ["team-detail", selectedTeamId] });
		},
		onError: () => setTeamNotice(null),
	});

	const deleteProjectGrant = useMutation({
		mutationFn: ({ teamId, projectId }: { teamId: string; projectId: string }) =>
			api.delete(`/teams/${teamId}/projects/${projectId}`),
		onSuccess: () => {
			setTeamNotice("Revoked repository grant.");
			void qc.invalidateQueries({ queryKey: ["teams"] });
			void qc.invalidateQueries({ queryKey: ["team-detail", selectedTeamId] });
		},
		onError: () => setTeamNotice(null),
	});

	if (tokens.isLoading) return <PageLoading />;
	const rows = tokens.data?.tokens ?? [];
	const active = rows.filter((t) => !t.revoked_at).length;
	const members = orgMembers.data?.members ?? [];
	const teams = teamsQuery.data?.teams ?? [];
	const projects = projectsQuery.data?.projects ?? [];

	const onCreate = (e: FormEvent) => {
		e.preventDefault();
		if (name.trim()) create.mutate();
	};
	const onCreateMember = (e: FormEvent) => {
		e.preventDefault();
		if (memberEmail.trim() && memberName.trim() && memberPassword.length >= 8) {
			createOrgMember.mutate();
		}
	};
	const onCreateTeam = (e: FormEvent) => {
		e.preventDefault();
		if (teamName.trim()) {
			createTeam.mutate();
		}
	};

	const effectiveUserSelect = assignUserId || members[0]?.user_id || "";
	const effectiveProjectSelect = grantProjectId || projects[0]?.id || "";
	const activeTeamError =
		createTeam.error ??
		deleteTeam.error ??
		upsertTeamMember.error ??
		removeTeamMember.error ??
		upsertProjectGrant.error ??
		deleteProjectGrant.error;
	const activeMemberError = createOrgMember.error ?? updateOrgMemberRole.error;
	const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost:18080";
	const mcpConfigSnippet = JSON.stringify(
		{
			mcpServers: {
				hexu: {
					command: "hexu-mcp",
					env: {
						HEXU_API_URL: origin,
						HEXU_API_TOKEN: created || "<your-hexu-api-token>",
						HEXU_MCP_ENABLE_WRITE: mcpWriteEnabled ? "true" : "false",
					},
				},
			},
		},
		null,
		2,
	);
	const connectSnippet = `hexu connect --url ${origin}`;
	const obs = observabilityQuery.data?.observability;
	const fleet = fleetQuery.data?.fleet;

	return (
		<>
			<PageHeader
				title="Settings"
				desc="API tokens, team access control, MCP setup, and runtime status."
				actions={
					<Segmented<SettingsTab>
						label="Settings sections"
						value={activeTab}
						onChange={(tab) => setSearchParams(tab === "tokens" ? {} : { tab })}
						options={[
							{ id: "tokens", label: "API Tokens", count: active },
							{ id: "sessions", label: "Sessions" },
							{ id: "access", label: "Members & Teams", count: teams.length },
							...(isAdmin
								? [
										{ id: "sso" as SettingsTab, label: "SSO" },
										{ id: "policy" as SettingsTab, label: "Policy" },
										{ id: "audit" as SettingsTab, label: "Audit" },
									]
								: []),
							{ id: "mcp", label: "MCP & CLI" },
							{ id: "instance", label: "Account & Runtime" },
						]}
					/>
				}
			/>
			<Stats label="Access summary">
				<Stat label="API tokens" value={rows.length} />
				<Stat label="Active" value={active} tone={active > 0 ? "ok" : undefined} />
				<Stat label="Members" value={members.length} />
				<Stat label="Teams" value={teams.length} />
				<Stat label="Role" value={user?.role ?? "unknown"} />
			</Stats>

			{activeTab === "tokens" && (
				<>
					<div className="grid-2">
						<Card title="Account" sub="Authenticated operator">
							<div className="pad stack-sm">
								<KV
									rows={[
										["Email", user?.email],
										["Organization role", user?.role],
										["User ID", <code key="id">{user?.id}</code>],
									]}
								/>
								<div>
									<ButtonLink to="/cli-auth" size="sm">
										Authorize CLI device code
									</ButtonLink>
								</div>
							</div>
						</Card>
						<Card title="Create API token" sub="Least-privilege presets">
							<form className="pad stack-sm" onSubmit={onCreate}>
								<div className="actions-row" role="group" aria-label="Token scope presets">
									<span className="note">Presets:</span>
									<Button
										type="button"
										size="sm"
										onClick={() => {
											setName("ci-upload");
											setTokenScopes(["read", "write"]);
										}}
									>
										CI/CD Upload
									</Button>
									<Button
										type="button"
										size="sm"
										onClick={() => {
											setName("audit-ro");
											setTokenScopes(["read"]);
										}}
									>
										Read-Only
									</Button>
									<Button
										type="button"
										size="sm"
										onClick={() => {
											setName("mcp-agent");
											setTokenScopes(["read", "agent:write"]);
										}}
									>
										MCP Agent
									</Button>
									{isAdmin && (
										<Button
											type="button"
											size="sm"
											onClick={() => {
												setName("operator-admin");
												setTokenScopes(["read", "write", "admin"]);
											}}
										>
											Admin
										</Button>
									)}
								</div>
								<div className="actions-row">
									<Input
										placeholder="Token name…"
										aria-label="Token name"
										value={name}
										onChange={(e) => setName(e.target.value)}
										spellCheck={false}
										className="flex-1 min-w-44"
										required
									/>
									<select
										className="input w-36 max-w-full"
										aria-label="Token expiry"
										value={tokenDays}
										onChange={(e) => setTokenDays(e.target.value)}
									>
										<option value="7">7 days</option>
										<option value="30">30 days</option>
										<option value="90">90 days</option>
										<option value="365">365 days</option>
										<option value="0">No expiry</option>
									</select>
								</div>
								<div className="row-actions" role="group" aria-label="Token scopes">
									<span className="note">Scopes:</span>
									{(isAdmin
										? ["read", "write", "agent:write", "admin"]
										: ["read", "write", "agent:write"]
									).map((scope) => (
										<label key={scope} className="inline-flex items-center gap-1.5 text-[12px]">
											<input
												type="checkbox"
												checked={tokenScopes.includes(scope)}
												onChange={() => toggleTokenScope(scope)}
											/>
											<code>{scope}</code>
										</label>
									))}
								</div>
								<div className="note">
									Opt-in MCP automation should combine <code>read</code> and{" "}
									<code>agent:write</code> without <code>admin</code>.
								</div>
								<div>
									<Button
										type="submit"
										variant="primary"
										disabled={!name.trim() || tokenScopes.length === 0 || create.isPending}
									>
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
			)}

			{activeTab === "access" && (
				<>
					<Card
						title="Organization members"
						sub={`${members.length} ${members.length === 1 ? "member" : "members"}`}
						testId="org-members-card"
					>
						<div className="pad stack-sm">
							{memberNotice && <Notice tone="ok">{memberNotice}</Notice>}
							{activeMemberError && (
								<Notice tone="err">
									{activeMemberError instanceof APIError
										? activeMemberError.message
										: "Organization member update failed."}
								</Notice>
							)}
							{isAdmin && (
								<form
									className="actions-row"
									onSubmit={onCreateMember}
									data-testid="create-org-member-form"
								>
									<Input
										type="email"
										placeholder="member@company.example"
										aria-label="Member email"
										value={memberEmail}
										onChange={(e) => setMemberEmail(e.target.value)}
										className="w-56 max-w-full"
										required
									/>
									<Input
										placeholder="Display name"
										aria-label="Member name"
										value={memberName}
										onChange={(e) => setMemberName(e.target.value)}
										className="w-44 max-w-full"
										required
									/>
									<Input
										type="password"
										placeholder="Password (min 8 chars)"
										aria-label="Member password"
										value={memberPassword}
										onChange={(e) => setMemberPassword(e.target.value)}
										minLength={8}
										className="w-44 max-w-full"
										required
									/>
									<select
										className="input w-32 max-w-full"
										aria-label="Member role"
										value={memberRole}
										onChange={(e) => setMemberRole(toNewMemberRole(e.target.value))}
									>
										<option value="member">member</option>
										<option value="admin">admin</option>
									</select>
									<Button
										type="submit"
										variant="primary"
										disabled={
											!memberEmail.trim() ||
											!memberName.trim() ||
											memberPassword.length < 8 ||
											createOrgMember.isPending
										}
									>
										{createOrgMember.isPending ? "Adding…" : "Add member"}
									</Button>
								</form>
							)}
						</div>
						{members.length === 0 ? (
							<EmptyState title="No organization members" hint="No members returned." />
						) : (
							<Table<OrgMember>
								rows={members}
								rowKey={(m) => m.user_id}
								minWidth={680}
								columns={[
									{
										key: "member",
										label: "Member",
										primary: true,
										render: (m) => (
											<>
												<span className="cell-main">{m.name}</span>
												<div className="cell-sub mono">{m.email}</div>
											</>
										),
									},
									{
										key: "role",
										label: "Role",
										render: (m) => <Tag tone={orgRoleTone(m.role)}>{m.role}</Tag>,
									},
									{
										key: "joined",
										label: "Joined",
										nowrap: true,
										render: (m) => <Time value={m.created_at} />,
									},
									{
										key: "actions",
										label: "Actions",
										hideLabel: true,
										align: "right",
										render: (m) => {
											if (!isAdmin) return <span className="muted">read-only</span>;
											const canEditRow = isOwner || m.role !== "owner";
											const selectedRole = roleEdits[m.user_id] ?? toEditableOrgRole(m.role);
											return (
												<div className="row-actions">
													<select
														className="input w-28 max-w-full"
														aria-label={`Role for ${m.email}`}
														disabled={!canEditRow || updateOrgMemberRole.isPending}
														value={selectedRole}
														onChange={(e) =>
															setRoleEdits((prev) => ({
																...prev,
																[m.user_id]: toEditableOrgRole(e.target.value),
															}))
														}
													>
														<option value="member">member</option>
														<option value="admin">admin</option>
														{(isOwner || m.role === "owner") && (
															<option value="owner">owner</option>
														)}
													</select>
													<Button
														size="sm"
														disabled={
															!canEditRow ||
															selectedRole === m.role ||
															updateOrgMemberRole.isPending
														}
														onClick={() =>
															updateOrgMemberRole.mutate({ userId: m.user_id, role: selectedRole })
														}
													>
														Save
													</Button>
												</div>
											);
										},
									},
								]}
							/>
						)}
					</Card>

					<Card
						title="Teams & repository ACLs"
						sub="Repositories without team grants remain open to organization members; adding a grant restricts non-admin access to granted teams."
						testId="teams-acl-card"
					>
						<div className="pad stack-sm">
							{teamNotice && <Notice tone="ok">{teamNotice}</Notice>}
							{activeTeamError && (
								<Notice tone="err">
									{activeTeamError instanceof APIError
										? activeTeamError.message
										: "Team ACL action failed."}
								</Notice>
							)}
							{isAdmin && (
								<form
									className="actions-row"
									onSubmit={onCreateTeam}
									data-testid="create-team-form"
								>
									<Input
										placeholder="Team name (e.g. AppSec)"
										aria-label="Team name"
										value={teamName}
										onChange={(e) => setTeamName(e.target.value)}
										className="w-48 max-w-full"
										required
									/>
									<Input
										placeholder="Optional slug"
										aria-label="Team slug"
										value={teamSlug}
										onChange={(e) => setTeamSlug(e.target.value)}
										className="w-40 max-w-full"
										spellCheck={false}
									/>
									<Input
										placeholder="Description"
										aria-label="Team description"
										value={teamDescription}
										onChange={(e) => setTeamDescription(e.target.value)}
										className="w-56 max-w-full"
									/>
									<Button
										type="submit"
										variant="primary"
										disabled={!teamName.trim() || createTeam.isPending}
									>
										{createTeam.isPending ? "Creating…" : "Create team"}
									</Button>
								</form>
							)}
						</div>
						{teams.length === 0 ? (
							<EmptyState
								title="No teams configured"
								hint="Create a team to assign granular read, triage, or maintain permissions per repository."
							/>
						) : (
							<Table<Team>
								rows={teams}
								rowKey={(t) => t.id}
								minWidth={680}
								columns={[
									{
										key: "name",
										label: "Team",
										primary: true,
										render: (t) => (
											<>
												<span className="cell-main">{t.name}</span>
												<div className="cell-sub mono">
													{t.slug}
													{t.description ? ` · ${t.description}` : ""}
												</div>
											</>
										),
									},
									{
										key: "members",
										label: "Members",
										render: (t) => t.member_count,
									},
									{
										key: "projects",
										label: "Repositories",
										render: (t) => t.project_count,
									},
									{
										key: "actions",
										label: "Actions",
										hideLabel: true,
										align: "right",
										render: (t) => {
											const expanded = selectedTeamId === t.id;
											return (
												<div className="row-actions">
													<Button
														size="sm"
														onClick={() => setSelectedTeamId(expanded ? null : t.id)}
													>
														{expanded ? "Hide" : "Inspect"}
													</Button>
													{isAdmin && (
														<Button
															size="sm"
															variant="danger"
															disabled={deleteTeam.isPending}
															onClick={() => {
																if (
																	window.confirm(
																		`Delete team "${t.name}" and revoke its repository grants?`,
																	)
																) {
																	deleteTeam.mutate(t.id);
																}
															}}
														>
															Delete
														</Button>
													)}
												</div>
											);
										},
									},
								]}
							/>
						)}

						{selectedTeamId && (
							<div className="pad stack-sm" data-testid="team-detail-panel">
								{teamDetail.isLoading ? (
									<Notice>Loading team memberships and repository grants…</Notice>
								) : teamDetail.data ? (
									<div className="grid-2">
										<Card
											title={`${teamDetail.data.team.name} members`}
											sub={`${teamDetail.data.members.length} assigned`}
										>
											<div className="pad stack-sm">
												{isAdmin && members.length > 0 && (
													<form
														className="actions-row"
														onSubmit={(e) => {
															e.preventDefault();
															if (effectiveUserSelect) {
																upsertTeamMember.mutate({
																	teamId: teamDetail.data.team.id,
																	userId: effectiveUserSelect,
																	role: assignTeamRole,
																});
															}
														}}
													>
														<select
															className="input w-52 max-w-full"
															aria-label="Select org member for team"
															value={effectiveUserSelect}
															onChange={(e) => setAssignUserId(e.target.value)}
														>
															{members.map((m) => (
																<option key={m.user_id} value={m.user_id}>
																	{m.email} ({m.role})
																</option>
															))}
														</select>
														<select
															className="input w-36 max-w-full"
															aria-label="Team member role"
															value={assignTeamRole}
															onChange={(e) => setAssignTeamRole(toTeamRole(e.target.value))}
														>
															<option value="member">member</option>
															<option value="maintainer">maintainer</option>
														</select>
														<Button
															type="submit"
															size="sm"
															variant="primary"
															disabled={!effectiveUserSelect || upsertTeamMember.isPending}
														>
															Save member
														</Button>
													</form>
												)}
												{teamDetail.data.members.length === 0 ? (
													<EmptyState
														title="No team members"
														hint="Add an organization member above."
													/>
												) : (
													<Table<TeamMember>
														rows={teamDetail.data.members}
														rowKey={(m) => m.user_id}
														minWidth={420}
														columns={[
															{
																key: "user",
																label: "User",
																primary: true,
																render: (m) => (
																	<>
																		<span className="cell-main">{m.name}</span>
																		<div className="cell-sub mono">{m.email}</div>
																	</>
																),
															},
															{
																key: "role",
																label: "Team role",
																render: (m) => <Tag>{m.role}</Tag>,
															},
															{
																key: "remove",
																label: "Remove",
																hideLabel: true,
																align: "right",
																render: (m) =>
																	isAdmin ? (
																		<Button
																			size="sm"
																			variant="danger"
																			disabled={removeTeamMember.isPending}
																			onClick={() =>
																				removeTeamMember.mutate({
																					teamId: teamDetail.data.team.id,
																					userId: m.user_id,
																				})
																			}
																		>
																			Remove
																		</Button>
																	) : null,
															},
														]}
													/>
												)}
											</div>
										</Card>

										<Card
											title="Repository grants"
											sub={`${teamDetail.data.project_grants.length} granted`}
										>
											<div className="pad stack-sm">
												{isAdmin && projects.length > 0 && (
													<form
														className="actions-row"
														onSubmit={(e) => {
															e.preventDefault();
															if (effectiveProjectSelect) {
																upsertProjectGrant.mutate({
																	teamId: teamDetail.data.team.id,
																	projectId: effectiveProjectSelect,
																	permission: grantPerm,
																});
															}
														}}
													>
														<select
															className="input w-56 max-w-full"
															aria-label="Select repository for team grant"
															value={effectiveProjectSelect}
															onChange={(e) => setGrantProjectId(e.target.value)}
														>
															{projects.map((p) => (
																<option key={p.id} value={p.id}>
																	{p.repo_full_name}
																</option>
															))}
														</select>
														<select
															className="input w-36 max-w-full"
															aria-label="Repository ACL permission"
															value={grantPerm}
															onChange={(e) => setGrantPerm(toRepoPermission(e.target.value))}
														>
															<option value="read">read</option>
															<option value="triage">triage</option>
															<option value="maintain">maintain</option>
														</select>
														<Button
															type="submit"
															size="sm"
															variant="primary"
															disabled={!effectiveProjectSelect || upsertProjectGrant.isPending}
														>
															Save grant
														</Button>
													</form>
												)}
												{teamDetail.data.project_grants.length === 0 ? (
													<EmptyState
														title="No repository grants"
														hint="Grant read, triage, or maintain access to scope repositories to this team."
													/>
												) : (
													<Table<TeamProjectGrant>
														rows={teamDetail.data.project_grants}
														rowKey={(g) => g.project_id}
														minWidth={420}
														columns={[
															{
																key: "repo",
																label: "Repository",
																primary: true,
																render: (g) => (
																	<span className="cell-main mono">{g.repo_full_name}</span>
																),
															},
															{
																key: "perm",
																label: "Permission",
																render: (g) => (
																	<Tag tone={repoPermissionTone(g.permission)}>{g.permission}</Tag>
																),
															},
															{
																key: "revoke",
																label: "Revoke",
																hideLabel: true,
																align: "right",
																render: (g) =>
																	isAdmin ? (
																		<Button
																			size="sm"
																			variant="danger"
																			disabled={deleteProjectGrant.isPending}
																			onClick={() =>
																				deleteProjectGrant.mutate({
																					teamId: teamDetail.data.team.id,
																					projectId: g.project_id,
																				})
																			}
																		>
																			Revoke
																		</Button>
																	) : null,
															},
														]}
													/>
												)}
											</div>
										</Card>
									</div>
								) : null}
							</div>
						)}
					</Card>
				</>
			)}

			{activeTab === "sessions" && <SessionsPanel />}
			{isAdmin && activeTab === "sso" && <SsoPanel />}
			{isAdmin && activeTab === "policy" && <PolicyPanel />}
			{isAdmin && activeTab === "audit" && <AuditPanel />}

			{activeTab === "mcp" && (
				<div className="grid-2">
					<Card title="Official MCP Server (hexu-mcp)" sub="Stdio tool integration">
						<div className="pad stack-sm">
							<p className="note">
								Exposes <strong>37 read-only tools</strong> by default. Opt-in write automation adds{" "}
								<code>hexu_queue_agent_task</code> and <code>hexu_cancel_agent_task</code> (39 tools
								total) when combined with an <code>agent:write</code> token; human approvals remain
								exclusive to the interactive web UI.
							</p>
							<label className="inline-flex items-center gap-2 text-[13px]">
								<input
									type="checkbox"
									checked={mcpWriteEnabled}
									onChange={(e) => setMcpWriteEnabled(e.target.checked)}
								/>
								<span>Enable opt-in agent write tools (39 tools)</span>
							</label>
							<div className="flex items-center justify-between gap-2">
								<span className="text-[12.5px] font-medium">MCP client JSON snippet</span>
								<CopyButton value={mcpConfigSnippet} label="Copy JSON" />
							</div>
							<pre className="pre">{mcpConfigSnippet}</pre>
						</div>
					</Card>
					<Card title="CLI & Device Authorization" sub="Serverless or connected">
						<div className="pad stack-sm">
							<p className="note">
								Connect local developer workstations via browser device authorization without
								copying static credentials manually.
							</p>
							<div className="flex items-center justify-between gap-2">
								<span className="text-[12.5px] font-medium">Authorize terminal session</span>
								<CopyButton value={connectSnippet} label="Copy command" />
							</div>
							<pre className="pre">{connectSnippet}</pre>
							<div className="actions-row">
								<ButtonLink to="/cli-auth" variant="primary" size="sm">
									Approve CLI device code
								</ButtonLink>
								<ButtonLink to="/integrations" size="sm">
									CI/CD Quick-Connect
								</ButtonLink>
							</div>
						</div>
					</Card>
				</div>
			)}

			{activeTab === "instance" && (
				<div className="grid-2">
					<Card title="Account & Organization">
						<div className="pad">
							<KV
								rows={[
									["Email", user?.email],
									["Display name", user?.name || "—"],
									[
										"Role",
										<Tag key="role" tone={orgRoleTone(user?.role ?? "member")}>
											{user?.role}
										</Tag>,
									],
									["User ID", <code key="uid">{user?.id}</code>],
									["Org ID", <code key="oid">{user?.org_id}</code>],
								]}
							/>
						</div>
					</Card>
					<Card
						title="Runtime & Fleet Diagnostics"
						sub={obs ? obs.service_name : "Live telemetry"}
						actions={
							<ButtonLink to="/jobs" size="sm">
								Open Jobs & Fleet
							</ButtonLink>
						}
					>
						<div className="pad stack-sm">
							{observabilityQuery.isLoading || fleetQuery.isLoading ? (
								<div className="note">Loading runtime telemetry…</div>
							) : obs ? (
								<KV
									rows={[
										["Instance ID", <code key="inst">{obs.instance_id}</code>],
										["Region", <code>{obs.region || "default"}</code>],
										[
											"Scheduler leader",
											<StatusTag
												key="lead"
												status={obs.is_scheduler_leader ? "succeeded" : "online"}
												label={obs.is_scheduler_leader ? "leader" : "standby"}
											/>,
										],
										["Artifact storage", <code>{obs.artifact_storage_backend}</code>],
										["Metrics auth", <code>{obs.metrics_auth_mode}</code>],
										["OTLP tracing", obs.otlp_enabled ? obs.otlp_protocol : "disabled"],
										["Worker pools", String(fleet?.pools?.length ?? 0)],
										["Online scan workers", String(obs.scan_workers_online)],
									]}
								/>
							) : (
								<div className="note">Runtime status unavailable.</div>
							)}
						</div>
					</Card>
				</div>
			)}
		</>
	);
}
