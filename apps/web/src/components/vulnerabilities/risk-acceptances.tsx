import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { api, APIError, type ResponseOf } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { shortSHA } from "../../lib/format";
import { Button, Card, EmptyState, Notice, PageLoading, Tag, Time, type Tone } from "../ui";

export type ProjectFindings = ResponseOf<"/projects/{id}/findings", "get">;
export type Finding = ProjectFindings["findings"][number];
type RiskAcceptancesResponse = ResponseOf<"/risk-acceptances", "get">;
type RiskAcceptanceDetailResponse = ResponseOf<"/risk-acceptances/{id}", "get">;
export type RiskAcceptance = RiskAcceptancesResponse["risk_acceptances"][number];
export type Assessment = NonNullable<ProjectFindings["findings"][number]["assessment"]>;

export const JUSTIFICATIONS: [string, string][] = [
	["component_not_present", "Component not present"],
	["vulnerable_code_not_present", "Vulnerable code not present"],
	["vulnerable_code_not_in_execute_path", "Not in execute path"],
	["vulnerable_code_cannot_be_controlled_by_adversary", "Cannot be controlled by adversary"],
	["inline_mitigations_already_exist", "Inline mitigation exists"],
];

export function assessmentTone(state?: string) {
	if (state === "fixed" || state === "not_affected") return "ok" as const;
	if (state === "affected") return "err" as const;
	if (state === "under_investigation") return "warn" as const;
	return "outline" as const;
}

export function apiErrorMessage(err: unknown, fallback = "Request failed."): string {
	return err instanceof APIError ? err.message : err instanceof Error ? err.message : fallback;
}

export function findingKey(f: Finding): string {
	return `${f.package_purl}\0${f.vulnerability_id}\0${f.source_path}`;
}

export type RiskKind = "risk_acceptance" | "false_positive" | "bulk_triage";
export type VexState = "under_investigation" | "affected" | "fixed" | "not_affected";

function defaultExpiryDate(days = 30): string {
	return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

function riskStatusTone(status: string): Tone {
	switch (status) {
		case "approved":
			return "ok";
		case "pending":
			return "warn";
		case "rejected":
		case "revoked":
			return "err";
		default:
			return "outline";
	}
}

function allowedStatesForKind(kind: RiskKind): VexState[] {
	switch (kind) {
		case "risk_acceptance":
			return ["affected", "not_affected"];
		case "false_positive":
			return ["not_affected"];
		case "bulk_triage":
			return ["under_investigation", "affected", "fixed", "not_affected"];
	}
}

const VEX_STATE_LABELS: Record<VexState, string> = {
	under_investigation: "Under investigation",
	affected: "Affected",
	fixed: "Fixed",
	not_affected: "Not affected",
};

export function RiskAcceptancesSection({
	projectId,
	findings,
	hasEvidence,
	onChanged,
}: {
	projectId: string;
	findings: Finding[];
	hasEvidence: boolean;
	onChanged: () => void;
}) {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const encodedProjectId = encodeURIComponent(projectId);

	const [composerOpen, setComposerOpen] = useState(false);
	const [title, setTitle] = useState("");
	const [kind, setKind] = useState<RiskKind>("risk_acceptance");
	const [state, setState] = useState<VexState>("affected");
	const [justification, setJustification] = useState("");
	const [expiresDate, setExpiresDate] = useState(() => defaultExpiryDate(30));
	const [reason, setReason] = useState("");
	const [actionStatement, setActionStatement] = useState("");
	const [selected, setSelected] = useState<Record<string, boolean>>({});
	const [expandedId, setExpandedId] = useState<string | null>(null);
	const [actionError, setActionError] = useState<string | null>(null);

	const visibleFindings = findings.slice(0, 50);

	const listQuery = useQuery({
		queryKey: ["risk-acceptances", projectId],
		queryFn: () =>
			api.get<RiskAcceptancesResponse>(`/risk-acceptances?project_id=${encodedProjectId}&limit=50`),
		enabled: projectId !== "",
	});

	const detailQuery = useQuery({
		queryKey: ["risk-acceptance", expandedId],
		queryFn: () => api.get<RiskAcceptanceDetailResponse>(`/risk-acceptances/${expandedId}`),
		enabled: expandedId !== null,
	});

	const invalidateRequests = (alsoFindings = false) => {
		void qc.invalidateQueries({ queryKey: ["risk-acceptances", projectId] });
		if (expandedId) {
			void qc.invalidateQueries({ queryKey: ["risk-acceptance", expandedId] });
		}
		if (alsoFindings) {
			onChanged();
		}
	};

	const handleKindChange = (nextKind: RiskKind) => {
		setKind(nextKind);
		if (nextKind === "risk_acceptance") {
			if (state !== "affected" && state !== "not_affected") {
				setState("affected");
				setJustification("");
			}
			if (!expiresDate) {
				setExpiresDate(defaultExpiryDate(30));
			}
		} else if (nextKind === "false_positive") {
			setState("not_affected");
			if (!justification) {
				setJustification("vulnerable_code_not_in_execute_path");
			}
		}
	};

	const handleStateChange = (nextState: VexState) => {
		setState(nextState);
		if (nextState !== "not_affected") {
			setJustification("");
		}
	};

	const createRequest = useMutation({
		mutationFn: async () => {
			const chosen = visibleFindings.filter((f) => selected[findingKey(f)]);
			if (chosen.length === 0) {
				throw new Error("Select at least one baseline finding to include.");
			}
			return api.post<RiskAcceptanceDetailResponse>(
				`/projects/${encodedProjectId}/risk-acceptances`,
				{
					title: title.trim(),
					kind,
					state,
					justification: state === "not_affected" ? justification : "",
					reason: reason.trim(),
					impact_statement: "",
					action_statement: actionStatement.trim(),
					expires_at: expiresDate ? new Date(`${expiresDate}T23:59:59Z`).toISOString() : null,
					items: chosen.map((f) => ({
						vulnerability_id: f.vulnerability_id,
						package_purl: f.package_purl,
						source_path: f.source_path,
					})),
				},
			);
		},
		onSuccess: (res) => {
			setTitle("");
			setReason("");
			setActionStatement("");
			setSelected({});
			setComposerOpen(false);
			setExpandedId(res.risk_acceptance.id);
			setActionError(null);
			invalidateRequests(false);
		},
	});

	const approveRequest = useMutation({
		mutationFn: (r: RiskAcceptance) =>
			api.post(`/risk-acceptances/${r.id}/approve`, {
				request_digest: r.request_digest,
				decision_note: "",
			}),
		onSuccess: () => {
			setActionError(null);
			invalidateRequests(true);
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const rejectRequest = useMutation({
		mutationFn: (id: string) => api.post(`/risk-acceptances/${id}/reject`, { decision_note: "" }),
		onSuccess: () => {
			setActionError(null);
			invalidateRequests(false);
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const cancelRequest = useMutation({
		mutationFn: (id: string) => api.post(`/risk-acceptances/${id}/cancel`, { decision_note: "" }),
		onSuccess: () => {
			setActionError(null);
			invalidateRequests(false);
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const revokeRequest = useMutation({
		mutationFn: (id: string) => api.post(`/risk-acceptances/${id}/revoke`, { revocation_note: "" }),
		onSuccess: () => {
			setActionError(null);
			invalidateRequests(true);
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const requests = listQuery.data?.risk_acceptances ?? [];
	const selectedCount = visibleFindings.filter((f) => selected[findingKey(f)]).length;
	const stateOptions = allowedStatesForKind(kind);

	return (
		<Card
			title="Bulk risk acceptance & suppression workflows"
			sub="Propose, approve, reject, or revoke multi-finding risk acceptances and false-positive suppressions backed by OpenVEX"
			testId="risk-acceptances-card"
			actions={
				hasEvidence && findings.length > 0 ? (
					<Button
						size="sm"
						variant={composerOpen ? "default" : "primary"}
						onClick={() => setComposerOpen((open) => !open)}
					>
						{composerOpen ? "Close form" : "New bulk request"}
					</Button>
				) : undefined
			}
		>
			{composerOpen && hasEvidence && findings.length > 0 && (
				<div className="pad">
					<form
						onSubmit={(e) => {
							e.preventDefault();
							createRequest.mutate();
						}}
					>
						<div className="actions-row">
							<label className="w-80 max-w-full">
								Title
								<input
									className="input"
									value={title}
									onChange={(e) => setTitle(e.target.value)}
									placeholder="e.g. Accept transient advisory with compensating WAF"
									required
									maxLength={200}
								/>
							</label>
							<label className="w-52 max-w-full">
								Workflow
								<select
									className="input"
									value={kind}
									onChange={(e) => handleKindChange(e.target.value as RiskKind)}
								>
									<option value="risk_acceptance">Risk acceptance</option>
									<option value="false_positive">False positive</option>
									<option value="bulk_triage">Bulk triage</option>
								</select>
							</label>
							<label className="w-52 max-w-full">
								OpenVEX state
								<select
									className="input"
									value={state}
									onChange={(e) => handleStateChange(e.target.value as VexState)}
								>
									{stateOptions.map((opt) => (
										<option key={opt} value={opt}>
											{VEX_STATE_LABELS[opt]}
										</option>
									))}
								</select>
							</label>
							<label className="w-64 max-w-full">
								Justification
								<select
									className="input"
									value={justification}
									disabled={state !== "not_affected"}
									required={state === "not_affected"}
									onChange={(e) => setJustification(e.target.value)}
								>
									<option value="">
										{state === "not_affected" ? "Select justification…" : "Not applicable"}
									</option>
									{JUSTIFICATIONS.map(([value, label]) => (
										<option key={value} value={value}>
											{label}
										</option>
									))}
								</select>
							</label>
							<label className="w-44 max-w-full">
								Expires
								<input
									className="input"
									type="date"
									value={expiresDate}
									required={kind === "risk_acceptance"}
									onChange={(e) => setExpiresDate(e.target.value)}
								/>
							</label>
						</div>
						<div className="actions-row">
							<label className="w-96 max-w-full">
								Reason
								<textarea
									className="input"
									rows={2}
									value={reason}
									onChange={(e) => setReason(e.target.value)}
									placeholder="Compensating controls, exploitability analysis, or audit justification"
									required
									maxLength={4000}
								/>
							</label>
							<label className="w-80 max-w-full">
								Action statement (optional)
								<input
									className="input"
									value={actionStatement}
									onChange={(e) => setActionStatement(e.target.value)}
									placeholder="Planned remediation or review milestone"
									maxLength={1000}
								/>
							</label>
						</div>
						<div className="section-label">
							Target findings ({selectedCount} selected of {visibleFindings.length} shown)
						</div>
						{findings.length > visibleFindings.length && (
							<p className="note" data-testid="risk-acceptance-selector-note">
								Showing the first {visibleFindings.length} of {findings.length.toLocaleString()}{" "}
								findings in this selector. If a finding isn't listed, narrow the filters on the
								vulnerabilities list (or run a scan on a smaller repository) and reopen this form.
							</p>
						)}
						<div className="actions-row">
							<Button
								size="sm"
								onClick={() => {
									const next: Record<string, boolean> = {};
									for (const f of visibleFindings) next[findingKey(f)] = true;
									setSelected(next);
								}}
							>
								Select all shown
							</Button>
							<Button size="sm" onClick={() => setSelected({})}>
								Clear
							</Button>
						</div>
						<div className="actions-row">
							{visibleFindings.map((f) => {
								const key = findingKey(f);
								const checked = Boolean(selected[key]);
								return (
									<label key={key} className="tag tag-outline cursor-pointer max-w-full">
										<input
											type="checkbox"
											checked={checked}
											onChange={(e) =>
												setSelected((prev) => ({
													...prev,
													[key]: e.target.checked,
												}))
											}
										/>
										<span>
											{f.vulnerability_id} · {f.package_name}@{f.package_version}
										</span>
									</label>
								);
							})}
						</div>
						{createRequest.isError && (
							<div className="pad">
								<Notice tone="err">{apiErrorMessage(createRequest.error)}</Notice>
							</div>
						)}
						<div className="actions-row">
							<Button
								type="submit"
								variant="primary"
								size="sm"
								disabled={
									createRequest.isPending ||
									selectedCount === 0 ||
									title.trim() === "" ||
									reason.trim() === ""
								}
							>
								{createRequest.isPending ? "Submitting…" : "Submit bulk request"}
							</Button>
						</div>
					</form>
				</div>
			)}

			{actionError && (
				<div className="pad">
					<Notice tone="err">{actionError}</Notice>
				</div>
			)}

			{listQuery.isError ? (
				<div className="pad">
					<Notice tone="err">{apiErrorMessage(listQuery.error)}</Notice>
				</div>
			) : listQuery.isLoading ? (
				<PageLoading />
			) : requests.length === 0 ? (
				<EmptyState
					icon={<ShieldCheck size={18} strokeWidth={1.6} />}
					title="No bulk workflow requests yet"
					hint={
						hasEvidence && findings.length > 0
							? "Propose a bulk risk-acceptance or false-positive suppression request to govern multiple findings under OpenVEX."
							: "Bulk risk-acceptance requests attach to persisted dependency scan findings once a scan succeeds."
					}
				/>
			) : (
				<div className="pad">
					{requests.map((r: RiskAcceptance) => {
						const expanded = expandedId === r.id;
						const detail =
							expanded && detailQuery.data?.risk_acceptance.id === r.id ? detailQuery.data : null;
						const canCancel =
							r.status === "pending" && (canAdmin || (user?.id && r.requested_by === user.id));
						return (
							<div key={r.id} className="drawer-item">
								<div className="row-actions">
									<strong>{r.title}</strong>
									<Tag tone={riskStatusTone(r.status)}>{r.status}</Tag>
									<span className="muted text-[12px]">{r.kind.replaceAll("_", " ")}</span>
									<Tag tone={assessmentTone(r.state)}>{r.state.replaceAll("_", " ")}</Tag>
									<span className="muted text-[12px] num">{r.item_count} findings</span>
									<span className="cell-sub">
										{r.expires_at ? (
											<>
												Expires <Time value={r.expires_at} />
											</>
										) : (
											"No expiry"
										)}
									</span>
									<span className="cell-sub">
										<Time value={r.created_at} />
									</span>
								</div>
								<div className="actions-row">
									<Button size="sm" onClick={() => setExpandedId(expanded ? null : r.id)}>
										{expanded ? "Hide" : "Details"}
									</Button>
									{r.status === "pending" && canAdmin && (
										<Button
											size="sm"
											variant="primary"
											disabled={approveRequest.isPending}
											onClick={() => approveRequest.mutate(r)}
										>
											Approve
										</Button>
									)}
									{r.status === "pending" && canAdmin && (
										<Button
											size="sm"
											variant="danger"
											disabled={rejectRequest.isPending}
											onClick={() => rejectRequest.mutate(r.id)}
										>
											Reject
										</Button>
									)}
									{canCancel && (
										<Button
											size="sm"
											disabled={cancelRequest.isPending}
											onClick={() => cancelRequest.mutate(r.id)}
										>
											Cancel
										</Button>
									)}
									{r.status === "approved" && canAdmin && (
										<Button
											size="sm"
											variant="danger"
											disabled={revokeRequest.isPending}
											onClick={() => revokeRequest.mutate(r.id)}
										>
											Revoke
										</Button>
									)}
								</div>
								{expanded && detailQuery.isLoading && <PageLoading />}
								{expanded && detailQuery.isError && (
									<Notice tone="err">{apiErrorMessage(detailQuery.error)}</Notice>
								)}
								{detail && (
									<div className="pad">
										<div className="cell-sub">Reason: {detail.risk_acceptance.reason}</div>
										{detail.risk_acceptance.justification && (
											<div className="cell-sub">
												Justification: {detail.risk_acceptance.justification}
											</div>
										)}
										{detail.risk_acceptance.action_statement && (
											<div className="cell-sub">
												Action: {detail.risk_acceptance.action_statement}
											</div>
										)}
										{detail.risk_acceptance.decision_note && (
											<div className="cell-sub">
												Decision note: {detail.risk_acceptance.decision_note}
											</div>
										)}
										{detail.risk_acceptance.revocation_note && (
											<div className="cell-sub">
												Revocation note: {detail.risk_acceptance.revocation_note}
											</div>
										)}
										<div className="cell-sub mono">
											digest {shortSHA(detail.risk_acceptance.request_digest, 16)}
										</div>
										{detail.items.map((item) => (
											<div key={item.id} className="actions-row">
												<span className="mono">{item.vulnerability_id}</span>
												<span className="cell-sub mono">{item.package_purl}</span>
												<span className="cell-sub mono">{item.source_path}</span>
												{item.applied_assessment_id && <Tag tone="ok">Applied</Tag>}
											</div>
										))}
									</div>
								)}
							</div>
						);
					})}
				</div>
			)}
		</Card>
	);
}
