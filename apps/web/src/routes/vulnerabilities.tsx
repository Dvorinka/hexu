import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { Download, ShieldCheck, ShieldQuestion } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import { EvidenceSummary, FindingsTable, Severity } from "../components/findings";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Stat,
	Stats,
	Tag,
	Time,
	type Tone,
} from "../components/ui";
import { Link } from "react-router-dom";

type Projects = ResponseOf<"/projects", "get">;
type ProjectFindings = ResponseOf<"/projects/{id}/findings", "get">;
type RiskAcceptancesResponse = ResponseOf<"/risk-acceptances", "get">;
type RiskAcceptanceDetailResponse = ResponseOf<"/risk-acceptances/{id}", "get">;
type RiskAcceptance = RiskAcceptancesResponse["risk_acceptances"][number];
type RemediationPlansResponse = ResponseOf<"/remediation-plans", "get">;
type RemediationPlanDetailResponse = ResponseOf<"/remediation-plans/{id}", "get">;
type RemediationPlan = RemediationPlansResponse["remediation_plans"][number];
const PAGE = 100;

type Assessment = NonNullable<ProjectFindings["findings"][number]["assessment"]>;
type Finding = ProjectFindings["findings"][number];
type UpsertAssessment = { assessment: Assessment };

const JUSTIFICATIONS: [string, string][] = [
	["component_not_present", "Component not present"],
	["vulnerable_code_not_present", "Vulnerable code not present"],
	["vulnerable_code_not_in_execute_path", "Not in execute path"],
	["vulnerable_code_cannot_be_controlled_by_adversary", "Cannot be controlled by adversary"],
	["inline_mitigations_already_exist", "Inline mitigation exists"],
];

function assessmentTone(state?: string) {
	if (state === "fixed" || state === "not_affected") return "ok" as const;
	if (state === "affected") return "err" as const;
	if (state === "under_investigation") return "warn" as const;
	return "outline" as const;
}

function AssessmentControl({
	projectId,
	finding,
	onSaved,
}: {
	projectId: string;
	finding: Finding;
	onSaved: () => void;
}) {
	const existing = finding.assessment;
	const save = useMutation({
		mutationFn: (form: FormData) => {
			const expires = String(form.get("expires_at") || "");
			return api.put<UpsertAssessment>(`/projects/${projectId}/finding-assessments`, {
				vulnerability_id: finding.vulnerability_id,
				package_purl: finding.package_purl,
				source_path: finding.source_path,
				state: form.get("state"),
				justification: form.get("justification") || "",
				detail: form.get("detail") || "",
				impact_statement: "",
				action_statement: "",
				expires_at: expires ? new Date(expires + "T23:59:59Z").toISOString() : null,
			});
		},
		onSuccess: onSaved,
	});
	return (
		<details className="assess">
			<summary>
				<Tag tone={assessmentTone(existing?.state)}>
					{existing?.state.replaceAll("_", " ") ?? "unassessed"}
				</Tag>
			</summary>
			{existing?.risk_acceptance_id && (
				<div className="cell-sub">Applied via bulk risk acceptance</div>
			)}
			<form
				className="assess-form"
				onSubmit={(e) => {
					e.preventDefault();
					save.mutate(new FormData(e.currentTarget));
				}}
			>
				<label>
					State
					<select
						className="input"
						name="state"
						defaultValue={existing?.state ?? "under_investigation"}
					>
						<option value="under_investigation">Under investigation</option>
						<option value="affected">Affected</option>
						<option value="fixed">Fixed</option>
						<option value="not_affected">Not affected</option>
					</select>
				</label>
				<label>
					Justification for not affected
					<select
						className="input"
						name="justification"
						defaultValue={existing?.justification ?? ""}
					>
						<option value="">Not applicable</option>
						{JUSTIFICATIONS.map(([value, label]) => (
							<option key={value} value={value}>
								{label}
							</option>
						))}
					</select>
				</label>
				<label>
					Detail
					<textarea
						className="input"
						name="detail"
						rows={3}
						defaultValue={existing?.detail ?? ""}
						placeholder="Evidence, exploitability, reachability, or remediation note"
					/>
				</label>
				<label>
					Expires
					<input
						className="input"
						name="expires_at"
						type="date"
						defaultValue={existing?.expires_at?.slice(0, 10) ?? ""}
					/>
				</label>
				{save.isError && <Notice tone="err">{save.error.message}</Notice>}
				<Button variant="primary" size="sm" type="submit" disabled={save.isPending}>
					{save.isPending ? "Saving…" : "Save assessment"}
				</Button>
			</form>
		</details>
	);
}

function apiErrorMessage(err: unknown, fallback = "Request failed."): string {
	return err instanceof APIError ? err.message : err instanceof Error ? err.message : fallback;
}

function remediationStatusTone(status: string): Tone {
	switch (status) {
		case "verified":
			return "ok";
		case "verifying":
		case "in_progress":
			return "live";
		case "failed":
			return "err";
		case "draft":
			return "warn";
		default:
			return "outline";
	}
}

function verificationStatusTone(status: string): Tone {
	switch (status) {
		case "passed":
			return "ok";
		case "running":
			return "live";
		case "failed":
			return "err";
		case "inconclusive":
			return "warn";
		default:
			return "outline";
	}
}

function outcomeTone(outcome: string): Tone {
	switch (outcome) {
		case "resolved":
			return "ok";
		case "persisted":
			return "err";
		case "inconclusive":
			return "warn";
		default:
			return "outline";
	}
}

function findingKey(f: Finding): string {
	return `${f.package_purl}\0${f.vulnerability_id}\0${f.source_path}`;
}

type RiskKind = "risk_acceptance" | "false_positive" | "bulk_triage";
type VexState = "under_investigation" | "affected" | "fixed" | "not_affected";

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

function RiskAcceptancesSection({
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
							<div key={r.id} className="pad">
								<div className="actions-row">
									<strong>{r.title}</strong>
									<Tag tone={riskStatusTone(r.status)}>{r.status}</Tag>
									<Tag tone="outline">{r.kind.replaceAll("_", " ")}</Tag>
									<Tag tone={assessmentTone(r.state)}>{r.state.replaceAll("_", " ")}</Tag>
									<Tag tone="outline">{r.item_count} findings</Tag>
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

function RemediationPlansSection({
	projectId,
	findings,
	hasEvidence,
}: {
	projectId: string;
	findings: Finding[];
	hasEvidence: boolean;
}) {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const encodedProjectId = encodeURIComponent(projectId);

	const [composerOpen, setComposerOpen] = useState(false);
	const [title, setTitle] = useState("");
	const [summary, setSummary] = useState("");
	const [selected, setSelected] = useState<Record<string, boolean>>({});
	const [expandedId, setExpandedId] = useState<string | null>(null);
	const [actionError, setActionError] = useState<string | null>(null);

	const plansQuery = useQuery({
		queryKey: ["remediation-plans", projectId],
		queryFn: () =>
			api.get<RemediationPlansResponse>(
				`/remediation-plans?project_id=${encodedProjectId}&limit=50`,
			),
		enabled: projectId !== "",
	});

	const detailQuery = useQuery({
		queryKey: ["remediation-plan", expandedId],
		queryFn: () => api.get<RemediationPlanDetailResponse>(`/remediation-plans/${expandedId}`),
		enabled: expandedId !== null,
	});

	const invalidatePlans = () => {
		void qc.invalidateQueries({ queryKey: ["remediation-plans", projectId] });
		if (expandedId) {
			void qc.invalidateQueries({ queryKey: ["remediation-plan", expandedId] });
		}
	};

	const createPlan = useMutation({
		mutationFn: async () => {
			const chosen = findings.filter((f) => selected[findingKey(f)]);
			if (chosen.length === 0) {
				throw new Error("Select at least one baseline finding to include.");
			}
			return api.post<RemediationPlanDetailResponse>(
				`/projects/${encodedProjectId}/remediation-plans`,
				{
					title: title.trim(),
					summary: summary.trim(),
					items: chosen.map((f) => ({
						vulnerability_id: f.vulnerability_id,
						package_purl: f.package_purl,
						source_path: f.source_path,
						target_version: f.fixed_versions[0] ?? "",
					})),
				},
			);
		},
		onSuccess: (res) => {
			setTitle("");
			setSummary("");
			setSelected({});
			setComposerOpen(false);
			setExpandedId(res.remediation_plan.id);
			setActionError(null);
			invalidatePlans();
		},
	});

	const queueUpdate = useMutation({
		mutationFn: (planId: string) =>
			api.post(`/remediation-plans/${planId}/queue-update`, { grouping: "ecosystem" }),
		onSuccess: () => {
			setActionError(null);
			invalidatePlans();
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const verifyPlan = useMutation({
		mutationFn: (planId: string) => api.post(`/remediation-plans/${planId}/verify`, {}),
		onSuccess: () => {
			setActionError(null);
			invalidatePlans();
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const cancelPlan = useMutation({
		mutationFn: (planId: string) => api.post(`/remediation-plans/${planId}/cancel`, {}),
		onSuccess: () => {
			setActionError(null);
			invalidatePlans();
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const plans = plansQuery.data?.remediation_plans ?? [];
	const selectedCount = findings.filter((f) => selected[findingKey(f)]).length;

	return (
		<Card
			title="Remediation plans & verification scans"
			sub="Track targeted findings across update orchestration and automated post-remediation scan reconciliation"
			testId="remediation-plans-card"
			actions={
				canAdmin && hasEvidence && findings.length > 0 ? (
					<Button
						size="sm"
						variant={composerOpen ? "default" : "primary"}
						onClick={() => setComposerOpen((open) => !open)}
					>
						{composerOpen ? "Close form" : "New remediation plan"}
					</Button>
				) : undefined
			}
		>
			{composerOpen && canAdmin && hasEvidence && findings.length > 0 && (
				<div className="pad">
					<form
						onSubmit={(e) => {
							e.preventDefault();
							createPlan.mutate();
						}}
					>
						<div className="actions-row">
							<label className="w-80 max-w-full">
								Plan title
								<input
									className="input"
									value={title}
									onChange={(e) => setTitle(e.target.value)}
									placeholder="e.g. Patch npm high-severity advisories"
									required
									maxLength={200}
								/>
							</label>
							<label className="w-96 max-w-full">
								Summary (optional)
								<input
									className="input"
									value={summary}
									onChange={(e) => setSummary(e.target.value)}
									placeholder="Remediation notes or rollout window"
									maxLength={1000}
								/>
							</label>
						</div>
						<div className="section-label">
							Baseline findings ({selectedCount} selected of {findings.length} shown)
						</div>
						<div className="actions-row">
							{findings.slice(0, 25).map((f) => {
								const key = findingKey(f);
								const checked = Boolean(selected[key]);
								const fix = f.fixed_versions[0];
								return (
									<label key={key} className="tag tag-outline cursor-pointer">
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
											{fix ? ` -> ${fix}` : ""}
										</span>
									</label>
								);
							})}
						</div>
						{createPlan.isError && (
							<div className="pad">
								<Notice tone="err">{apiErrorMessage(createPlan.error)}</Notice>
							</div>
						)}
						<div className="actions-row">
							<Button
								type="submit"
								variant="primary"
								size="sm"
								disabled={createPlan.isPending || selectedCount === 0 || title.trim() === ""}
							>
								{createPlan.isPending ? "Creating…" : "Create remediation plan"}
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

			{plansQuery.isError ? (
				<div className="pad">
					<Notice tone="err">{apiErrorMessage(plansQuery.error)}</Notice>
				</div>
			) : plansQuery.isLoading ? (
				<PageLoading />
			) : plans.length === 0 ? (
				<EmptyState
					icon={<ShieldCheck size={18} strokeWidth={1.6} />}
					title="No remediation plans yet"
					hint={
						hasEvidence && findings.length > 0
							? "Create a remediation plan from baseline findings to track fix rollout and verify resolution with an automated dependency scan."
							: "Remediation plans link baseline dependency scan findings to update plans and verification scans once findings are present."
					}
				/>
			) : (
				<div className="pad">
					{plans.map((p: RemediationPlan) => {
						const expanded = expandedId === p.id;
						const terminal = p.status === "verified" || p.status === "cancelled";
						const detail =
							expanded && detailQuery.data?.remediation_plan.id === p.id ? detailQuery.data : null;
						return (
							<div key={p.id} className="pad">
								<div className="actions-row">
									<strong>{p.title}</strong>
									<Tag tone={remediationStatusTone(p.status)}>{p.status.replaceAll("_", " ")}</Tag>
									<Tag tone={verificationStatusTone(p.verification_status)}>
										verify: {p.verification_status}
									</Tag>
									<Tag tone="outline">
										{p.resolved_count}/{p.item_count} resolved
									</Tag>
									<span className="cell-sub">
										baseline{" "}
										<Link className="link mono" to={`/scans/${p.baseline_scan_request_id}`}>
											{shortSHA(p.baseline_scan_request_id, 8)}
										</Link>
									</span>
									{p.update_request_id && (
										<span className="cell-sub">
											<Link className="link" to="/updates">
												update {shortSHA(p.update_request_id, 8)}
											</Link>
										</span>
									)}
									{p.verification_scan_request_id && (
										<span className="cell-sub">
											verify scan{" "}
											<Link className="link mono" to={`/scans/${p.verification_scan_request_id}`}>
												{shortSHA(p.verification_scan_request_id, 8)}
											</Link>
										</span>
									)}
									<span className="cell-sub">
										<Time value={p.updated_at} />
									</span>
								</div>
								{p.verification_summary && <div className="cell-sub">{p.verification_summary}</div>}
								<div className="actions-row">
									<Button size="sm" onClick={() => setExpandedId(expanded ? null : p.id)}>
										{expanded ? "Hide items" : "Inspect items"}
									</Button>
									{canAdmin && !terminal && !p.update_request_id && (
										<Button
											size="sm"
											disabled={queueUpdate.isPending}
											onClick={() => queueUpdate.mutate(p.id)}
										>
											Queue update plan
										</Button>
									)}
									{canAdmin && !terminal && (
										<Button
											size="sm"
											variant="primary"
											disabled={verifyPlan.isPending || p.status === "verifying"}
											onClick={() => verifyPlan.mutate(p.id)}
										>
											{p.status === "verifying" ? "Verification running…" : "Run verification scan"}
										</Button>
									)}
									{canAdmin && !terminal && (
										<Button
											size="sm"
											variant="danger"
											disabled={cancelPlan.isPending}
											onClick={() => cancelPlan.mutate(p.id)}
										>
											Cancel
										</Button>
									)}
								</div>
								{expanded && detailQuery.isLoading && <PageLoading />}
								{expanded && detailQuery.isError && (
									<Notice tone="err">{apiErrorMessage(detailQuery.error)}</Notice>
								)}
								{detail && (
									<div className="pad">
										{detail.items.map((item) => (
											<div key={item.id} className="actions-row">
												<span className="mono">{item.vulnerability_id}</span>
												<span>
													{item.package_name}@{item.package_version}
													{item.target_version ? ` -> ${item.target_version}` : ""}
												</span>
												<Severity value={item.baseline_severity} />
												<span className="cell-sub mono">{item.source_path}</span>
												<Tag tone={outcomeTone(item.verification_outcome)}>
													{item.verification_outcome}
												</Tag>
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

export function VulnerabilitiesPage() {
	const qc = useQueryClient();
	const [params, setParams] = useSearchParams();
	const [offset, setOffset] = useState(0);
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const list = projects.data?.projects ?? [];
	const projectId = params.get("project") || list[0]?.id || "";
	const query = useQuery({
		queryKey: ["project-findings", projectId, offset],
		queryFn: () =>
			api.get<ProjectFindings>(`/projects/${projectId}/findings?limit=${PAGE}&offset=${offset}`),
		enabled: projectId !== "",
	});
	if (projects.isLoading) return <PageLoading />;
	const header = (actions?: React.ReactNode) => (
		<PageHeader
			title="Vulnerabilities"
			desc="Findings of the latest succeeded OSV-Scanner dependency scan per repository. Evidence is never merged across scans or manifests."
			actions={actions}
		/>
	);
	if (list.length === 0) {
		return (
			<>
				{header()}
				<Card>
					<EmptyState
						title="No repositories imported"
						hint="Findings belong to scans of imported repositories."
						action={
							<ButtonLink to="/integrations" variant="primary">
								Open integrations
							</ButtonLink>
						}
					/>
				</Card>
			</>
		);
	}
	const data = query.data;
	const evidence = data?.evidence ?? null;
	const total = data?.page.total ?? 0;
	const encodedProjectId = encodeURIComponent(projectId);
	const picker = (
		<div className="actions-row">
			<select
				className="input w-72 max-w-full"
				aria-label="Repository"
				value={projectId}
				onChange={(e) => {
					setOffset(0);
					setParams({ project: e.target.value });
				}}
			>
				{list.map((p) => (
					<option key={p.id} value={p.id}>
						{p.repo_full_name}
					</option>
				))}
			</select>
			<a className="btn btn-sm" href="/api/v1/reports/portfolio?download=true" download>
				<Download size={13} strokeWidth={1.8} aria-hidden="true" />
				Portfolio JSON
			</a>
		</div>
	);
	return (
		<>
			{header(picker)}
			{query.isLoading && <PageLoading />}
			{query.isError && (
				<Card>
					<EmptyState
						title="Findings unavailable"
						hint="The control plane could not load findings for this repository."
					/>
				</Card>
			)}
			{data && !evidence && (
				<Card>
					<EmptyState
						icon={<ShieldQuestion size={18} strokeWidth={1.6} />}
						title="Unscanned"
						hint="No succeeded scan has produced evidence for this repository yet. That does not mean it is clean."
						action={
							<ButtonLink to={`/projects/${projectId}`} variant="primary">
								Open project
							</ButtonLink>
						}
					/>
				</Card>
			)}
			{data && evidence && (
				<>
					<Stats label="Scan evidence summary">
						<Stat
							label="Findings"
							value={evidence.finding_count}
							tone={evidence.finding_count > 0 ? "err" : "ok"}
						/>
						<Stat label="Packages scanned" value={evidence.package_count} />
						<Stat
							label="Warnings"
							value={evidence.warnings.length}
							tone={evidence.warnings.length > 0 ? "warn" : undefined}
						/>
						<Stat
							label="Output"
							value={evidence.truncated ? "Truncated" : "Complete"}
							tone={evidence.truncated ? "err" : undefined}
						/>
					</Stats>
					<div className="grid-main">
						<Card
							title="Findings"
							sub={`${total} rows`}
							actions={<Pager offset={offset} total={total} page={PAGE} onChange={setOffset} />}
						>
							<FindingsTable
								findings={data.findings}
								action={(finding) => (
									<AssessmentControl
										projectId={projectId}
										finding={finding}
										onSaved={() => qc.invalidateQueries({ queryKey: ["project-findings"] })}
									/>
								)}
								empty="OSV-Scanner reported no vulnerabilities for the scanned manifests at that commit. Transitive dependencies absent from lockfiles and vulnerabilities published after the scan are not covered."
							/>
						</Card>
						<Card title="Evidence provenance" sub="Latest succeeded scan">
							<EvidenceSummary evidence={evidence} />
							<div className="section-label">Compliance exports</div>
							<div className="pad">
								<div className="actions-row">
									<a
										className="btn btn-sm"
										href={`/api/v1/projects/${encodedProjectId}/vex`}
										download
									>
										<Download size={13} strokeWidth={1.8} aria-hidden="true" />
										OpenVEX 0.2.0
									</a>
									<a
										className="btn btn-sm"
										href={`/api/v1/projects/${encodedProjectId}/report?format=json&download=true`}
										download
									>
										<Download size={13} strokeWidth={1.8} aria-hidden="true" />
										Report JSON
									</a>
									<a
										className="btn btn-sm"
										href={`/api/v1/projects/${encodedProjectId}/report?format=csv`}
										download
									>
										<Download size={13} strokeWidth={1.8} aria-hidden="true" />
										Report CSV
									</a>
								</div>
							</div>
						</Card>
					</div>
				</>
			)}
			<RiskAcceptancesSection
				projectId={projectId}
				findings={data?.findings ?? []}
				hasEvidence={Boolean(evidence)}
				onChanged={() => qc.invalidateQueries({ queryKey: ["project-findings"] })}
			/>
			<RemediationPlansSection
				projectId={projectId}
				findings={data?.findings ?? []}
				hasEvidence={Boolean(evidence)}
			/>
		</>
	);
}
