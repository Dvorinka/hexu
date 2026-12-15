import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { api, type ResponseOf } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { shortSHA } from "../../lib/format";
import { Severity } from "../findings";
import { Button, Card, EmptyState, Notice, PageLoading, Tag, Time, type Tone } from "../ui";
import { apiErrorMessage, findingKey, type Finding } from "./risk-acceptances";

type RemediationPlansResponse = ResponseOf<"/remediation-plans", "get">;
type RemediationPlanDetailResponse = ResponseOf<"/remediation-plans/{id}", "get">;
export type RemediationPlan = RemediationPlansResponse["remediation_plans"][number];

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

export function RemediationPlansSection({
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
							<div key={p.id} className="drawer-item">
								<div className="row-actions">
									<strong>{p.title}</strong>
									<Tag tone={remediationStatusTone(p.status)}>{p.status.replaceAll("_", " ")}</Tag>
									<Tag tone={verificationStatusTone(p.verification_status)}>
										verify: {p.verification_status}
									</Tag>
									<span className="muted text-[12px] num">
										{p.resolved_count}/{p.item_count} resolved
									</span>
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
