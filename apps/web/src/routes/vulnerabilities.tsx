import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { Download, ShieldQuestion } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { EvidenceSummary, FindingsTable } from "../components/findings";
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
} from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;
type ProjectFindings = ResponseOf<"/projects/{id}/findings", "get">;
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
		</>
	);
}
