import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Download, Play, Upload, Zap } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { scanTypeLabel, shortSHA } from "../lib/format";
import { Button, ButtonLink, Card, Notice, StatusTag, Time } from "./ui";

type ProjectFindings = ResponseOf<"/projects/{id}/findings", "get">;
type Scans = ResponseOf<"/scan-requests", "get">;
type Schedules = ResponseOf<"/projects/{id}/scan-schedules", "get">;
type ScheduleUpsert = ResponseOf<"/projects/{id}/scan-schedules/{scan_type}", "put">;
type FleetStatus = ResponseOf<"/fleet/status", "get">;
type StartScanType =
	| "dependency-vulnerabilities"
	| "sbom-analysis"
	| "secret-detection"
	| "misconfiguration-detection";

/** Latest scan evidence and the single honest scan action for a project. */
export function ProjectScanPanel({
	projectId,
	snapshotReady,
}: {
	projectId: string;
	snapshotReady: boolean;
}) {
	const { user } = useAuth();
	const nav = useNavigate();
	const qc = useQueryClient();
	const findings = useQuery({
		queryKey: ["project-findings", projectId, 0, "summary"],
		queryFn: () => api.get<ProjectFindings>(`/projects/${projectId}/findings?limit=1`),
	});
	const scans = useQuery({
		queryKey: ["scans", "project", projectId],
		queryFn: () =>
			api.get<Scans>(`/scan-requests?project_id=${encodeURIComponent(projectId)}&limit=50`),
		refetchInterval: (q) => {
			const hasActive = (q.state.data?.scan_requests ?? []).some((s) =>
				["queued", "running", "cancelling"].includes(s.status),
			);
			return hasActive ? 8000 : 45000;
		},
	});
	const active = scans.data?.scan_requests.find(
		(s) => s.project_id === projectId && ["queued", "running", "cancelling"].includes(s.status),
	);
	const activeDependency = scans.data?.scan_requests.find(
		(s) =>
			s.project_id === projectId &&
			s.scan_type === "dependency-vulnerabilities" &&
			["queued", "running", "cancelling"].includes(s.status),
	);
	const activeSBOM = scans.data?.scan_requests.find(
		(s) =>
			s.project_id === projectId &&
			s.scan_type === "sbom-analysis" &&
			["queued", "running", "cancelling"].includes(s.status),
	);
	const activeSecret = scans.data?.scan_requests.find(
		(s) =>
			s.project_id === projectId &&
			s.scan_type === "secret-detection" &&
			["queued", "running", "cancelling"].includes(s.status),
	);
	const activeMisconfig = scans.data?.scan_requests.find(
		(s) =>
			s.project_id === projectId &&
			s.scan_type === "misconfiguration-detection" &&
			["queued", "running", "cancelling"].includes(s.status),
	);
	const [depEngine, setDepEngine] = useState<"osv-scanner" | "grype" | "trivy">("osv-scanner");
	const [obsScope, setObsScope] = useState<"manifest" | "full-repository">("manifest");
	const [workerPool, setWorkerPool] = useState("default");
	const [archiveScanType, setArchiveScanType] = useState<
		"secret-detection" | "misconfiguration-detection"
	>("secret-detection");
	const [archiveFile, setArchiveFile] = useState<File | null>(null);
	const [archiveInputKey, setArchiveInputKey] = useState(0);
	const [quickNotice, setQuickNotice] = useState<string | null>(null);
	const fleet = useQuery({
		queryKey: ["fleet-status"],
		queryFn: () => api.get<FleetStatus>("/fleet/status"),
		refetchInterval: 30000,
	});
	const poolOptions = Array.from(
		new Set(["default", ...(fleet.data?.fleet.pools.map((p) => p.pool) ?? [])]),
	);
	const quickScan = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/projects/{id}/scans/quick", "post">>(
				`/projects/${encodeURIComponent(projectId)}/scans/quick`,
			),
		onSuccess: (res) => {
			setQuickNotice(
				`Quick OSV scan queued (job ${shortSHA(res.job.id, 8)}) — refreshing findings…`,
			);
			void qc.invalidateQueries({ queryKey: ["project-findings", projectId] });
			void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-report"] });
			void qc.invalidateQueries({ queryKey: ["scans"] });
			void qc.invalidateQueries({ queryKey: ["jobs"] });
			void qc.invalidateQueries({ queryKey: ["overview"] });
		},
	});
	const start = useMutation({
		mutationFn: (scanType: StartScanType) => {
			const params = new URLSearchParams({ scan_type: scanType, worker_pool: workerPool });
			if (scanType === "dependency-vulnerabilities") {
				params.set("engine", depEngine);
			}
			if (scanType === "secret-detection" || scanType === "misconfiguration-detection") {
				params.set("scope", obsScope);
			}
			return api.post<ResponseOf<"/projects/{id}/scans", "post">>(
				`/projects/${projectId}/scans?${params.toString()}`,
			);
		},
		onSuccess: (res) => {
			void qc.invalidateQueries({ queryKey: ["scans"] });
			nav(`/scans/${res.scan_request.id}`);
		},
	});
	const archiveScan = useMutation({
		mutationFn: async () => {
			if (!archiveFile) throw new Error("Choose a .tar or .tar.gz archive");
			const params = new URLSearchParams({
				scan_type: archiveScanType,
				worker_pool: workerPool,
			});
			return api.postRaw<ResponseOf<"/projects/{id}/scans/archive", "post">>(
				`/projects/${projectId}/scans/archive?${params.toString()}`,
				archiveFile,
				archiveFile.type || "application/octet-stream",
			);
		},
		onSuccess: (res) => {
			setArchiveFile(null);
			setArchiveInputKey((k) => k + 1);
			void qc.invalidateQueries({ queryKey: ["scans"] });
			nav(`/scans/${res.scan_request.id}`);
		},
	});
	const history = (scans.data?.scan_requests ?? [])
		.filter((r) => r.project_id === projectId)
		.slice(0, 5);
	const evidence = findings.data?.evidence ?? null;
	const error =
		quickScan.error instanceof APIError
			? quickScan.error.message
			: start.error instanceof APIError
				? start.error.message
				: archiveScan.error instanceof APIError
					? archiveScan.error.message
					: quickScan.error || start.error || archiveScan.error
						? "Could not start the scan."
						: "";
	const canOperate = user?.role === "admin" || user?.role === "owner";
	const actions = (
		<>
			{evidence && (
				<ButtonLink size="sm" to={`/vulnerabilities?project=${projectId}`}>
					View findings
				</ButtonLink>
			)}
			{active && (
				<ButtonLink size="sm" to={`/scans/${active.id}`}>
					Active scan
				</ButtonLink>
			)}
			{canOperate && (
				<Button
					size="sm"
					variant="primary"
					disabled={!snapshotReady || quickScan.isPending}
					onClick={() => {
						setQuickNotice(null);
						quickScan.mutate();
					}}
				>
					<Zap size={13} strokeWidth={1.9} aria-hidden="true" />
					{quickScan.isPending ? "Queuing OSV…" : "Quick OSV Scan"}
				</Button>
			)}
		</>
	);
	return (
		<Card
			title="Repository scans"
			sub="Dependency, SBOM, secret, and configuration scanning"
			actions={actions}
		>
			<div className="pad stack-sm">
				{evidence ? (
					<div className="figures">
						<div className="figure" data-tone={evidence.finding_count > 0 ? "err" : "ok"}>
							<span>Findings</span>
							<strong>{evidence.finding_count}</strong>
						</div>
						<div className="figure">
							<span>Packages scanned</span>
							<strong>{evidence.package_count}</strong>
						</div>
						<div className="figure">
							<span>Latest evidence</span>
							<strong className="figure-text">
								<Link className="link" to={`/scans/${evidence.scan_request_id}`}>
									<Time value={evidence.finished_at} />
								</Link>
							</strong>
						</div>
					</div>
				) : (
					<p className="note">
						No succeeded scan yet. Unscanned repositories are <b>unscanned</b>, not clean.
					</p>
				)}
				{!snapshotReady && (
					<p className="note">
						Scanning requires a completed inventory snapshot with detected manifest or config files.
					</p>
				)}
				{canOperate && (
					<div className="schedule-box">
						<div className="section-label">Worker scans</div>
						<div className="schedule-actions">
							{poolOptions.length > 1 && (
								<select
									aria-label="Target worker pool"
									value={workerPool}
									disabled={start.isPending || archiveScan.isPending}
									onChange={(event) => setWorkerPool(event.target.value)}
									className="input"
								>
									{poolOptions.map((pool) => (
										<option key={pool} value={pool}>
											pool: {pool}
										</option>
									))}
								</select>
							)}
							<select
								aria-label="Dependency scan engine"
								value={depEngine}
								disabled={!snapshotReady || !!activeDependency || start.isPending}
								onChange={(event) =>
									setDepEngine(event.target.value as "osv-scanner" | "grype" | "trivy")
								}
								className="input"
							>
								<option value="osv-scanner">OSV-Scanner</option>
								<option value="grype">Grype</option>
								<option value="trivy">Trivy</option>
							</select>
							<Button
								size="sm"
								disabled={!snapshotReady || !!activeDependency || start.isPending}
								onClick={() => start.mutate("dependency-vulnerabilities")}
							>
								<Play size={12} strokeWidth={2} aria-hidden="true" />
								{start.isPending && start.variables === "dependency-vulnerabilities"
									? "Queuing…"
									: activeDependency
										? `Scan ${activeDependency.status}`
										: "Dependency scan"}
							</Button>
							<Button
								size="sm"
								disabled={!snapshotReady || !!activeSBOM || start.isPending}
								onClick={() => start.mutate("sbom-analysis")}
							>
								<Play size={12} strokeWidth={2} aria-hidden="true" />
								{start.isPending && start.variables === "sbom-analysis"
									? "Queuing…"
									: activeSBOM
										? `SBOM ${activeSBOM.status}`
										: "Generate SBOM"}
							</Button>
							<select
								aria-label="Observation scan scope"
								value={obsScope}
								disabled={!snapshotReady || !!activeSecret || !!activeMisconfig || start.isPending}
								onChange={(event) =>
									setObsScope(event.target.value as "manifest" | "full-repository")
								}
								className="input"
							>
								<option value="manifest">Manifest scope</option>
								<option value="full-repository">Full repo archive</option>
							</select>
							<Button
								size="sm"
								disabled={!snapshotReady || !!activeSecret || start.isPending}
								onClick={() => start.mutate("secret-detection")}
							>
								<Play size={12} strokeWidth={2} aria-hidden="true" />
								{start.isPending && start.variables === "secret-detection"
									? "Queuing…"
									: activeSecret
										? `Secret ${activeSecret.status}`
										: "Secret scan"}
							</Button>
							<Button
								size="sm"
								disabled={!snapshotReady || !!activeMisconfig || start.isPending}
								onClick={() => start.mutate("misconfiguration-detection")}
							>
								<Play size={12} strokeWidth={2} aria-hidden="true" />
								{start.isPending && start.variables === "misconfiguration-detection"
									? "Queuing…"
									: activeMisconfig
										? `Config ${activeMisconfig.status}`
										: "Config scan"}
							</Button>
						</div>
					</div>
				)}
				<div className="schedule-box" data-testid="project-compliance-exports">
					<div className="section-label">Compliance &amp; VEX exports</div>
					<div className="actions-row">
						<a
							className="btn btn-sm"
							href={`/api/v1/projects/${encodeURIComponent(projectId)}/vex`}
							download
						>
							<Download size={13} strokeWidth={1.8} aria-hidden="true" />
							OpenVEX 0.2.0
						</a>
						<a
							className="btn btn-sm"
							href={`/api/v1/projects/${encodeURIComponent(projectId)}/report?format=json&download=true`}
							download
						>
							<Download size={13} strokeWidth={1.8} aria-hidden="true" />
							Report JSON
						</a>
						<a
							className="btn btn-sm"
							href={`/api/v1/projects/${encodeURIComponent(projectId)}/report?format=csv`}
							download
						>
							<Download size={13} strokeWidth={1.8} aria-hidden="true" />
							Report CSV
						</a>
					</div>
				</div>
				<ScanScheduleControl projectId={projectId} />
				{canOperate && (
					<details className="schedule-box" data-testid="archive-scan-card">
						<summary className="disclosure-summary">
							<span>Upload archive for offline secret or IaC scan</span>
							<span className="muted text-[12px]">.tar / .tar.gz ▾</span>
						</summary>
						<form
							className="inline-controls pt-1"
							onSubmit={(event) => {
								event.preventDefault();
								archiveScan.mutate();
							}}
						>
							<select
								aria-label="Archive scan type"
								className="input"
								value={archiveScanType}
								onChange={(event) =>
									setArchiveScanType(
										event.target.value as "secret-detection" | "misconfiguration-detection",
									)
								}
							>
								<option value="secret-detection">Secret detection</option>
								<option value="misconfiguration-detection">IaC misconfiguration</option>
							</select>
							<input
								key={archiveInputKey}
								className="input w-auto max-w-full"
								type="file"
								accept=".tar,.tar.gz,.tgz,application/x-tar,application/gzip"
								aria-label="Repository tar archive"
								onChange={(event) => setArchiveFile(event.target.files?.[0] ?? null)}
							/>
							<Button
								type="submit"
								size="sm"
								disabled={
									!archiveFile ||
									archiveScan.isPending ||
									(archiveScanType === "secret-detection" ? !!activeSecret : !!activeMisconfig)
								}
							>
								<Upload size={13} strokeWidth={1.8} aria-hidden="true" />
								{archiveScan.isPending ? "Uploading…" : "Scan archive"}
							</Button>
						</form>
					</details>
				)}
				{quickNotice && <Notice tone="ok">{quickNotice}</Notice>}
				{error && <Notice tone="err">{error}</Notice>}
			</div>
			{history.length > 0 && (
				<div data-testid="scan-history">
					<div className="section-label">Recent scans</div>
					<ul className="list">
						{history.map((r) => (
							<li key={r.id}>
								<Link className="list-row" to={`/scans/${r.id}`}>
									<StatusTag status={r.status} />
									<div className="list-main">
										<span>{scanTypeLabel(r.scan_type)}</span>{" "}
										<code className="muted">
											{shortSHA(
												typeof r.target.reference === "string" ? r.target.reference : "",
												10,
											)}
										</code>
									</div>
									<div className="list-end">
										<Time value={r.updated_at} />
									</div>
								</Link>
							</li>
						))}
					</ul>
				</div>
			)}
		</Card>
	);
}

const INTERVAL_OPTIONS = [
	{ value: 3600, label: "hourly" },
	{ value: 21600, label: "every 6 hours" },
	{ value: 86400, label: "daily" },
	{ value: 604800, label: "weekly" },
];

function ScanScheduleControl({ projectId }: { projectId: string }) {
	const { user } = useAuth();
	const canOperate = user?.role === "admin" || user?.role === "owner";
	const qc = useQueryClient();
	const schedules = useQuery({
		queryKey: ["scan-schedules", projectId],
		queryFn: () => api.get<Schedules>(`/projects/${projectId}/scan-schedules`),
		refetchInterval: 30000,
	});
	const schedule = schedules.data?.scan_schedules.find(
		(item) => item.scan_type === "dependency-vulnerabilities",
	);
	const [intervalChoice, setIntervalChoice] = useState<number | null>(null);
	const [pushChoice, setPushChoice] = useState<boolean | null>(null);
	useEffect(() => {
		setIntervalChoice(null);
		setPushChoice(null);
	}, [projectId]);
	const shownInterval = intervalChoice ?? schedule?.interval_seconds ?? 86400;
	const shownPushChoice = pushChoice ?? schedule?.scan_on_push ?? false;
	const save = useMutation({
		mutationFn: (enabled: boolean) =>
			api.put<ScheduleUpsert>(`/projects/${projectId}/scan-schedules/dependency-vulnerabilities`, {
				enabled,
				scan_on_push: shownPushChoice,
				interval_seconds: shownInterval,
			}),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["scan-schedules", projectId] }),
	});
	const error =
		save.error instanceof APIError
			? save.error.message
			: save.error
				? "Could not save the scan schedule."
				: "";
	return (
		<div className="schedule-box" data-testid="scan-schedule-control">
			<div className="section-label">Scan automation</div>
			{schedule ? (
				<div className="schedule-state">
					<StatusTag
						status={schedule.enabled ? "active" : "removed"}
						label={schedule.enabled ? "recurring on" : "recurring off"}
					/>
					<StatusTag
						status={schedule.scan_on_push ? "active" : "removed"}
						label={schedule.scan_on_push ? "push on" : "push off"}
					/>
					<span>
						next <Time value={schedule.next_run_at} />
					</span>
					{schedule.last_enqueued_at && (
						<span className="muted">
							last enqueued <Time value={schedule.last_enqueued_at} />
						</span>
					)}
				</div>
			) : (
				<p className="note">No scan automation policy. Manual scans remain available.</p>
			)}
			{schedule?.last_error && <Notice tone="warn">{schedule.last_error}</Notice>}
			{canOperate && (
				<div className="schedule-actions">
					<label className="check">
						<input
							type="checkbox"
							checked={shownPushChoice}
							onChange={(event) => setPushChoice(event.target.checked)}
						/>
						Scan after pushes
					</label>
					<select
						className="input"
						value={shownInterval}
						onChange={(event) => setIntervalChoice(Number(event.target.value))}
						aria-label="Recurring scan interval"
					>
						{INTERVAL_OPTIONS.map((option) => (
							<option key={option.value} value={option.value}>
								{option.label}
							</option>
						))}
					</select>
					<Button
						size="sm"
						disabled={save.isPending}
						onClick={() => save.mutate(schedule?.enabled ?? true)}
					>
						Save automation
					</Button>
					{schedule && !schedule.enabled && (
						<Button size="sm" disabled={save.isPending} onClick={() => save.mutate(true)}>
							Enable recurring
						</Button>
					)}
					{schedule?.enabled && (
						<Button size="sm" disabled={save.isPending} onClick={() => save.mutate(false)}>
							Disable recurring
						</Button>
					)}
				</div>
			)}
			{error && <Notice tone="err">{error}</Notice>}
		</div>
	);
}
