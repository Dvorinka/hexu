import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { Download, ExternalLink, GitPullRequest, RefreshCw, ShieldCheck } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useDebouncedValue } from "../lib/hooks";
import { EcosystemSpectrum, ecosystemLabel } from "../components/telemetry";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Input,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Segmented,
} from "../components/ui";
import {
	AdvisoryGroupsTable,
	AdvisoryInspectorDrawer,
	FindingsTable,
	type AdvisoryGroup,
} from "../components/vulnerabilities/advisory-drawer";
import {
	BulkDock,
	EvidenceExportCard,
	GroupedPackagesTable,
	PackageInspectorDrawer,
	usePortfolioQueries,
	useVulnerabilityActions,
	SeverityPills,
	TriagePresets,
	type Exposure,
	type PackageGroup,
	type PackageSort,
	type AdvisorySort,
	type FindingSort,
} from "../components/vulnerabilities/package-drawer";
import { RemediationPlansSection } from "../components/vulnerabilities/remediation-plans";
import { RiskAcceptancesSection } from "../components/vulnerabilities/risk-acceptances";

type Projects = ResponseOf<"/projects", "get">;
type ProjectFindings = ResponseOf<"/projects/{id}/findings", "get">;
type IntelligenceSourcesResponse = ResponseOf<"/intelligence/sources", "get">;
type ViewMode = "grouped" | "advisories" | "findings";
type Reachability = "reachable" | "imported" | "unreachable" | "unknown";

const reachabilityOptions: {
	value: Reachability;
	label: string;
	count:
		| "reachability_reachable"
		| "reachability_imported"
		| "reachability_unreachable"
		| "reachability_unknown";
}[] = [
	{ value: "reachable", label: "Reachable", count: "reachability_reachable" },
	{ value: "imported", label: "Imported", count: "reachability_imported" },
	{ value: "unreachable", label: "Unreachable", count: "reachability_unreachable" },
	{ value: "unknown", label: "Unknown", count: "reachability_unknown" },
];

const exposureOptions: {
	value: Exposure;
	label: string;
	count: "exposure_runtime" | "exposure_development" | "exposure_unknown";
}[] = [
	{ value: "runtime", label: "Runtime", count: "exposure_runtime" },
	{ value: "development", label: "Dev, test & build only", count: "exposure_development" },
	{ value: "unknown", label: "Scope unknown", count: "exposure_unknown" },
];
const PAGE_OPTIONS = [25, 50, 100];

function FilterSelect({
	ariaLabel,
	value,
	onChange,
	options,
	title,
}: {
	ariaLabel: string;
	value: string;
	onChange: (value: string) => void;
	options: { value: string; label: string }[];
	title?: string;
}) {
	return (
		<select
			className="input"
			aria-label={ariaLabel}
			title={title}
			value={value}
			onChange={(e) => onChange(e.target.value)}
		>
			{options.map((o) => (
				<option key={o.value} value={o.value}>
					{o.label}
				</option>
			))}
		</select>
	);
}

export function VulnerabilitiesPage() {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const [params, setParams] = useSearchParams();
	const [offset, setOffset] = useState(0);
	const [pageSize, setPageSize] = useState(25);
	const [searchInput, setSearchInput] = useState(() => params.get("q") ?? "");
	const debouncedSearch = useDebouncedValue(searchInput.trim(), 220);
	const [inspectedGroup, setInspectedGroup] = useState<PackageGroup | null>(null);
	const [inspectedAdvisory, setInspectedAdvisory] = useState<AdvisoryGroup | null>(null);
	const [selectedGroups, setSelectedGroups] = useState<Record<string, PackageGroup>>({});
	const [focusedRow, setFocusedRow] = useState(0);
	const [showKeysHelp, setShowKeysHelp] = useState(false);

	const selectedProjectId = params.get("project") ?? "";
	const severityFilter = (params.get("severity") ?? "").toUpperCase();
	const ecosystemFilter = params.get("ecosystem") ?? "";
	const fixableOnly = params.get("fixable") === "true";
	const kevOnly = params.get("kev") === "true";
	const unassessedOnly = params.get("unassessed") === "true";
	const rawHasPR = params.get("has_pr");
	const hasPRFilter: "" | "true" | "false" =
		rawHasPR === "true" || rawHasPR === "false" ? rawHasPR : "";
	const sourceFilter = params.get("source") ?? "";
	const rawExposure = params.get("exposure");
	const exposureFilter: "" | Exposure =
		rawExposure === "runtime" || rawExposure === "development" || rawExposure === "unknown"
			? rawExposure
			: "";
	const rawReachability = params.get("reachability");
	const reachabilityFilter: "" | Reachability =
		rawReachability === "reachable" ||
		rawReachability === "imported" ||
		rawReachability === "unreachable" ||
		rawReachability === "unknown"
			? rawReachability
			: "";
	const rawView = params.get("view");
	const viewMode: ViewMode =
		rawView === "advisories" || rawView === "findings" ? rawView : "grouped";
	const rawSort = params.get("sort");
	const packageSortBy: PackageSort =
		rawSort === "impact" || rawSort === "epss" || rawSort === "package" ? rawSort : "risk";
	const advisorySortBy: AdvisorySort =
		rawSort === "repos" || rawSort === "packages" || rawSort === "epss" || rawSort === "advisory"
			? rawSort
			: "risk";
	const findingSortBy: FindingSort =
		rawSort === "epss" || rawSort === "severity" || rawSort === "package" || rawSort === "repo"
			? rawSort
			: "risk";
	const sortBy =
		viewMode === "grouped"
			? packageSortBy
			: viewMode === "advisories"
				? advisorySortBy
				: findingSortBy;

	const urlQ = params.get("q") ?? "";
	useEffect(() => {
		setSearchInput(urlQ);
	}, [urlQ]);

	useEffect(() => {
		setOffset(0);
		setFocusedRow(0);
	}, [
		selectedProjectId,
		severityFilter,
		ecosystemFilter,
		fixableOnly,
		kevOnly,
		unassessedOnly,
		hasPRFilter,
		sourceFilter,
		exposureFilter,
		reachabilityFilter,
		sortBy,
		viewMode,
		debouncedSearch,
		pageSize,
	]);

	const updateParams = (patch: Record<string, string | null>) => {
		const next = new URLSearchParams(params);
		for (const [k, v] of Object.entries(patch)) {
			if (!v) next.delete(k);
			else next.set(k, v);
		}
		setOffset(0);
		setParams(next, { replace: true });
	};

	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const list = projects.data?.projects ?? [];

	const sourcesQuery = useQuery({
		queryKey: ["intelligence-sources"],
		queryFn: () => api.get<IntelligenceSourcesResponse>("/intelligence/sources"),
	});
	const intelSources = sourcesQuery.data?.sources ?? [];

	const { packagesQuery, advisoriesQuery, findingsQuery, appendSharedFilterParams } =
		usePortfolioQueries({
			selectedProjectId,
			severityFilter,
			ecosystemFilter,
			fixableOnly,
			kevOnly,
			unassessedOnly,
			hasPRFilter,
			sourceFilter,
			exposureFilter,
			reachabilityFilter,
			debouncedSearch,
			pageSize,
			offset,
			viewMode,
			packageSortBy,
			advisorySortBy,
			findingSortBy,
		});

	const singleProjectQuery = useQuery({
		queryKey: ["project-findings", selectedProjectId, 0],
		queryFn: () =>
			api.get<ProjectFindings>(
				`/projects/${encodeURIComponent(selectedProjectId)}/findings?limit=100&offset=0`,
			),
		enabled: selectedProjectId !== "",
	});

	const invalidateAll = () => {
		void qc.invalidateQueries({ queryKey: ["portfolio-packages"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-advisories"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		void qc.invalidateQueries({ queryKey: ["project-findings"] });
		void qc.invalidateQueries({ queryKey: ["automation-items"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-report"] });
	};

	const { openPR, openGroupedPR, openIssue, syncAutomation, activeActionKey, actionFeedback } =
		useVulnerabilityActions({
			selectedProjectId,
			invalidateAll,
			onGroupedOpened: () => setSelectedGroups({}),
		});

	if (projects.isLoading) return <PageLoading />;

	const header = (actions?: React.ReactNode, desc?: React.ReactNode) => (
		<PageHeader
			title="Vulnerabilities"
			desc={desc ?? "Affected packages prioritized by CISA KEV, EPSS, and OpenVEX state."}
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

	const csvParams = new URLSearchParams({ format: "csv" });
	appendSharedFilterParams(csvParams);
	if (viewMode === "findings" && findingSortBy !== "risk") {
		csvParams.set("sort", findingSortBy);
	} else if (rawSort === "epss") {
		csvParams.set("sort", "epss");
	}
	const csvExportUrl = `/api/v1/findings?${csvParams.toString()}`;

	const picker = (
		<div className="projects-toolbar">
			<Segmented<ViewMode>
				label="Vulnerabilities view mode"
				value={viewMode}
				onChange={(v) => {
					setSelectedGroups({});
					updateParams({ view: v === "grouped" ? null : v, sort: null });
				}}
				options={[
					{ id: "grouped", label: "By package" },
					{ id: "advisories", label: "By advisory" },
					{ id: "findings", label: "Individual findings" },
				]}
			/>
			{canAdmin && (
				<Button
					size="sm"
					disabled={syncAutomation.isPending}
					onClick={() => syncAutomation.mutate()}
				>
					<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
					{syncAutomation.isPending ? "Syncing…" : "Sync PRs & issues"}
				</Button>
			)}
			<a className="btn btn-sm" href={csvExportUrl} download="hexu-findings.csv">
				<Download size={13} strokeWidth={1.8} aria-hidden="true" />
				Export CSV
			</a>
			<a className="btn btn-sm" href="/api/v1/reports/portfolio?download=true" download>
				<Download size={13} strokeWidth={1.8} aria-hidden="true" />
				Portfolio JSON
			</a>
		</div>
	);

	const pkgData = packagesQuery.data;
	const groups = pkgData?.packages ?? [];
	const totalPackages = pkgData?.page.total ?? 0;

	const advData = advisoriesQuery.data;
	const advisoryGroups = advData?.advisories ?? [];
	const totalAdvisories = advData?.page.total ?? 0;

	const findData = findingsQuery.data;
	const findings = findData?.findings ?? [];
	const totalFindings = findData?.page.total ?? 0;

	const activeSummary =
		viewMode === "grouped"
			? pkgData?.summary
			: viewMode === "advisories"
				? advData?.summary
				: findData?.summary;

	const activeTotal =
		viewMode === "grouped"
			? totalPackages
			: viewMode === "advisories"
				? totalAdvisories
				: totalFindings;

	const ecoItems = (pkgData?.summary.ecosystems ?? []).map((e) => ({
		ecosystem: e.ecosystem,
		count: e.findings,
		critical: e.critical,
		high: e.high,
	}));

	const singleData = singleProjectQuery.data;
	const singleEvidence = singleData?.evidence ?? null;
	const encodedProjectId = encodeURIComponent(selectedProjectId);
	const selectedList = Object.values(selectedGroups);
	const selectedProjects = Array.from(new Set(selectedList.map((g) => g.project_id)));
	const singleSelectedProjectId = selectedProjects.length === 1 ? (selectedProjects[0] ?? "") : "";
	const singleSelectedProjectName =
		selectedList.find((g) => g.project_id === singleSelectedProjectId)?.project_name ??
		singleSelectedProjectId;
	const selectedProjectName =
		list.find((p) => p.id === selectedProjectId)?.repo_full_name ?? selectedProjectId;
	const canOpenEcosystemPR =
		canAdmin &&
		viewMode === "grouped" &&
		selectedProjectId !== "" &&
		ecosystemFilter !== "" &&
		groups.some((g) => g.can_try_pr);
	const anyFilterActive =
		selectedProjectId !== "" ||
		severityFilter !== "" ||
		ecosystemFilter !== "" ||
		fixableOnly ||
		kevOnly ||
		unassessedOnly ||
		hasPRFilter !== "" ||
		sourceFilter !== "" ||
		exposureFilter !== "" ||
		reachabilityFilter !== "" ||
		sortBy !== "risk" ||
		searchInput.trim() !== "";
	const mutationBusy = openPR.isPending || openGroupedPR.isPending || openIssue.isPending;

	const selectableOnPage = groups.filter((g) => g.can_try_pr);
	const selectedOnPageCount = selectableOnPage.filter((g) => Boolean(selectedGroups[g.key])).length;
	const allPageSelected =
		selectableOnPage.length > 0 && selectedOnPageCount === selectableOnPage.length;
	const somePageSelected = selectedOnPageCount > 0 && !allPageSelected;

	const severityCount = (sevKey: string): number | undefined => {
		if (!activeSummary) return undefined;
		switch (sevKey) {
			case "":
				return activeSummary.total;
			case "CRITICAL":
				return activeSummary.critical;
			case "HIGH":
				return activeSummary.high;
			case "MEDIUM":
				return activeSummary.medium;
			case "LOW":
				return activeSummary.low;
			case "UNKNOWN":
				return activeSummary.unknown;
			default:
				return undefined;
		}
	};

	const activePreset =
		exposureFilter === "runtime" && kevOnly
			? "prod-kev"
			: exposureFilter === "runtime" &&
				  fixableOnly &&
				  (severityFilter === "HIGH" || severityFilter === "CRITICAL")
				? "fixable-runtime-high"
				: exposureFilter === "development"
					? "dev-only"
					: severityFilter === "CRITICAL"
						? "critical"
						: null;
	const applyPreset = (patch: Record<string, string | null>) => {
		setSelectedGroups({});
		updateParams(patch);
	};

	const subtitle =
		viewMode === "grouped"
			? `${totalPackages.toLocaleString()} affected packages across ${(activeSummary?.total ?? 0).toLocaleString()} findings`
			: viewMode === "advisories"
				? `${totalAdvisories.toLocaleString()} unique advisories across ${(activeSummary?.total ?? 0).toLocaleString()} findings`
				: `${totalFindings.toLocaleString()} matching findings`;

	const activeRowCount =
		viewMode === "grouped"
			? groups.length
			: viewMode === "advisories"
				? advisoryGroups.length
				: findings.length;
	const activeTestId =
		viewMode === "grouped"
			? "grouped-findings-table"
			: viewMode === "advisories"
				? "advisory-groups-table"
				: "findings";

	useEffect(() => {
		const root = document.querySelector(`[data-testid="${activeTestId}"] table`);
		if (!root) return;
		const rows = root.querySelectorAll("tbody tr");
		rows.forEach((row, idx) => {
			const el = row as HTMLElement;
			el.style.boxShadow = idx === focusedRow ? "inset 3px 0 0 var(--accent, #2563eb)" : "";
			el.style.background =
				idx === focusedRow ? "color-mix(in srgb, var(--accent, #2563eb) 8%, transparent)" : "";
		});
		const focused = rows[focusedRow] as HTMLElement | undefined;
		focused?.scrollIntoView({ block: "nearest" });
	}, [focusedRow, activeRowCount, activeTestId, viewMode]);

	useEffect(() => {
		const onKey = (e: KeyboardEvent) => {
			if (e.metaKey || e.ctrlKey || e.altKey) return;
			const inField = (node: EventTarget | null) => {
				const el = node instanceof HTMLElement ? node : null;
				return Boolean(el?.closest('input, textarea, select, [contenteditable="true"]'));
			};
			if (inField(e.target) || inField(document.activeElement)) return;
			if (inspectedGroup || inspectedAdvisory) return;
			if (e.key === "j") {
				e.preventDefault();
				setFocusedRow((i) => Math.min(Math.max(activeRowCount - 1, 0), i + 1));
			} else if (e.key === "k") {
				e.preventDefault();
				setFocusedRow((i) => Math.max(0, i - 1));
			} else if (e.key === "/") {
				e.preventDefault();
				document.getElementById("vuln-search")?.focus();
			} else if (e.key === "?") {
				e.preventDefault();
				setShowKeysHelp((v) => !v);
			} else if (e.key === "Enter") {
				const row =
					viewMode === "grouped"
						? groups[focusedRow]
						: viewMode === "advisories"
							? advisoryGroups[focusedRow]
							: undefined;
				if (!row) return;
				e.preventDefault();
				if (viewMode === "grouped") setInspectedGroup(row as PackageGroup);
				else setInspectedAdvisory(row as AdvisoryGroup);
			} else if (e.key === "x" && viewMode === "grouped") {
				const g = groups[focusedRow];
				if (!g?.can_try_pr) return;
				e.preventDefault();
				setSelectedGroups((prev) => {
					if (prev[g.key]) {
						const next = { ...prev };
						delete next[g.key];
						return next;
					}
					return { ...prev, [g.key]: g };
				});
			}
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, [
		activeRowCount,
		focusedRow,
		groups,
		advisoryGroups,
		viewMode,
		inspectedGroup,
		inspectedAdvisory,
	]);

	return (
		<>
			{header(picker, subtitle)}
			<TriagePresets
				activePreset={activePreset}
				showKeysHelp={showKeysHelp}
				onApply={(patch) => applyPreset(patch)}
				onReset={() => applyPreset({ exposure: null, kev: null, fixable: null, severity: null })}
				onToggleHelp={() => setShowKeysHelp((v) => !v)}
			/>
			{actionFeedback && (
				<Notice tone={actionFeedback.tone}>
					<div className="row-actions">
						<span>{actionFeedback.message}</span>
						{actionFeedback.url && (
							<a
								className="link inline-flex items-center gap-1"
								href={actionFeedback.url}
								target="_blank"
								rel="noreferrer"
							>
								{actionFeedback.linkLabel ?? "Open on GitHub"}
								<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
							</a>
						)}
					</div>
				</Notice>
			)}

			<Card
				title={
					<SeverityPills
						severityFilter={severityFilter}
						severityCount={severityCount}
						onSelect={(key) => {
							setSelectedGroups({});
							updateParams({ severity: key || null });
						}}
					/>
				}
				actions={
					<div className="projects-toolbar">
						{canOpenEcosystemPR && (
							<Button
								size="sm"
								variant={selectedList.length === 0 ? "primary" : "default"}
								disabled={mutationBusy}
								onClick={() =>
									openGroupedPR.mutate({
										projectId: selectedProjectId,
										projectName: selectedProjectName,
										groupEcosystem: ecosystemFilter,
									})
								}
							>
								<GitPullRequest size={13} strokeWidth={1.8} aria-hidden="true" />
								{activeActionKey === `pr:eco:${ecosystemFilter}`
									? "Opening…"
									: `Open ${ecosystemFilter} PR`}
							</Button>
						)}
						<Pager
							offset={offset}
							total={activeTotal}
							page={pageSize}
							onChange={setOffset}
							pageSizeOptions={PAGE_OPTIONS}
							onPageSizeChange={(n) => {
								setOffset(0);
								setPageSize(n);
							}}
						/>
					</div>
				}
			>
				{ecoItems.length > 0 && (
					<EcosystemSpectrum
						items={ecoItems}
						active={ecosystemFilter || undefined}
						unitLabel="findings"
						onSelect={(eco) => {
							setSelectedGroups({});
							updateParams({ ecosystem: eco || null });
						}}
					/>
				)}
				<div className="card-toolbar">
					<div className="toolbar-row">
						<Input
							id="vuln-search"
							type="search"
							className="toolbar-search"
							aria-label="Search vulnerabilities"
							placeholder="Search CVE, GHSA, package, or repository…"
							value={searchInput}
							onChange={(e) => setSearchInput(e.target.value)}
						/>
						{ecoItems.length > 0 && (
							<FilterSelect
								ariaLabel="Filter by ecosystem"
								value={ecosystemFilter}
								onChange={(v) => {
									setSelectedGroups({});
									updateParams({ ecosystem: v || null });
								}}
								options={[
									{ value: "", label: "All ecosystems" },
									...ecoItems.map((eco) => ({
										value: eco.ecosystem,
										label: `${ecosystemLabel(eco.ecosystem)} (${eco.count.toLocaleString()})`,
									})),
								]}
							/>
						)}
						<FilterSelect
							ariaLabel="Filter by dependency exposure"
							title="Runtime: shipped with the app, including optional and peer dependencies. Dev, test & build: never shipped. Unknown: the lockfile does not record a scope."
							value={exposureFilter}
							onChange={(v) => {
								setSelectedGroups({});
								updateParams({ exposure: v || null });
							}}
							options={[
								{ value: "", label: "All dependency scopes" },
								...exposureOptions.map((opt) => ({
									value: opt.value,
									label: `${opt.label}${activeSummary && exposureFilter === "" ? ` (${activeSummary[opt.count].toLocaleString()})` : ""}`,
								})),
							]}
						/>
						<FilterSelect
							ariaLabel="Filter by reachability"
							title="Static and callgraph evidence: Reachable has callstack proof, Imported has an import edge, Unreachable is absent from analyzed code, Unknown lacks analysis."
							value={reachabilityFilter}
							onChange={(v) => {
								setSelectedGroups({});
								updateParams({ reachability: v || null });
							}}
							options={[
								{ value: "", label: "All reachability" },
								...reachabilityOptions.map((opt) => ({
									value: opt.value,
									label: `${opt.label}${activeSummary && reachabilityFilter === "" ? ` (${activeSummary[opt.count].toLocaleString()})` : ""}`,
								})),
							]}
						/>
						<FilterSelect
							ariaLabel="Repository scope"
							value={selectedProjectId}
							onChange={(v) => {
								setSelectedGroups({});
								updateParams({ project: v || null });
							}}
							options={[
								{ value: "", label: `All repositories (${list.length})` },
								...list.map((p) => ({ value: p.id, label: p.repo_full_name })),
							]}
						/>
						{intelSources.length > 0 && (
							<FilterSelect
								ariaLabel="Filter by intelligence source"
								value={sourceFilter}
								onChange={(v) => {
									setSelectedGroups({});
									updateParams({ source: v || null });
								}}
								options={[
									{ value: "", label: "All intel sources" },
									...intelSources.map((src) => ({
										value: src.key,
										label: `${src.name}${src.matched_findings > 0 ? ` (${src.matched_findings.toLocaleString()})` : ""}`,
									})),
								]}
							/>
						)}
						<FilterSelect
							ariaLabel="Filter by PR status"
							value={hasPRFilter}
							onChange={(v) => {
								setSelectedGroups({});
								updateParams({ has_pr: v || null });
							}}
							options={[
								{ value: "", label: "All PR states" },
								{ value: "false", label: "Needs PR" },
								{ value: "true", label: "Has open PR" },
							]}
						/>
						<FilterSelect
							ariaLabel="Sort results"
							value={sortBy}
							onChange={(v) => updateParams({ sort: v === "risk" ? null : v })}
							options={
								viewMode === "grouped"
									? [
											{ value: "risk", label: "Sort: Risk priority" },
											{ value: "impact", label: "Sort: Advisory count" },
											{ value: "epss", label: "Sort: Highest EPSS" },
											{ value: "package", label: "Sort: Package A-Z" },
										]
									: viewMode === "advisories"
										? [
												{ value: "risk", label: "Sort: Risk priority" },
												{ value: "repos", label: "Sort: Most repos" },
												{ value: "packages", label: "Sort: Most packages" },
												{ value: "epss", label: "Sort: Highest EPSS" },
												{ value: "advisory", label: "Sort: Advisory ID" },
											]
										: [
												{ value: "risk", label: "Sort: Risk priority" },
												{ value: "epss", label: "Sort: Highest EPSS" },
												{ value: "severity", label: "Sort: Severity" },
												{ value: "package", label: "Sort: Package A-Z" },
												{ value: "repo", label: "Sort: Repository A-Z" },
											]
							}
						/>
					</div>
					<div className="toolbar-facets">
						{[
							{
								label: "Fixable",
								pressed: fixableOnly,
								count: activeSummary?.fixable,
								onClick: () => updateParams({ fixable: fixableOnly ? null : "true" }),
							},
							{
								label: "KEV",
								pressed: kevOnly,
								count: activeSummary?.kev,
								onClick: () => updateParams({ kev: kevOnly ? null : "true" }),
							},
							{
								label: "Reachable",
								pressed: reachabilityFilter === "reachable",
								count: activeSummary?.reachability_reachable,
								onClick: () =>
									updateParams({
										reachability: reachabilityFilter === "reachable" ? null : "reachable",
									}),
							},
							{
								label: "Unassessed",
								pressed: unassessedOnly,
								count: activeSummary?.unassessed,
								onClick: () => updateParams({ unassessed: unassessedOnly ? null : "true" }),
							},
						].map((chip) => (
							<button
								key={chip.label}
								type="button"
								className="facet-chip"
								aria-pressed={chip.pressed}
								onClick={() => {
									setSelectedGroups({});
									chip.onClick();
								}}
							>
								<span>{chip.label}</span>
								{activeSummary && chip.count !== undefined && (
									<span className="facet-count">{chip.count.toLocaleString()}</span>
								)}
							</button>
						))}
						{anyFilterActive && (
							<Button
								size="sm"
								variant="ghost"
								onClick={() => {
									setSearchInput("");
									setSelectedGroups({});
									setParams(
										viewMode === "grouped"
											? new URLSearchParams()
											: new URLSearchParams({ view: viewMode }),
										{ replace: true },
									);
								}}
							>
								Reset
							</Button>
						)}
					</div>
				</div>

				{viewMode === "grouped" ? (
					packagesQuery.isLoading && !packagesQuery.data ? (
						<PageLoading />
					) : packagesQuery.isError ? (
						<EmptyState
							title="Vulnerable packages unavailable"
							hint="The control plane could not read grouped portfolio vulnerabilities."
						/>
					) : groups.length === 0 ? (
						<EmptyState
							icon={<ShieldCheck size={18} strokeWidth={1.6} />}
							title="No matching vulnerable packages"
							hint="Adjust filters above or run Quick OSV Scan from Projects to refresh dependency evidence."
						/>
					) : (
						<GroupedPackagesTable
							groups={groups}
							canAdmin={canAdmin}
							selectedGroups={selectedGroups}
							selectableOnPage={selectableOnPage}
							allPageSelected={allPageSelected}
							somePageSelected={somePageSelected}
							mutationBusy={mutationBusy}
							activeActionKey={activeActionKey}
							onToggleGroup={(g, checked) =>
								setSelectedGroups((prev) => {
									if (checked) return { ...prev, [g.key]: g };
									const next = { ...prev };
									delete next[g.key];
									return next;
								})
							}
							onTogglePage={(checked) =>
								setSelectedGroups((prev) => {
									const next = { ...prev };
									for (const g of selectableOnPage) {
										if (checked) next[g.key] = g;
										else delete next[g.key];
									}
									return next;
								})
							}
							onInspect={(g) => setInspectedGroup(g)}
							onOpenPR={(g) => openPR.mutate(g)}
							onOpenIssue={(g) => openIssue.mutate(g)}
						/>
					)
				) : viewMode === "advisories" ? (
					advisoriesQuery.isLoading && !advisoriesQuery.data ? (
						<PageLoading />
					) : advisoriesQuery.isError ? (
						<EmptyState
							title="Advisories unavailable"
							hint="The control plane could not aggregate portfolio findings by advisory."
						/>
					) : advisoryGroups.length === 0 ? (
						<EmptyState
							icon={<ShieldCheck size={18} strokeWidth={1.6} />}
							title="No matching advisories"
							hint="Adjust filters above or run Quick OSV Scan from Projects to refresh dependency evidence."
						/>
					) : (
						<AdvisoryGroupsTable
							advisoryGroups={advisoryGroups}
							onInspect={(a) => setInspectedAdvisory(a)}
							onFilterToPackages={(a) => {
								setSelectedGroups({});
								updateParams({ view: null, sort: null, q: a.vulnerability_id });
							}}
						/>
					)
				) : findingsQuery.isLoading && !findingsQuery.data ? (
					<PageLoading />
				) : findingsQuery.isError ? (
					<EmptyState
						title="Findings unavailable"
						hint="The control plane could not load portfolio vulnerability findings."
					/>
				) : findings.length === 0 ? (
					<EmptyState
						icon={<ShieldCheck size={18} strokeWidth={1.6} />}
						title="No findings match"
						hint="Clear filters or run a Quick OSV Scan from Projects to inspect latest dependencies."
					/>
				) : (
					<FindingsTable findings={findings} onSaved={invalidateAll} />
				)}
			</Card>

			{canAdmin && viewMode === "grouped" && (
				<BulkDock
					selectedList={selectedList}
					selectedProjects={selectedProjects}
					singleSelectedProjectId={singleSelectedProjectId}
					singleSelectedProjectName={singleSelectedProjectName}
					mutationBusy={mutationBusy}
					activeActionKey={activeActionKey}
					onClear={() => setSelectedGroups({})}
					onOpenGrouped={(input) => openGroupedPR.mutate(input)}
				/>
			)}

			<PackageInspectorDrawer
				pkg={inspectedGroup}
				canAdmin={canAdmin}
				activeActionKey={activeActionKey}
				actionBusy={mutationBusy}
				onOpenPR={(g) => openPR.mutate(g)}
				onOpenIssue={(g) => openIssue.mutate(g)}
				onSaved={() => {
					invalidateAll();
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "inspector"] });
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "advisory-inspector"] });
				}}
				onClose={() => setInspectedGroup(null)}
			/>

			<AdvisoryInspectorDrawer
				advisory={inspectedAdvisory}
				onSaved={() => {
					invalidateAll();
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "inspector"] });
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "advisory-inspector"] });
				}}
				onFilterToAdvisory={(vulnID) => {
					setSelectedGroups({});
					updateParams({ view: null, sort: null, q: vulnID });
				}}
				onClose={() => setInspectedAdvisory(null)}
			/>

			{selectedProjectId !== "" && (
				<>
					{singleEvidence && (
						<EvidenceExportCard evidence={singleEvidence} encodedProjectId={encodedProjectId} />
					)}
					<RiskAcceptancesSection
						projectId={selectedProjectId}
						findings={singleData?.findings ?? []}
						hasEvidence={Boolean(singleEvidence)}
						onChanged={invalidateAll}
					/>
					<RemediationPlansSection
						projectId={selectedProjectId}
						findings={singleData?.findings ?? []}
						hasEvidence={Boolean(singleEvidence)}
					/>
				</>
			)}
		</>
	);
}
