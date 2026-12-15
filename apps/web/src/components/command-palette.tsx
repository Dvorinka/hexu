import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, FolderGit2, Palette, Search, Terminal } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";

type Projects = ResponseOf<"/projects", "get">;

interface CommandItem {
	id: string;
	group: string;
	label: string;
	detail: string;
	keywords: string;
	run: () => void;
}

const NAV_ROUTES: { to: string; label: string; group: string; detail: string }[] = [
	{ to: "/", label: "Overview", group: "Navigate", detail: "Portfolio posture, cadence & fleet" },
	{
		to: "/projects",
		label: "Projects",
		group: "Navigate",
		detail: "Repositories & security posture",
	},
	{ to: "/scans", label: "Scans", group: "Navigate", detail: "Scan queue, pools & artifacts" },
	{
		to: "/vulnerabilities",
		label: "Vulnerabilities",
		group: "Navigate",
		detail: "Findings, OpenVEX assessments & remediation plans",
	},
	{
		to: "/intelligence",
		label: "Intelligence",
		group: "Navigate",
		detail: "KEV, EPSS, OSV, GHSA, NVD & severity scoring policy",
	},
	{
		to: "/sbom",
		label: "SBOM",
		group: "Navigate",
		detail: "CycloneDX / SPDX catalog, import & diff",
	},
	{
		to: "/dependencies",
		label: "Dependencies",
		group: "Navigate",
		detail: "Cross-repository package URL index",
	},
	{
		to: "/updates",
		label: "Updates",
		group: "Navigate",
		detail: "Renovate update orchestration & credential grants",
	},
	{
		to: "/agents",
		label: "Agents",
		group: "Navigate",
		detail: "Isolated remediation proposals & PR apply runs",
	},
	{
		to: "/jobs",
		label: "Jobs & Fleet",
		group: "Navigate",
		detail: "HA scheduler leader, worker drain/enable & OTel status",
	},
	{
		to: "/integrations",
		label: "Integrations",
		group: "Navigate",
		detail: "GitHub Apps, webhooks & CI/CD CLI Quick-Connect",
	},
	{
		to: "/cli-auth",
		label: "Authorize CLI Device",
		group: "Navigate",
		detail: "Approve browser device code for `hexu connect`",
	},
	{
		to: "/notifications",
		label: "Notifications",
		group: "Navigate",
		detail: "Signed webhooks & Slack alert delivery rules",
	},
	{
		to: "/settings",
		label: "Settings",
		group: "Navigate",
		detail: "Organization members, team ACLs & scoped API tokens",
	},
	{
		to: "/settings?tab=audit",
		label: "Audit Log",
		group: "Control plane",
		detail: "Organization audit trail & compliance activity",
	},
	{
		to: "/settings?tab=sso",
		label: "OIDC SSO",
		group: "Control plane",
		detail: "Single sign-on providers & identity federation",
	},
	{
		to: "/settings?tab=policy",
		label: "Organization Policy",
		group: "Control plane",
		detail: "Severity scoring & organization security policy",
	},
	{
		to: "/settings?tab=sessions",
		label: "Active Sessions",
		group: "Control plane",
		detail: "Signed-in sessions & device revocation",
	},
	{
		to: "/integrations",
		label: "OCI Registries & Webhooks",
		group: "Control plane",
		detail: "Container registries, webhook delivery & automation hooks",
	},
	{
		to: "/sbom",
		label: "Compliance Profiles",
		group: "Control plane",
		detail: "SBOM compliance profiles, exports & attestations",
	},
];

export function CommandPalette({
	open,
	onClose,
	onToggleTheme,
}: {
	open: boolean;
	onClose: () => void;
	onToggleTheme: () => void;
}) {
	const { user } = useAuth();
	const nav = useNavigate();
	const [query, setQuery] = useState("");
	const [cursor, setCursor] = useState(0);
	const inputRef = useRef<HTMLInputElement>(null);

	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
		enabled: open && !!user,
	});

	useEffect(() => {
		if (!open) return;
		setQuery("");
		setCursor(0);
		const timer = window.setTimeout(() => {
			inputRef.current?.focus();
		}, 10);
		return () => window.clearTimeout(timer);
	}, [open]);

	const allItems = useMemo<CommandItem[]>(() => {
		const routeItems: CommandItem[] = NAV_ROUTES.map((r) => ({
			id: `route:${r.to}:${r.label}`,
			group: r.group,
			label: r.label,
			detail: r.detail,
			keywords: `${r.label} ${r.to} ${r.detail}`.toLowerCase(),
			run: () => {
				nav(r.to);
				onClose();
			},
		}));
		const repoItems: CommandItem[] = (projects.data?.projects ?? []).map((p) => ({
			id: `proj:${p.id}`,
			group: "Repositories",
			label: p.repo_full_name,
			detail: `${p.provider} · ${p.default_branch}`,
			keywords: `${p.repo_full_name} ${p.provider} ${p.default_branch}`.toLowerCase(),
			run: () => {
				nav(`/projects/${p.id}`);
				onClose();
			},
		}));
		const actions: CommandItem[] = [
			{
				id: "action:theme",
				group: "Actions",
				label: "Toggle color theme (paper / ink)",
				detail: "Switch between light paper and dark ink mode",
				keywords: "theme dark light paper ink mode",
				run: () => {
					onToggleTheme();
					onClose();
				},
			},
		];
		return [...routeItems, ...repoItems, ...actions];
	}, [projects.data?.projects, nav, onClose, onToggleTheme]);

	const filtered = useMemo(() => {
		const q = query.trim().toLowerCase();
		if (!q) return allItems.slice(0, 14);
		return allItems.filter((item) => item.keywords.includes(q)).slice(0, 14);
	}, [allItems, query]);

	useEffect(() => {
		if (cursor >= filtered.length) {
			setCursor(0);
		}
	}, [cursor, filtered.length]);

	if (!open) return null;

	function onKeyDown(e: KeyboardEvent<HTMLDivElement>) {
		if (e.key === "Escape") {
			e.preventDefault();
			onClose();
			return;
		}
		if (e.key === "ArrowDown") {
			e.preventDefault();
			setCursor((c) => (filtered.length > 0 ? (c + 1) % filtered.length : 0));
			return;
		}
		if (e.key === "ArrowUp") {
			e.preventDefault();
			setCursor((c) => (filtered.length > 0 ? (c - 1 + filtered.length) % filtered.length : 0));
			return;
		}
		if (e.key === "Enter" && filtered[cursor]) {
			e.preventDefault();
			filtered[cursor].run();
		}
	}

	return (
		<div className="cmdk-backdrop" onMouseDown={onClose}>
			<div
				className="cmdk-dialog"
				role="dialog"
				aria-modal="true"
				aria-label="Command palette"
				onMouseDown={(e) => e.stopPropagation()}
				onKeyDown={onKeyDown}
			>
				<div className="cmdk-input-wrap">
					<Search size={16} strokeWidth={1.8} className="cmdk-icon" aria-hidden="true" />
					<input
						ref={inputRef}
						type="search"
						className="cmdk-input"
						value={query}
						onChange={(e) => {
							setQuery(e.target.value);
							setCursor(0);
						}}
						placeholder="Jump to route, repository, or action…"
						aria-label="Search routes, repositories, and actions"
						spellCheck={false}
					/>
					<kbd className="cmdk-kbd">Esc</kbd>
				</div>
				<div className="cmdk-list" role="listbox" aria-label="Matching commands">
					{filtered.length === 0 ? (
						<div className="cmdk-empty">No matching routes or repositories.</div>
					) : (
						filtered.map((item, idx) => (
							<button
								key={item.id}
								type="button"
								role="option"
								aria-selected={idx === cursor}
								className={`cmdk-item ${idx === cursor ? "is-selected" : ""}`}
								onMouseEnter={() => setCursor(idx)}
								onClick={item.run}
							>
								<span className="cmdk-item-icon" aria-hidden="true">
									{item.group === "Repositories" ? (
										<FolderGit2 size={14} strokeWidth={1.8} />
									) : item.group === "Actions" ? (
										<Palette size={14} strokeWidth={1.8} />
									) : (
										<Terminal size={14} strokeWidth={1.8} />
									)}
								</span>
								<span className="cmdk-item-main">
									<span className="cmdk-item-label">{item.label}</span>
									<span className="cmdk-item-detail">{item.detail}</span>
								</span>
								<span className="cmdk-item-group">{item.group}</span>
								<ArrowRight size={13} strokeWidth={1.8} className="cmdk-go" aria-hidden="true" />
							</button>
						))
					)}
				</div>
			</div>
		</div>
	);
}
