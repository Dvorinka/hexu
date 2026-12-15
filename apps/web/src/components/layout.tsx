import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import {
	Activity,
	Bell,
	Bot,
	Boxes,
	FileCode2,
	FolderGit2,
	GitPullRequest,
	LayoutDashboard,
	LogOut,
	Menu,
	Moon,
	Plug,
	Radar,
	ScanSearch,
	Search,
	Settings,
	ShieldAlert,
	Sun,
	X,
	type LucideIcon,
} from "lucide-react";
import { Suspense, lazy, useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { TorqueMark } from "./brand";
const CommandPalette = lazy(() =>
	import("./command-palette").then((m) => ({ default: m.CommandPalette })),
);
import { useTheme } from "./ui";

type NavItem = {
	to: string;
	label: string;
	icon: LucideIcon;
	end?: boolean;
};

const PRIMARY_NAV: NavItem[] = [
	{ to: "/", label: "Overview", icon: LayoutDashboard, end: true },
	{ to: "/projects", label: "Projects", icon: FolderGit2 },
	{ to: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert },
	{ to: "/intelligence", label: "Intelligence", icon: Radar },
	{ to: "/dependencies", label: "Dependencies", icon: Boxes },
];

const OPS_NAV: NavItem[] = [
	{ to: "/scans", label: "Scans", icon: ScanSearch },
	{ to: "/sbom", label: "SBOM", icon: FileCode2 },
	{ to: "/updates", label: "Updates", icon: GitPullRequest },
	{ to: "/agents", label: "Agents", icon: Bot },
	{ to: "/jobs", label: "Jobs", icon: Activity },
];

const WORKSPACE_NAV: NavItem[] = [
	{ to: "/integrations", label: "Integrations", icon: Plug },
	{ to: "/notifications", label: "Notifications", icon: Bell },
	{ to: "/settings", label: "Settings", icon: Settings },
];

type Overview = ResponseOf<"/overview", "get">;
type Meta = ResponseOf<"/meta", "get">;

export function Layout() {
	const { user, loading, logout } = useAuth();
	const nav = useNavigate();
	const { pathname } = useLocation();
	const [theme, toggleTheme] = useTheme();
	const [menuOpen, setMenuOpen] = useState(false);
	const [paletteOpen, setPaletteOpen] = useState(false);

	const { data: meta } = useQuery({
		queryKey: ["meta"],
		queryFn: () => api.get<Meta>("/meta"),
		staleTime: Infinity,
	});

	const { data: overview } = useQuery({
		queryKey: ["overview"],
		queryFn: () => api.get<Overview>("/overview"),
		refetchInterval: (q) => {
			const o = q.state.data?.overview;
			return (o?.jobs_running ?? 0) > 0 || (o?.jobs_queued ?? 0) > 0 ? 15000 : 60000;
		},
		enabled: !!user,
	});

	useEffect(() => {
		if (!loading && !user) nav("/login", { replace: true });
	}, [loading, user, nav]);

	useEffect(() => {
		setMenuOpen(false);
	}, [pathname]);

	useEffect(() => {
		if (!menuOpen) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") setMenuOpen(false);
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, [menuOpen]);

	useEffect(() => {
		const onGlobalKey = (e: KeyboardEvent) => {
			if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
				e.preventDefault();
				setPaletteOpen((open) => !open);
			}
		};
		window.addEventListener("keydown", onGlobalKey);
		return () => window.removeEventListener("keydown", onGlobalKey);
	}, []);

	if (loading || !user) {
		return (
			<div className="boot">
				<TorqueMark size={40} title="Loading HEXU" />
			</div>
		);
	}

	const o = overview?.overview;
	const running = o?.jobs_running ?? 0;
	const attention =
		(o?.connections_error ?? 0) + (o?.jobs_failed ?? 0) + (o?.webhook_failed_24h ?? 0);
	const versionLabel = meta?.version ? `v${meta.version}` : "";
	const shortCommit = meta?.commit ? meta.commit.slice(0, 7) : "";
	const versionText = versionLabel
		? shortCommit
			? `${versionLabel} · ${shortCommit}`
			: versionLabel
		: "";
	const versionTitle = meta
		? [
				`HEXU ${versionLabel}`,
				meta.commit ? `commit ${meta.commit}` : "",
				meta.built_at ? `built ${meta.built_at}` : "",
			]
				.filter(Boolean)
				.join(" · ")
		: undefined;
	const userInitial = (user.name || user.email || "H").trim().slice(0, 1).toUpperCase();

	const renderNavItem = (item: NavItem) => {
		const Icon = item.icon;
		return (
			<NavLink key={item.to} to={item.to} end={item.end} className="rail-link">
				<Icon size={15} strokeWidth={1.75} aria-hidden="true" />
				<span>{item.label}</span>
				{item.to === "/jobs" && running > 0 && (
					<span className="rail-count" aria-label={`${running} running`}>
						{running}
					</span>
				)}
			</NavLink>
		);
	};

	return (
		<div className="shell">
			<a className="skip-link" href="#main-content">
				Skip to content
			</a>
			{menuOpen && (
				<button
					type="button"
					className="rail-backdrop"
					aria-label="Close navigation"
					onClick={() => setMenuOpen(false)}
				/>
			)}
			<aside id="primary-nav" className={menuOpen ? "rail open" : "rail"} aria-label="Primary">
				<div className="rail-head">
					<div className="rail-brand-wrap">
						<Link to="/" className="brand" aria-label="HEXU overview">
							<TorqueMark size={20} />
							<span>HEXU</span>
						</Link>
						{versionText && (
							<span className="nav-version" data-testid="app-version" title={versionTitle}>
								{versionText}
							</span>
						)}
					</div>
					<div className="rail-head-actions">
						<button
							type="button"
							className="iconbtn rail-theme-btn"
							aria-label={theme === "paper" ? "Use dark theme" : "Use light theme"}
							title={theme === "paper" ? "Dark theme" : "Light theme"}
							onClick={toggleTheme}
						>
							{theme === "paper" ? (
								<Moon size={15} strokeWidth={1.8} aria-hidden="true" />
							) : (
								<Sun size={15} strokeWidth={1.8} aria-hidden="true" />
							)}
						</button>
						<button
							type="button"
							className="iconbtn rail-close"
							aria-label="Close navigation"
							onClick={() => setMenuOpen(false)}
						>
							<X size={16} strokeWidth={1.8} aria-hidden="true" />
						</button>
					</div>
				</div>

				<button
					type="button"
					className="rail-search"
					aria-label="Search routes and repositories"
					onClick={() => setPaletteOpen(true)}
				>
					<Search size={13.5} strokeWidth={1.8} aria-hidden="true" />
					<span>Search…</span>
					<kbd className="cmdk-kbd">⌘K</kbd>
				</button>

				<nav className="rail-nav" aria-label="Control plane sections">
					<div className="rail-group">{PRIMARY_NAV.map(renderNavItem)}</div>
					<div className="rail-group">
						<div className="rail-label">Operations</div>
						{OPS_NAV.map(renderNavItem)}
					</div>
				</nav>

				<div className="rail-foot">
					{WORKSPACE_NAV.map(renderNavItem)}
					<div className="rail-user">
						<span className="rail-user-avatar" aria-hidden="true">
							{userInitial}
						</span>
						<div className="rail-user-meta">
							<div className="rail-user-email" title={user.email}>
								{user.email}
							</div>
							<div className="rail-user-role">{user.role}</div>
						</div>
						<button
							type="button"
							className="iconbtn"
							aria-label={`Sign out ${user.email}`}
							title="Sign out"
							onClick={async () => {
								await logout();
								nav("/login");
							}}
						>
							<LogOut size={14} strokeWidth={1.8} aria-hidden="true" />
						</button>
					</div>
				</div>
			</aside>
			<div className="shell-main">
				<header className={attention > 0 ? "topbar has-attention" : "topbar"}>
					<div className="topbar-left">
						<button
							type="button"
							className="iconbtn rail-toggle"
							aria-label="Open navigation"
							aria-expanded={menuOpen}
							aria-controls="primary-nav"
							onClick={() => setMenuOpen(true)}
						>
							<Menu size={17} strokeWidth={1.8} aria-hidden="true" />
						</button>
						<Link to="/" className="brand topbar-brand" aria-label="HEXU overview">
							<TorqueMark size={19} />
							<span>HEXU</span>
						</Link>
						{versionText && (
							<span className="nav-version topbar-version" title={versionTitle}>
								{versionLabel}
							</span>
						)}
					</div>
					<div className="topbar-actions">
						{attention > 0 && (
							<Link
								className="attention"
								to="/jobs"
								title="Failed jobs, connection errors and webhook faults in the last 24 hours"
							>
								<i aria-hidden="true" />
								{attention} need attention
							</Link>
						)}
						<button
							type="button"
							className="cmdk-trigger topbar-cmdk"
							aria-label="Open command palette"
							title="Command palette (Ctrl+K / Cmd+K)"
							onClick={() => setPaletteOpen(true)}
						>
							<Search size={13.5} strokeWidth={1.8} aria-hidden="true" />
							<span>Jump</span>
							<kbd className="cmdk-kbd">⌘K</kbd>
						</button>
						<button
							type="button"
							className="iconbtn"
							aria-label={theme === "paper" ? "Use dark theme" : "Use light theme"}
							title={theme === "paper" ? "Dark theme" : "Light theme"}
							onClick={toggleTheme}
						>
							{theme === "paper" ? (
								<Moon size={15} strokeWidth={1.8} aria-hidden="true" />
							) : (
								<Sun size={15} strokeWidth={1.8} aria-hidden="true" />
							)}
						</button>
					</div>
				</header>
				<main id="main-content" className="page">
					<Outlet />
				</main>
			</div>
			{paletteOpen && (
				<Suspense fallback={null}>
					<CommandPalette
						open={paletteOpen}
						onClose={() => setPaletteOpen(false)}
						onToggleTheme={toggleTheme}
					/>
				</Suspense>
			)}
		</div>
	);
}
