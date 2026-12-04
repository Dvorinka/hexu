import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { LogOut, Menu, Moon, Sun, X } from "lucide-react";
import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { TorqueMark } from "./brand";

const SECTIONS = [
	{ label: "Operate", items: [
		{ to: "/", label: "Overview", end: true },
		{ to: "/jobs", label: "Jobs" },
		{ to: "/scans", label: "Scans" },
		{ to: "/integrations", label: "Integrations" },
	] },
	{ label: "Inventory", items: [
		{ to: "/projects", label: "Projects" },
		{ to: "/dependencies", label: "Dependencies" },
		{ to: "/sbom", label: "SBOM" },
	] },
	{ label: "Risk", items: [
		{ to: "/vulnerabilities", label: "Vulnerabilities" },
		{ to: "/intelligence", label: "Intelligence" },
		{ to: "/updates", label: "Updates" },
	] },
	{ label: "Automation", items: [{ to: "/agents", label: "Agents" }] },
];
const ALL_NAV = SECTIONS.flatMap((section) => section.items);

type Overview = ResponseOf<"/overview", "get">;

export { TorqueMark };

export function Layout() {
	const { user, loading, logout } = useAuth();
	const nav = useNavigate();
	const loc = useLocation();
	const [menu, setMenu] = useState(false);
	const [theme, setTheme] = useState(document.documentElement.dataset.theme === "ink" ? "ink" : "paper");
	const { data: overview } = useQuery({ queryKey: ["overview"], queryFn: () => api.get<Overview>("/overview"), refetchInterval: 15000 });

	useEffect(() => setMenu(false), [loc.pathname]);
	useEffect(() => {
		if (!loading && !user) nav("/login", { replace: true });
	}, [loading, user, nav]);
	if (loading || !user) return <div className="boot"><TorqueMark size={46} /></div>;

	const toggleTheme = () => {
		const next = theme === "paper" ? "ink" : "paper";
		document.documentElement.dataset.theme = next;
		localStorage.setItem("torq-theme", next);
		setTheme(next);
	};
	const running = overview?.overview.jobs_running ?? 0;
	const attention = (overview?.overview.connections_error ?? 0) + (overview?.overview.jobs_failed ?? 0) + (overview?.overview.webhook_failed_24h ?? 0);
	const current = [...ALL_NAV].reverse().find((item) => item.to === "/" ? loc.pathname === "/" : loc.pathname.startsWith(item.to));
	const navSections = (onNavigate?: () => void) => SECTIONS.map((section) => (
		<div className="nav-section" key={section.label}>
			<span>{section.label}</span>
			{section.items.map((item) => (
				<NavLink key={item.to} to={item.to} end={item.end} onClick={onNavigate}>
					{item.label}
					{item.to === "/jobs" && running > 0 && <em className="nav-count">{running}</em>}
				</NavLink>
			))}
		</div>
	));
	return (
		<div className="app-shell">
			<aside className="side-rail">
				<Link to="/" className="brand" aria-label="TORQ overview"><TorqueMark /><span>TORQ</span></Link>
				<nav className="side-nav" aria-label="Main">{navSections()}</nav>
				<div className="side-foot">
					<NavLink to="/settings">Settings</NavLink>
					<div className="operator"><span>operator</span><b>{user.email}</b></div>
				</div>
			</aside>
			<div className="workspace">
				<header className="topbar">
					<button className="iconbtn mbtn" onClick={() => setMenu(!menu)} aria-label="Menu">{menu ? <X size={17} /> : <Menu size={17} />}</button>
					<div className="context-line"><span>Control plane</span><i /><b>{current?.label ?? "Console"}</b></div>
					<div className="top-actions">
						{attention > 0 && <Link className="attention" to="/jobs" title="Items need attention">{attention} attention</Link>}
						<button className="iconbtn" aria-label={theme === "paper" ? "Use dark theme" : "Use light theme"} onClick={toggleTheme} title={theme === "paper" ? "Dark theme" : "Light theme"}>{theme === "paper" ? <Moon size={15} /> : <Sun size={15} />}</button>
						<button className="iconbtn" aria-label={`Sign out ${user.email}`} title={`Sign out ${user.email}`} onClick={async () => { await logout(); nav("/login"); }}><LogOut size={15} /></button>
					</div>
				</header>
				{menu && <nav className="mobile-nav">{navSections(() => setMenu(false))}<NavLink to="/settings">Settings</NavLink></nav>}
				<main><div className="wrap"><Outlet /></div></main>
			</div>
		</div>
	);
}
