import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { LogOut, Menu, Moon, Sun, X } from "lucide-react";
import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";

const NAV = [
	{ to: "/", label: "Overview", end: true },
	{ to: "/projects", label: "Projects" },
	{ to: "/dependencies", label: "Dependencies" },
	{ to: "/vulnerabilities", label: "Vulnerabilities" },
	{ to: "/intelligence", label: "Intelligence" },
	{ to: "/updates", label: "Updates" },
	{ to: "/sbom", label: "SBOM" },
	{ to: "/agents", label: "Agents" },
	{ to: "/jobs", label: "Jobs" },
	{ to: "/integrations", label: "Integrations" },
	{ to: "/settings", label: "Settings" },
];

type Overview = ResponseOf<"/overview", "get">;

export function TorqueMark({ size = 22 }: { size?: number }) {
	return (
		<svg width={size} height={size} viewBox="0 0 64 64" aria-hidden>
			<rect width="64" height="64" rx="15" fill="currentColor" opacity=".08" />
			<path d="M32 13a19 19 0 1 1-13.4 5.6" fill="none" stroke="var(--accent)" strokeWidth="7" strokeLinecap="round" />
			<path d="M32 32l11-9" stroke="currentColor" strokeWidth="5" strokeLinecap="round" />
			<circle cx="32" cy="32" r="5" fill="currentColor" />
		</svg>
	);
}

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
	if (loading || !user) return <div className="boot"><TorqueMark size={42} /></div>;

	const toggleTheme = () => {
		const next = theme === "paper" ? "ink" : "paper";
		document.documentElement.dataset.theme = next;
		localStorage.setItem("torq-theme", next);
		setTheme(next);
	};
	const attention = (overview?.overview.connections_error ?? 0) + (overview?.overview.jobs_failed ?? 0) + (overview?.overview.webhook_failed_24h ?? 0);
	const links = (onNavigate?: () => void) => NAV.map((n) => (
		<NavLink key={n.to} to={n.to} end={n.end} onClick={onNavigate}>
			{n.label}
			{n.to === "/jobs" && (overview?.overview.jobs_running ?? 0) > 0 && <span className="live-dot" />}
		</NavLink>
	));
	return (
		<div className="app">
			<header className="hdr">
				<Link to="/" className="brand" aria-label="TORQ overview"><TorqueMark /><span>TORQ</span></Link>
				<nav className="navp" aria-label="Main">{links()}</nav>
				<div className="hdrr">
					{attention > 0 && <Link className="attention" to="/jobs" title="Items need attention">{attention}</Link>}
					<button className="iconbtn" onClick={toggleTheme} title={theme === "paper" ? "Dark theme" : "Light theme"}>{theme === "paper" ? <Moon size={15} /> : <Sun size={15} />}</button>
					<button className="iconbtn" title={`Sign out ${user.email}`} onClick={async () => { await logout(); nav("/login"); }}><LogOut size={15} /></button>
					<button className="iconbtn mbtn" onClick={() => setMenu(!menu)} aria-label="Menu">{menu ? <X size={17} /> : <Menu size={17} />}</button>
				</div>
				{menu && <nav className="mmenu">{links(() => setMenu(false))}</nav>}
			</header>
			<main><div className="wrap"><Outlet /></div></main>
		</div>
	);
}
