import { Link, NavLink, Outlet, useNavigate } from "react-router-dom";
import { LogOut, Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { TorqueMark } from "./brand";

const NAV = [
	{ to: "/", label: "Overview", end: true },
	{ to: "/projects", label: "Projects" },
	{ to: "/scans", label: "Scans" },
	{ to: "/dependencies", label: "Dependencies" },
	{ to: "/vulnerabilities", label: "Vulnerabilities" },
	{ to: "/intelligence", label: "Intelligence" },
	{ to: "/jobs", label: "Jobs" },
	{ to: "/integrations", label: "Integrations" },
	{ to: "/notifications", label: "Notifications" },
	{ to: "/settings", label: "Settings" },
];

type Overview = ResponseOf<"/overview", "get">;

export function Layout() {
	const { user, loading, logout } = useAuth();
	const nav = useNavigate();
	const [theme, setTheme] = useState(
		document.documentElement.dataset.theme === "ink" ? "ink" : "paper",
	);
	const { data: overview } = useQuery({
		queryKey: ["overview"],
		queryFn: () => api.get<Overview>("/overview"),
		refetchInterval: 15000,
		enabled: !!user,
	});

	useEffect(() => {
		if (!loading && !user) nav("/login", { replace: true });
	}, [loading, user, nav]);
	if (loading || !user)
		return (
			<div className="boot">
				<TorqueMark size={40} title="Loading HEXU" />
			</div>
		);

	const toggleTheme = () => {
		const next = theme === "paper" ? "ink" : "paper";
		document.documentElement.dataset.theme = next;
		localStorage.setItem("hexu-theme", next);
		setTheme(next);
	};
	const o = overview?.overview;
	const running = o?.jobs_running ?? 0;
	const attention =
		(o?.connections_error ?? 0) + (o?.jobs_failed ?? 0) + (o?.webhook_failed_24h ?? 0);
	return (
		<div className="shell">
			<header className="topbar">
				<div className="topbar-row">
					<Link to="/" className="brand" aria-label="HEXU overview">
						<TorqueMark size={22} />
						<span>HEXU</span>
					</Link>
					<span className="topbar-context">Self-hosted control plane</span>
					<div className="topbar-actions">
						{attention > 0 && (
							<Link
								className="attention"
								to="/jobs"
								title="Failed jobs, connection errors and webhook faults in the last 24 hours"
							>
								<i />
								{attention} need attention
							</Link>
						)}
						<span className="topbar-user" title={`${user.email} (${user.role})`}>
							{user.email}
						</span>
						<button
							type="button"
							className="iconbtn"
							aria-label={theme === "paper" ? "Use dark theme" : "Use light theme"}
							title={theme === "paper" ? "Dark theme" : "Light theme"}
							onClick={toggleTheme}
						>
							{theme === "paper" ? (
								<Moon size={16} strokeWidth={1.8} />
							) : (
								<Sun size={16} strokeWidth={1.8} />
							)}
						</button>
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
							<LogOut size={16} strokeWidth={1.8} />
						</button>
					</div>
				</div>
				<nav className="tabs" aria-label="Main">
					{NAV.map((item) => (
						<NavLink key={item.to} to={item.to} end={item.end} className="tab">
							<span>
								{item.label}
								{item.to === "/jobs" && running > 0 && (
									<em className="tab-count" aria-label={`${running} running`}>
										{running}
									</em>
								)}
							</span>
						</NavLink>
					))}
				</nav>
			</header>
			<main className="page">
				<Outlet />
			</main>
		</div>
	);
}
