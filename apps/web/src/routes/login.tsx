import { useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Moon, Sun } from "lucide-react";
import { useAuth } from "../lib/auth";
import { Button, Input, Notice, useTheme } from "../components/ui";
import { TorqueMark } from "../components/brand";
import { APIError } from "../lib/api";

function safeNextPath(raw: string | null): string {
	if (!raw) return "/";
	const trimmed = raw.trim();
	if (trimmed.startsWith("/") && !trimmed.startsWith("//") && !trimmed.startsWith("/\\")) {
		return trimmed;
	}
	return "/";
}

export function LoginPage() {
	const { login } = useAuth();
	const nav = useNavigate();
	const [searchParams] = useSearchParams();
	const [theme, toggleTheme] = useTheme();
	const [email, setEmail] = useState("");
	const [password, setPassword] = useState("");
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	async function submit(e: FormEvent) {
		e.preventDefault();
		setBusy(true);
		setError("");
		try {
			await login(email, password);
			nav(safeNextPath(searchParams.get("next")), { replace: true });
		} catch (err) {
			setError(err instanceof APIError ? err.message : "Login failed");
		} finally {
			setBusy(false);
		}
	}
	return (
		<div className="login">
			<button
				type="button"
				className="iconbtn login-theme"
				aria-label={theme === "paper" ? "Use dark theme" : "Use light theme"}
				title={theme === "paper" ? "Dark theme" : "Light theme"}
				onClick={toggleTheme}
			>
				{theme === "paper" ? (
					<Moon size={16} strokeWidth={1.8} aria-hidden="true" />
				) : (
					<Sun size={16} strokeWidth={1.8} aria-hidden="true" />
				)}
			</button>
			<div className="login-inner">
				<div className="brand justify-self-center" aria-label="HEXU">
					<TorqueMark size={26} />
					<span>HEXU</span>
				</div>
				<form className="login-card" onSubmit={submit}>
					<header>
						<h1>Sign in</h1>
						<p>Sign in to this HEXU workspace.</p>
					</header>
					<label className="field">
						Email
						<Input
							type="email"
							value={email}
							onChange={(e) => setEmail(e.target.value)}
							placeholder="you@company.com"
							autoComplete="username"
							spellCheck={false}
							required
						/>
					</label>
					<label className="field">
						Password
						<Input
							type="password"
							value={password}
							onChange={(e) => setPassword(e.target.value)}
							autoComplete="current-password"
							required
						/>
					</label>
					{error && <Notice tone="err">{error}</Notice>}
					<Button type="submit" variant="primary" disabled={busy}>
						{busy ? "Signing in…" : "Sign in"}
					</Button>
				</form>
				<div className="login-principles">
					<span>No synthetic findings</span>
					<span>Immutable evidence</span>
					<span>Isolated execution</span>
				</div>
				<p className="login-foot">
					Default development credentials are documented in .env.example. Change them before
					exposing the service.
				</p>
			</div>
		</div>
	);
}
