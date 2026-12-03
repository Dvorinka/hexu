import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { Button, Input } from "../components/ui";
import { TorqueMark } from "../components/brand";
import { APIError } from "../lib/api";

export function LoginPage() {
	const { login } = useAuth();
	const nav = useNavigate();
	const [email, setEmail] = useState("admin@torq.local");
	const [password, setPassword] = useState("");
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	async function submit(e: FormEvent) {
		e.preventDefault();
		setBusy(true);
		setError("");
		try {
			await login(email, password);
			nav("/", { replace: true });
		} catch (err) {
			setError(err instanceof APIError ? err.message : "Login failed");
		} finally {
			setBusy(false);
		}
	}
	return (
		<div className="login-page">
			<div className="login-shell">
				<section className="login-visual" aria-label="TORQ identity">
					<div>
						<TorqueMark size={58} />
						<h1>TORQ</h1>
						<p>Dependency intelligence under controlled force.</p>
					</div>
					<ul className="login-notes">
						<li>Real provider state, no synthetic findings</li>
						<li>Evidence before prioritization</li>
						<li>Self-hosted control plane</li>
					</ul>
				</section>
				<form className="login-card" onSubmit={submit}>
					<h2>Sign in</h2>
					<p>Open the operator console.</p>
					<label>Email<Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required /></label>
					<label>Password<Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required /></label>
					{error && <div className="formerr">{error}</div>}
					<Button variant="primary" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</Button>
					<small>Default development credentials are documented in .env.example. Change them before exposing the service.</small>
				</form>
			</div>
		</div>
	);
}
