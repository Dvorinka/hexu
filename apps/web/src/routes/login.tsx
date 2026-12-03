import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { Button, Input } from "../components/ui";
import { TorqueMark } from "../components/layout";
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
			<form className="login-card" onSubmit={submit}>
				<TorqueMark size={48} />
				<h1>TORQ</h1>
				<p>Dependency intelligence control plane</p>
				<label>Email<Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required /></label>
				<label>Password<Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required /></label>
				{error && <div className="formerr">{error}</div>}
				<Button variant="primary" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</Button>
				<small>Default development credentials are documented in .env.example. Change them before exposing the service.</small>
			</form>
		</div>
	);
}
