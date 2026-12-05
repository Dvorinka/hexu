import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { Button, Input, Notice } from "../components/ui";
import { TorqueMark } from "../components/brand";
import { APIError } from "../lib/api";

export function LoginPage() {
	const { login } = useAuth();
	const nav = useNavigate();
	const [email, setEmail] = useState("admin@hexu.local");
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
		<div className="login">
			<div className="login-inner">
				<div className="brand justify-self-center" aria-label="HEXU">
					<TorqueMark size={26} />
					<span>HEXU</span>
				</div>
				<form className="login-card" onSubmit={submit}>
					<header>
						<h1>Sign in</h1>
						<p>Operator console for this self-hosted instance.</p>
					</header>
					<label className="field">
						Email
						<Input
							type="email"
							value={email}
							onChange={(e) => setEmail(e.target.value)}
							autoComplete="username"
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
							autoFocus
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
