import { useEffect, useState, type FormEvent } from "react";
import { useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, Moon, ShieldCheck, Sun, Terminal, XCircle } from "lucide-react";
import { APIError, api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { TorqueMark } from "../components/brand";
import { Button, ButtonLink, Input, KV, Notice, StatusTag, Time, useTheme } from "../components/ui";

type DeviceInfoResponse = ResponseOf<"/auth/device/info", "get">;
type ApproveResponse = ResponseOf<"/auth/device/approve", "post">;

const ALL_SCOPES = ["read", "write", "agent:write", "admin"] as const;

function parseScopes(raw: unknown): string[] {
	if (Array.isArray(raw)) {
		return raw.filter((v): v is string => typeof v === "string" && v.length > 0);
	}
	return ["read", "write"];
}

export function CLIAuthPage() {
	const { user, loading } = useAuth();
	const nav = useNavigate();
	const location = useLocation();
	const [searchParams, setSearchParams] = useSearchParams();
	const [theme, toggleTheme] = useTheme();

	const initialCode = (searchParams.get("code") ?? "").toUpperCase().trim();
	const [codeInput, setCodeInput] = useState(initialCode);
	const [activeCode, setActiveCode] = useState(initialCode);
	const [tokenName, setTokenName] = useState("");
	const [days, setDays] = useState("90");
	const [selectedScopes, setSelectedScopes] = useState<string[] | null>(null);
	const [outcome, setOutcome] = useState<"approved" | "denied" | null>(null);

	useEffect(() => {
		if (!loading && !user) {
			const next = encodeURIComponent(location.pathname + location.search);
			nav(`/login?next=${next}`, { replace: true });
		}
	}, [loading, user, nav, location.pathname, location.search]);

	const infoQuery = useQuery({
		queryKey: ["cli-device-info", activeCode],
		queryFn: () =>
			api.get<DeviceInfoResponse>(`/auth/device/info?code=${encodeURIComponent(activeCode)}`),
		enabled: !!user && activeCode.length >= 4,
		retry: false,
	});

	const device = infoQuery.data?.device_code;
	const defaultScopes = parseScopes(device?.requested_scopes);
	const effectiveScopes = selectedScopes ?? defaultScopes;

	useEffect(() => {
		if (device && tokenName === "") {
			setTokenName(`${device.client_name} (${device.user_code})`);
		}
	}, [device, tokenName]);

	const decide = useMutation({
		mutationFn: async (approve: boolean) => {
			const daysNum = Number.parseInt(days, 10);
			return api.post<ApproveResponse>("/auth/device/approve", {
				user_code: activeCode,
				approve,
				token_name: tokenName.trim() || undefined,
				scopes: approve ? effectiveScopes : undefined,
				days: Number.isFinite(daysNum) && daysNum >= 0 ? daysNum : 90,
			});
		},
		onSuccess: (_res, approve) => {
			setOutcome(approve ? "approved" : "denied");
			void infoQuery.refetch();
		},
	});

	function handleLookup(e: FormEvent) {
		e.preventDefault();
		const norm = codeInput.toUpperCase().trim();
		setActiveCode(norm);
		setOutcome(null);
		setSelectedScopes(null);
		setSearchParams(norm ? { code: norm } : {});
	}

	function toggleScope(scope: string) {
		const next = effectiveScopes.includes(scope)
			? effectiveScopes.filter((s) => s !== scope)
			: [...effectiveScopes, scope];
		setSelectedScopes(next);
	}

	if (loading || !user) {
		return (
			<div className="boot">
				<TorqueMark size={40} title="Loading HEXU" />
			</div>
		);
	}

	const isNonAdmin = user.role !== "owner" && user.role !== "admin";
	const errorMessage =
		decide.error instanceof APIError
			? decide.error.message
			: infoQuery.error instanceof APIError
				? infoQuery.error.message
				: "";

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
				<div className="login-card">
					<header>
						<div className="flex items-center gap-2">
							<Terminal size={18} strokeWidth={1.75} aria-hidden="true" />
							<h1>Authorize CLI device</h1>
						</div>
						<p>
							Signed in as <strong>{user.email}</strong> ({user.role}). Verify the code printed by{" "}
							<code>hexu connect</code> before granting an API token.
						</p>
					</header>

					<form onSubmit={handleLookup} className="stack-sm">
						<label className="field">
							Verification code
							<div className="flex gap-2">
								<Input
									value={codeInput}
									onChange={(e) => setCodeInput(e.target.value.toUpperCase())}
									placeholder="ABCD-EFGH"
									autoComplete="off"
									spellCheck={false}
									className="font-mono tracking-wider"
									required
								/>
								<Button type="submit" disabled={infoQuery.isFetching}>
									{infoQuery.isFetching ? "Checking…" : "Verify"}
								</Button>
							</div>
						</label>
					</form>

					{errorMessage && <Notice tone="err">{errorMessage}</Notice>}

					{outcome === "approved" && (
						<Notice tone="ok">
							<div className="flex items-center gap-2">
								<CheckCircle2 size={16} aria-hidden="true" />
								<span>
									CLI authorized cleanly. You can close this window and return to your terminal.
								</span>
							</div>
						</Notice>
					)}

					{outcome === "denied" && (
						<Notice tone="warn">
							<div className="flex items-center gap-2">
								<XCircle size={16} aria-hidden="true" />
								<span>Authorization request denied.</span>
							</div>
						</Notice>
					)}

					{device && (
						<div className="stack-sm">
							<KV
								rows={[
									["Code", <code key="code">{device.user_code}</code>],
									["Client", device.client_name],
									["Status", <StatusTag key="st" status={device.status} />],
									["Expires", <Time key="exp" value={device.expires_at} />],
								]}
							/>

							{device.status === "pending" && !outcome && (
								<>
									<label className="field">
										Token label
										<Input
											value={tokenName}
											onChange={(e) => setTokenName(e.target.value)}
											placeholder="hexu-cli"
										/>
									</label>

									<div className="field">
										<span>Granted scopes</span>
										<div className="flex flex-wrap gap-2 pt-1">
											{ALL_SCOPES.map((sc) => {
												const disabled = sc === "admin" && isNonAdmin;
												const checked = effectiveScopes.includes(sc);
												return (
													<label
														key={sc}
														className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[12px] font-mono ${
															disabled ? "opacity-50 cursor-not-allowed" : "cursor-pointer"
														}`}
														style={{
															borderColor: "var(--line-2)",
															background: checked ? "var(--surface-2)" : "transparent",
														}}
													>
														<input
															type="checkbox"
															checked={checked}
															disabled={disabled}
															onChange={() => toggleScope(sc)}
														/>
														<span>{sc}</span>
													</label>
												);
											})}
										</div>
									</div>

									<label className="field">
										Token expiry
										<select
											className="input"
											value={days}
											onChange={(e) => setDays(e.target.value)}
										>
											<option value="30">30 days</option>
											<option value="90">90 days</option>
											<option value="365">365 days</option>
											<option value="0">No automatic expiry</option>
										</select>
									</label>

									<div className="flex flex-wrap gap-2 pt-1">
										<Button
											type="button"
											variant="primary"
											disabled={decide.isPending || effectiveScopes.length === 0}
											onClick={() => decide.mutate(true)}
										>
											<ShieldCheck size={15} aria-hidden="true" />
											{decide.isPending ? "Authorizing…" : "Authorize CLI"}
										</Button>
										<Button
											type="button"
											variant="danger"
											disabled={decide.isPending}
											onClick={() => decide.mutate(false)}
										>
											Deny
										</Button>
									</div>
								</>
							)}
						</div>
					)}

					<div className="pt-1 flex justify-between items-center text-[13px]">
						<ButtonLink to="/integrations" size="sm">
							Back to Integrations
						</ButtonLink>
						<ButtonLink to="/" size="sm">
							Dashboard
						</ButtonLink>
					</div>
				</div>
				<div className="login-principles">
					<span>Session-verified grant</span>
					<span>AES-GCM sealed transfer</span>
					<span>Single-use exchange</span>
				</div>
			</div>
		</div>
	);
}
