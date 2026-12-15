import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { APIError, api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import {
	Button,
	Card,
	CopyButton,
	EmptyState,
	Input,
	Notice,
	PageHeader,
	PageLoading,
	Stat,
	Stats,
	StatusTag,
	Table,
	Time,
} from "../components/ui";

type Destinations = ResponseOf<"/notifications/destinations", "get">;
type Destination = Destinations["destinations"][number];
type Rules = ResponseOf<"/notifications/rules", "get">;
type Rule = Rules["rules"][number];
type Deliveries = ResponseOf<"/notifications/deliveries", "get">;
type Delivery = Deliveries["deliveries"][number];
type DestinationWrite = ResponseOf<"/notifications/destinations", "post">;
type Projects = ResponseOf<"/projects", "get">;
type SweepResult = ResponseOf<"/notifications/evaluate-alerts", "post">;
type DigestResult = ResponseOf<"/notifications/digest", "post">;
type PayloadMode = Destination["payload_mode"];

const PAYLOAD_MODES: PayloadMode[] = [
	"generic",
	"slack",
	"email",
	"pagerduty",
	"discord",
	"teams",
	"linear",
	"jira",
];
const MODE_LABELS: Record<PayloadMode, string> = {
	generic: "Signed JSON",
	slack: "Slack",
	email: "Email (SMTP)",
	pagerduty: "PagerDuty",
	discord: "Discord",
	teams: "Microsoft Teams",
	linear: "Linear",
	jira: "Jira",
};
const MODE_URL_PLACEHOLDERS: Partial<Record<PayloadMode, string>> = {
	pagerduty: "https://events.pagerduty.com/integration/…/enqueue?routing_key=…",
	discord: "https://discord.com/api/webhooks/…",
	teams: "https://outlook.office.com/webhook/…",
	linear: "https://…/linear-webhook",
	jira: "https://…/jira-webhook",
};

const EVENT_CHOICES = [
	{ value: "", label: "All events" },
	{ value: "scan.failed", label: "Scan failed" },
	{ value: "scan.succeeded", label: "Scan succeeded" },
	{ value: "intel.kev_matched", label: "KEV matched finding" },
	{ value: "intel.malicious_detected", label: "Malicious package detected" },
	{ value: "risk_acceptance.expiring", label: "Risk acceptance expiring (7d)" },
	{ value: "policy.sla_breached", label: "Policy SLA breached" },
	{ value: "digest.summary", label: "Posture digest summary" },
];
const SEVERITY_CHOICES = ["info", "warning", "error", "critical"] as const;

function message(error: unknown): string {
	return error instanceof APIError ? error.message : "Request failed.";
}

export function NotificationsPage() {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const destinations = useQuery({
		queryKey: ["notification-destinations"],
		queryFn: () => api.get<Destinations>("/notifications/destinations"),
	});
	const rules = useQuery({
		queryKey: ["notification-rules"],
		queryFn: () => api.get<Rules>("/notifications/rules"),
	});
	const deliveries = useQuery({
		queryKey: ["notification-deliveries"],
		queryFn: () => api.get<Deliveries>("/notifications/deliveries?limit=25"),
		refetchInterval: 5000,
	});
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const refresh = () => {
		void qc.invalidateQueries({ queryKey: ["notification-destinations"] });
		void qc.invalidateQueries({ queryKey: ["notification-rules"] });
		void qc.invalidateQueries({ queryKey: ["notification-deliveries"] });
	};

	const [name, setName] = useState("");
	const [url, setURL] = useState("");
	const [mode, setMode] = useState<PayloadMode>("generic");
	const [smtpHost, setSmtpHost] = useState("");
	const [smtpPort, setSmtpPort] = useState("587");
	const [smtpTLS, setSmtpTLS] = useState<"starttls" | "smtps" | "none">("starttls");
	const [smtpFrom, setSmtpFrom] = useState("");
	const [smtpTo, setSmtpTo] = useState("");
	const [smtpUser, setSmtpUser] = useState("");
	const [smtpPass, setSmtpPass] = useState("");
	const [issuedSecret, setIssuedSecret] = useState<string | null>(null);
	const create = useMutation({
		mutationFn: () => {
			if (mode === "email") {
				return api.post<DestinationWrite>("/notifications/destinations", {
					name,
					payload_mode: "email",
					email: {
						host: smtpHost.trim(),
						port: Number(smtpPort) || 587,
						tls_mode: smtpTLS,
						from: smtpFrom.trim(),
						to: smtpTo
							.split(",")
							.map((s) => s.trim())
							.filter(Boolean),
						...(smtpUser.trim() ? { username: smtpUser.trim() } : {}),
						...(smtpPass ? { password: smtpPass } : {}),
					},
				});
			}
			return api.post<DestinationWrite>("/notifications/destinations", {
				name,
				url,
				payload_mode: mode,
			});
		},
		onSuccess: (data) => {
			setIssuedSecret(data.signing_secret ?? null);
			setName("");
			setURL("");
			setSmtpHost("");
			setSmtpFrom("");
			setSmtpTo("");
			setSmtpUser("");
			setSmtpPass("");
			refresh();
		},
	});
	const test = useMutation({
		mutationFn: (id: string) => api.post(`/notifications/destinations/${id}/test`),
		onSuccess: refresh,
	});
	const remove = useMutation({
		mutationFn: (id: string) => api.delete(`/notifications/destinations/${id}`),
		onSuccess: refresh,
	});

	const [ruleName, setRuleName] = useState("");
	const [ruleDestination, setRuleDestination] = useState("");
	const [ruleEvent, setRuleEvent] = useState("");
	const [ruleSeverity, setRuleSeverity] = useState<(typeof SEVERITY_CHOICES)[number]>("info");
	const createRule = useMutation({
		mutationFn: () =>
			api.post("/notifications/rules", {
				name: ruleName,
				destination_id: ruleDestination || destinations.data?.destinations[0]?.id,
				events: ruleEvent ? [ruleEvent] : [],
				min_severity: ruleSeverity,
				...(ruleProject ? { project_id: ruleProject } : {}),
			}),
		onSuccess: () => {
			setRuleName("");
			refresh();
		},
	});
	const removeRule = useMutation({
		mutationFn: (id: string) => api.delete(`/notifications/rules/${id}`),
		onSuccess: refresh,
	});

	const [ruleProject, setRuleProject] = useState("");
	const [sweepFeedback, setSweepFeedback] = useState<string | null>(null);
	const [digestFeedback, setDigestFeedback] = useState<string | null>(null);
	const sweep = useMutation({
		mutationFn: () => api.post<SweepResult>("/notifications/evaluate-alerts"),
		onSuccess: (d) => {
			setSweepFeedback(
				`Sweep complete: ${d.evaluated_findings} findings evaluated, ${d.expiring_risk_acceptances} expiring acceptances — ${d.deliveries_created} deliveries created, ${d.deliveries_duplicate} duplicates skipped.`,
			);
			refresh();
		},
		onError: (e) => setSweepFeedback(message(e)),
	});
	const digest = useMutation({
		mutationFn: () => api.post<DigestResult>("/notifications/digest"),
		onSuccess: (d) => {
			setDigestFeedback(
				`Digest queued: ${d.summary.active_findings} active findings (${d.summary.kev_count} KEV, ${d.summary.sla_breached_count} SLA breached) — ${d.deliveries_created} delivery created, ${d.deliveries_duplicate} duplicate skipped.`,
			);
			refresh();
		},
		onError: (e) => setDigestFeedback(message(e)),
	});

	if (destinations.isLoading || rules.isLoading) return <PageLoading />;
	const destinationRows = destinations.data?.destinations ?? [];
	const ruleRows = rules.data?.rules ?? [];
	const deliveryRows = deliveries.data?.deliveries ?? [];
	const failedDeliveries = deliveryRows.filter((d) => d.status === "failed").length;
	const nameOf = (id: string) => destinationRows.find((d) => d.id === id)?.name ?? id.slice(0, 8);
	const projectRows = projects.data?.projects ?? [];
	const projectNameOf = (id: string | null) =>
		id ? (projectRows.find((p) => p.id === id)?.repo_full_name ?? id.slice(0, 8)) : "all projects";

	const submitDestination = (event: FormEvent) => {
		event.preventDefault();
		create.mutate();
	};
	const submitRule = (event: FormEvent) => {
		event.preventDefault();
		createRule.mutate();
	};

	return (
		<>
			<PageHeader
				title="Notifications"
				desc="Signed JSON, Slack, email, PagerDuty, Discord, Teams, Linear, and Jira alert destinations and delivery rules."
			/>
			<Stats label="Notification summary">
				<Stat label="Destinations" value={destinationRows.length} />
				<Stat label="Rules" value={ruleRows.length} />
				<Stat label="Recent deliveries" value={deliveryRows.length} />
				<Stat
					label="Failed deliveries"
					value={failedDeliveries}
					tone={failedDeliveries > 0 ? "err" : undefined}
				/>
			</Stats>
			{issuedSecret && (
				<Notice tone="warn">
					<div className="stack-sm">
						<div className="secret-row">
							<span>
								Signing secret (shown once, store it now):{" "}
								<code data-testid="signing-secret">{issuedSecret}</code>
							</span>
							<CopyButton value={issuedSecret} label="Copy secret" />
						</div>
						<span>
							Receivers verify <code>X-Hexu-Signature</code>: <code>v1=HMAC-SHA256</code> over the
							timestamp, body digest and body.
						</span>
					</div>
				</Notice>
			)}
			<Card
				title="Destinations"
				sub="HTTPS webhooks (generic, Slack, PagerDuty, Discord, Teams, Linear, Jira) and SMTP/TLS email relays"
			>
				{destinationRows.length === 0 ? (
					<EmptyState
						title="No destinations"
						hint="Add a webhook endpoint to receive terminal scan events."
					/>
				) : (
					<Table<Destination>
						rows={destinationRows}
						rowKey={(d) => d.id}
						testId="destinations-table"
						minWidth={0}
						columns={[
							{
								key: "name",
								label: "Destination",
								primary: true,
								render: (d) => (
									<>
										<span className="cell-main">{d.name}</span>
										<div className="cell-sub">
											{d.url_display} · {d.payload_mode}
											{d.has_signing_secret ? " · signed" : ""}
										</div>
									</>
								),
							},
							{
								key: "enabled",
								label: "State",
								nowrap: true,
								render: (d) => <StatusTag status={d.enabled ? "active" : "disabled"} />,
							},
							{
								key: "actions",
								label: "Actions",
								hideLabel: true,
								align: "right",
								render: (d) =>
									canAdmin && (
										<span className="row-actions">
											<Button
												size="sm"
												disabled={test.isPending || !d.enabled}
												onClick={() => test.mutate(d.id)}
											>
												Send test
											</Button>
											<Button
												size="sm"
												variant="danger"
												onClick={() => {
													if (window.confirm("Delete this webhook destination?")) {
														remove.mutate(d.id);
													}
												}}
											>
												Delete
											</Button>
										</span>
									),
							},
						]}
					/>
				)}
				{canAdmin && (
					<form
						className="pad stack-sm"
						onSubmit={submitDestination}
						data-testid="destination-form"
					>
						<div className="inline-form">
							<Input
								value={name}
								onChange={(e) => setName(e.target.value)}
								placeholder="Name"
								aria-label="Destination name"
								required
								maxLength={80}
							/>
							{mode !== "email" ? (
								<Input
									value={url}
									onChange={(e) => setURL(e.target.value)}
									placeholder={MODE_URL_PLACEHOLDERS[mode] ?? "https://hooks.example.com/…"}
									aria-label="Webhook URL"
									type="url"
									spellCheck={false}
									required
								/>
							) : (
								<Input
									value={smtpHost}
									onChange={(e) => setSmtpHost(e.target.value)}
									placeholder="smtp.example.com"
									aria-label="SMTP host"
									spellCheck={false}
									required
								/>
							)}
							<select
								className="input"
								value={mode}
								onChange={(e) => {
									const next = e.target.value as PayloadMode;
									setMode(PAYLOAD_MODES.includes(next) ? next : "generic");
								}}
								aria-label="Payload mode"
							>
								{PAYLOAD_MODES.map((m) => (
									<option key={m} value={m}>
										{MODE_LABELS[m]}
									</option>
								))}
							</select>
							<Button type="submit" variant="primary" disabled={create.isPending}>
								{create.isPending ? "Adding…" : "Add"}
							</Button>
						</div>
						{mode === "email" && (
							<div className="inline-form">
								<Input
									value={smtpPort}
									onChange={(e) => setSmtpPort(e.target.value)}
									placeholder="587"
									aria-label="SMTP port"
									type="number"
									min={1}
									max={65535}
									required
								/>
								<select
									className="input"
									value={smtpTLS}
									onChange={(e) => {
										const tls =
											e.target.value === "smtps" || e.target.value === "none"
												? e.target.value
												: "starttls";
										setSmtpTLS(tls);
										if (smtpPort === "587" || smtpPort === "465" || smtpPort === "25") {
											setSmtpPort(tls === "smtps" ? "465" : tls === "none" ? "25" : "587");
										}
									}}
									aria-label="TLS mode"
								>
									<option value="starttls">STARTTLS (587)</option>
									<option value="smtps">SMTPS TLS (465)</option>
									<option value="none">Plaintext (local dev only)</option>
								</select>
								<Input
									value={smtpFrom}
									onChange={(e) => setSmtpFrom(e.target.value)}
									placeholder="hexu@example.com"
									aria-label="From email"
									type="email"
									spellCheck={false}
									required
								/>
								<Input
									value={smtpTo}
									onChange={(e) => setSmtpTo(e.target.value)}
									placeholder="sec@example.com, ops@example.com"
									aria-label="To recipients"
									spellCheck={false}
									required
								/>
								<Input
									value={smtpUser}
									onChange={(e) => setSmtpUser(e.target.value)}
									placeholder="SMTP username (optional)"
									aria-label="SMTP username"
									spellCheck={false}
								/>
								<Input
									value={smtpPass}
									onChange={(e) => setSmtpPass(e.target.value)}
									placeholder="SMTP password (optional)"
									aria-label="SMTP password"
									type="password"
									autoComplete="new-password"
								/>
							</div>
						)}
						{create.isError && <Notice tone="err">{message(create.error)}</Notice>}
						{test.isError && <Notice tone="err">{message(test.error)}</Notice>}
					</form>
				)}
			</Card>
			<Card
				title="Rules"
				sub="Which scan, intelligence, SLA, expiry, and digest events reach which destination"
			>
				{ruleRows.length === 0 ? (
					<EmptyState
						title="No rules"
						hint="Without a rule, no scan event is sent. Test deliveries always work."
					/>
				) : (
					<Table<Rule>
						rows={ruleRows}
						rowKey={(r) => r.id}
						testId="rules-table"
						minWidth={0}
						columns={[
							{
								key: "name",
								label: "Rule",
								primary: true,
								render: (r) => (
									<>
										<span className="cell-main">{r.name}</span>
										<div className="cell-sub">
											to {nameOf(r.destination_id)} · {projectNameOf(r.project_id)} ·{" "}
											{r.events.join(", ") || "all events"} · min {r.min_severity}
										</div>
									</>
								),
							},
							{
								key: "enabled",
								label: "State",
								nowrap: true,
								render: (r) => <StatusTag status={r.enabled ? "active" : "disabled"} />,
							},
							{
								key: "actions",
								label: "Actions",
								hideLabel: true,
								align: "right",
								render: (r) =>
									canAdmin && (
										<Button
											size="sm"
											variant="danger"
											onClick={() => {
												if (window.confirm("Delete this notification rule?")) {
													removeRule.mutate(r.id);
												}
											}}
										>
											Delete
										</Button>
									),
							},
						]}
					/>
				)}
				{canAdmin && destinationRows.length > 0 && (
					<form className="pad stack-sm" onSubmit={submitRule} data-testid="rule-form">
						<div className="inline-form">
							<Input
								value={ruleName}
								onChange={(e) => setRuleName(e.target.value)}
								placeholder="Rule name"
								aria-label="Rule name"
								required
								maxLength={80}
							/>
							<select
								className="input"
								value={ruleDestination || destinationRows[0]?.id}
								onChange={(e) => setRuleDestination(e.target.value)}
								aria-label="Rule destination"
							>
								{destinationRows.map((d) => (
									<option key={d.id} value={d.id}>
										{d.name}
									</option>
								))}
							</select>
							<select
								className="input"
								value={ruleProject}
								onChange={(e) => setRuleProject(e.target.value)}
								aria-label="Rule project"
							>
								<option value="">All projects</option>
								{projectRows.map((p) => (
									<option key={p.id} value={p.id}>
										{p.repo_full_name}
									</option>
								))}
							</select>
							<select
								className="input"
								value={ruleEvent}
								onChange={(e) => setRuleEvent(e.target.value)}
								aria-label="Rule event"
							>
								{EVENT_CHOICES.map((c) => (
									<option key={c.value} value={c.value}>
										{c.label}
									</option>
								))}
							</select>
							<select
								className="input"
								value={ruleSeverity}
								onChange={(e) =>
									setRuleSeverity(SEVERITY_CHOICES.find((s) => s === e.target.value) ?? "info")
								}
								aria-label="Minimum severity"
							>
								{SEVERITY_CHOICES.map((s) => (
									<option key={s} value={s}>
										min {s}
									</option>
								))}
							</select>
							<Button type="submit" variant="primary" disabled={createRule.isPending}>
								{createRule.isPending ? "Adding…" : "Add rule"}
							</Button>
						</div>
						{createRule.isError && <Notice tone="err">{message(createRule.error)}</Notice>}
					</form>
				)}
			</Card>
			{canAdmin && (
				<Card
					title="Alerts & digests"
					sub="Evaluate KEV, malicious, SLA, and expiring-acceptance alerts now, or queue today's posture digest. Repeated runs are deduplicated per rule."
				>
					<div className="pad stack-sm">
						<div className="inline-form">
							<Button
								variant="primary"
								disabled={sweep.isPending}
								onClick={() => {
									setSweepFeedback(null);
									sweep.mutate();
								}}
							>
								{sweep.isPending ? "Running sweep…" : "Run alert sweep"}
							</Button>
							<Button
								disabled={digest.isPending}
								onClick={() => {
									setDigestFeedback(null);
									digest.mutate();
								}}
							>
								{digest.isPending ? "Sending digest…" : "Send digest"}
							</Button>
						</div>
						{sweepFeedback && <Notice tone={sweep.isError ? "err" : "ok"}>{sweepFeedback}</Notice>}
						{digestFeedback && (
							<Notice tone={digest.isError ? "err" : "ok"}>{digestFeedback}</Notice>
						)}
					</div>
				</Card>
			)}
			<Card
				title="Recent deliveries"
				sub="Each attempt is recorded; failures keep their HTTP status"
			>
				{deliveryRows.length === 0 ? (
					<EmptyState title="No deliveries yet" hint="Send a test or wait for a scan to finish." />
				) : (
					<Table<Delivery>
						rows={deliveryRows}
						rowKey={(d) => d.id}
						testId="deliveries-table"
						minWidth={0}
						columns={[
							{
								key: "event",
								label: "Event",
								primary: true,
								render: (d) => (
									<>
										<code>{d.event_type}</code>
										<div className="cell-sub">to {nameOf(d.destination_id)}</div>
									</>
								),
							},
							{
								key: "status",
								label: "Status",
								nowrap: true,
								render: (d) => <StatusTag status={d.status} />,
							},
							{
								key: "attempts",
								label: "Attempts",
								nowrap: true,
								render: (d) => (
									<>
										{d.attempts}/{d.max_attempts}
										{d.response_status ? ` · Status ${d.response_status}` : ""}
									</>
								),
							},
							{
								key: "detail",
								label: "Detail",
								render: (d) =>
									d.error ? (
										<span className="errtext wrap">{d.error}</span>
									) : d.next_retry_at ? (
										<span className="muted">
											retry <Time value={d.next_retry_at} />
										</span>
									) : (
										<span className="muted">-</span>
									),
							},
							{
								key: "when",
								label: "Created",
								nowrap: true,
								render: (d) => <Time value={d.created_at} />,
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
