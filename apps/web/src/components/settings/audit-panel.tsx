import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { APIError, api, type ResponseOf } from "../../lib/api";
import {
	Button,
	Card,
	Disclosure,
	EmptyState,
	Field,
	FormGrid,
	Input,
	Notice,
	Pager,
	Table,
	Tag,
	Time,
} from "../ui";

type AuditResponse = ResponseOf<"/audit-events", "get">;
type AuditEvent = AuditResponse["events"][number];
type SiemSinks = ResponseOf<"/siem/sinks", "get">;
type SiemSink = SiemSinks["sinks"][number];
type SiemMode = SiemSink["mode"];

interface Filters {
	q: string;
	action: string;
	subject: string;
}

const PAGE_SIZES = [25, 50, 100];

async function exportAuditEvents(format: "csv" | "json", filters: Filters): Promise<void> {
	const params = new URLSearchParams({ format });
	if (filters.q.trim()) params.set("q", filters.q.trim());
	if (filters.action.trim()) params.set("action", filters.action.trim());
	if (filters.subject.trim()) params.set("subject", filters.subject.trim());
	const res = await fetch(`/api/v1/audit-events?${params.toString()}`, {
		credentials: "include",
	});
	if (!res.ok) {
		throw new Error(res.statusText || `Could not export audit events (${res.status}).`);
	}
	const blob = await res.blob();
	const url = URL.createObjectURL(blob);
	const a = document.createElement("a");
	a.href = url;
	a.download = `audit-events.${format}`;
	document.body.appendChild(a);
	a.click();
	a.remove();
	URL.revokeObjectURL(url);
}

export function AuditPanel() {
	const qc = useQueryClient();
	const [draft, setDraft] = useState<Filters>({ q: "", action: "", subject: "" });
	const [filters, setFilters] = useState<Filters>({ q: "", action: "", subject: "" });
	const [offset, setOffset] = useState(0);
	const [pageSize, setPageSize] = useState(25);
	const [exporting, setExporting] = useState<"csv" | "json" | null>(null);
	const [exportError, setExportError] = useState<string | null>(null);

	const params = new URLSearchParams({
		limit: String(pageSize),
		offset: String(offset),
	});
	if (filters.q.trim()) params.set("q", filters.q.trim());
	if (filters.action.trim()) params.set("action", filters.action.trim());
	if (filters.subject.trim()) params.set("subject", filters.subject.trim());
	const qs = params.toString();

	const query = useQuery({
		queryKey: ["audit-events", qs],
		queryFn: () => api.get<AuditResponse>(`/audit-events?${qs}`),
	});
	const rows = query.data?.events ?? [];
	const total = query.data?.page.total ?? 0;

	const apply = (e: FormEvent) => {
		e.preventDefault();
		setFilters(draft);
		setOffset(0);
	};

	// Wave 8A: SIEM audit streaming sinks
	const siemQuery = useQuery({
		queryKey: ["siem-sinks"],
		queryFn: () => api.get<SiemSinks>("/siem/sinks"),
	});
	const siemRows = siemQuery.data?.sinks ?? [];
	const [siemName, setSiemName] = useState("");
	const [siemMode, setSiemMode] = useState<SiemMode>("webhook");
	const [siemEndpoint, setSiemEndpoint] = useState("");
	const [siemSecret, setSiemSecret] = useState("");
	const [flushMsg, setFlushMsg] = useState<string | null>(null);
	const createSiem = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/siem/sinks", "post">>("/siem/sinks", {
				name: siemName.trim(),
				mode: siemMode,
				endpoint: siemEndpoint.trim(),
				secret: siemSecret || undefined,
				enabled: true,
			}),
		onSuccess: () => {
			setSiemName("");
			setSiemEndpoint("");
			setSiemSecret("");
			setFlushMsg(null);
			void qc.invalidateQueries({ queryKey: ["siem-sinks"] });
		},
	});
	const removeSiem = useMutation({
		mutationFn: (id: string) => api.delete(`/siem/sinks/${id}`),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["siem-sinks"] }),
	});
	const flushSiem = useMutation({
		mutationFn: (id: string) =>
			api.post<ResponseOf<"/siem/sinks/{id}/flush", "post">>(`/siem/sinks/${id}/flush`, {}),
		onSuccess: (data) => {
			setFlushMsg(`Delivered ${data.delivered} event(s).`);
			void qc.invalidateQueries({ queryKey: ["siem-sinks"] });
		},
		onError: (err) => {
			setFlushMsg(err instanceof APIError ? err.message : "Flush failed; cursor was not advanced.");
		},
	});
	const submitSiem = (e: FormEvent) => {
		e.preventDefault();
		createSiem.mutate();
	};

	const runExport = async (format: "csv" | "json") => {
		setExporting(format);
		setExportError(null);
		try {
			await exportAuditEvents(format, filters);
		} catch (err) {
			setExportError(err instanceof Error ? err.message : "Could not export audit events.");
		} finally {
			setExporting(null);
		}
	};

	return (
		<>
			<Card
				title="Audit trail"
				sub="Administrator-visible organization activity"
				testId="audit-panel"
				actions={
					<span className="row-actions">
						<Button size="sm" disabled={exporting !== null} onClick={() => void runExport("csv")}>
							{exporting === "csv" ? "Exporting…" : "Export CSV"}
						</Button>
						<Button size="sm" disabled={exporting !== null} onClick={() => void runExport("json")}>
							{exporting === "json" ? "Exporting…" : "Export JSON"}
						</Button>
					</span>
				}
			>
				<form className="pad stack-sm" onSubmit={apply}>
					<div className="actions-row">
						<Input
							value={draft.q}
							onChange={(e) => setDraft((prev) => ({ ...prev, q: e.target.value }))}
							placeholder="Search actor, action, subject…"
							aria-label="Audit search text"
							className="flex-1 min-w-44"
							spellCheck={false}
						/>
						<Input
							value={draft.action}
							onChange={(e) => setDraft((prev) => ({ ...prev, action: e.target.value }))}
							placeholder="Action filter (e.g. connection.)"
							aria-label="Audit action filter"
							className="w-52 max-w-full"
							spellCheck={false}
						/>
						<Input
							value={draft.subject}
							onChange={(e) => setDraft((prev) => ({ ...prev, subject: e.target.value }))}
							placeholder="Subject filter"
							aria-label="Audit subject filter"
							className="w-48 max-w-full"
							spellCheck={false}
						/>
						<Button type="submit" variant="primary">
							Apply filters
						</Button>
					</div>
					{query.isError && (
						<Notice tone="err">
							{query.error instanceof APIError
								? query.error.message
								: "Could not load audit events."}
						</Notice>
					)}
					{exportError && <Notice tone="err">{exportError}</Notice>}
				</form>
				{!query.isLoading && rows.length === 0 ? (
					<EmptyState title="No audit events" hint="No events match the active filters." />
				) : (
					<Table<AuditEvent>
						rows={rows}
						rowKey={(e) => e.id}
						minWidth={820}
						columns={[
							{
								key: "actor",
								label: "Actor",
								primary: true,
								render: (e) => (
									<>
										<span className="cell-main">{e.actor_name || "System"}</span>
										<div className="cell-sub mono">{e.actor_email || "—"}</div>
									</>
								),
							},
							{
								key: "action",
								label: "Action",
								render: (e) => <code className="mono">{e.action}</code>,
							},
							{
								key: "subject",
								label: "Subject",
								render: (e) => <span className="cell-sub mono wrap">{e.subject}</span>,
							},
							{
								key: "when",
								label: "When",
								nowrap: true,
								render: (e) => <Time value={e.created_at} />,
							},
							{
								key: "metadata",
								label: "Metadata",
								render: (e) => (
									<Disclosure title="Metadata">
										<pre className="pre">{JSON.stringify(e.metadata, null, 2)}</pre>
									</Disclosure>
								),
							},
						]}
					/>
				)}
				<Pager
					offset={offset}
					total={total}
					page={pageSize}
					onChange={setOffset}
					pageSizeOptions={PAGE_SIZES}
					onPageSizeChange={(size) => {
						setPageSize(size);
						setOffset(0);
					}}
				/>
			</Card>
			<Card
				title="SIEM audit streaming"
				sub="Stream audit events to a webhook, syslog TLS collector, or OTLP logs endpoint"
				testId="siem-panel"
			>
				<form className="pad stack-sm" onSubmit={submitSiem}>
					<FormGrid>
						<Field label="Sink name">
							<Input
								value={siemName}
								onChange={(e) => setSiemName(e.target.value)}
								placeholder="Splunk HEC"
								required
							/>
						</Field>
						<Field label="Mode">
							<select
								className="input"
								value={siemMode}
								onChange={(e) => setSiemMode(e.target.value as SiemMode)}
							>
								<option value="webhook">webhook</option>
								<option value="syslog_tls">syslog_tls</option>
								<option value="otlp_logs">otlp_logs</option>
							</select>
						</Field>
						<Field
							label="Endpoint"
							hint={
								siemMode === "syslog_tls"
									? "host:port or tls://host:port of the syslog collector."
									: "HTTPS URL of the receiving endpoint."
							}
						>
							<Input
								value={siemEndpoint}
								onChange={(e) => setSiemEndpoint(e.target.value)}
								placeholder={
									siemMode === "syslog_tls"
										? "syslog.example.com:6514"
										: "https://siem.example.com/hook"
								}
								required
								spellCheck={false}
							/>
						</Field>
						<Field
							label="Secret (optional)"
							hint="HMAC/bearer secret; stored encrypted, never returned."
						>
							<Input
								type="password"
								value={siemSecret}
								onChange={(e) => setSiemSecret(e.target.value)}
								autoComplete="new-password"
								spellCheck={false}
							/>
						</Field>
					</FormGrid>
					{createSiem.isSuccess && <Notice tone="ok">SIEM sink created.</Notice>}
					{createSiem.isError && (
						<Notice tone="err">
							{createSiem.error instanceof APIError
								? createSiem.error.message
								: "Could not create SIEM sink."}
						</Notice>
					)}
					<div>
						<Button type="submit" variant="primary" disabled={createSiem.isPending}>
							{createSiem.isPending ? "Creating…" : "Add sink"}
						</Button>
					</div>
				</form>
				<div className="pad">
					{flushMsg && <Notice tone={flushSiem.isError ? "err" : "ok"}>{flushMsg}</Notice>}
					{siemQuery.isError && (
						<Notice tone="err">
							{siemQuery.error instanceof APIError
								? siemQuery.error.message
								: "Could not load SIEM sinks."}
						</Notice>
					)}
					{removeSiem.isError && (
						<Notice tone="err">
							{removeSiem.error instanceof APIError
								? removeSiem.error.message
								: "Could not delete SIEM sink."}
						</Notice>
					)}
				</div>
				{!siemQuery.isLoading && siemRows.length === 0 ? (
					<EmptyState title="No SIEM sinks" hint="Add a sink above to stream audit events." />
				) : (
					<Table<SiemSink>
						rows={siemRows}
						rowKey={(s) => s.id}
						minWidth={820}
						columns={[
							{
								key: "sink",
								label: "Sink",
								primary: true,
								render: (s) => (
									<>
										<span className="cell-main">{s.name}</span>
										<div className="cell-sub mono">{s.endpoint}</div>
									</>
								),
							},
							{
								key: "mode",
								label: "Mode",
								render: (s) => (
									<Tag tone={s.enabled ? "ok" : "outline"}>
										{s.mode}
										{s.enabled ? "" : " · disabled"}
										{s.has_secret ? " · secret set" : ""}
									</Tag>
								),
							},
							{
								key: "delivered",
								label: "Delivered",
								nowrap: true,
								render: (s) => <span className="mono">{s.delivered_count}</span>,
							},
							{
								key: "last",
								label: "Last delivered",
								nowrap: true,
								render: (s) => <Time value={s.last_delivered_at} />,
							},
							{
								key: "error",
								label: "Last error",
								render: (s) => <span className="cell-sub mono wrap">{s.last_error || "—"}</span>,
							},
							{
								key: "actions",
								label: "Actions",
								hideLabel: true,
								align: "right",
								render: (s) => (
									<span className="row-actions">
										<Button
											size="sm"
											disabled={flushSiem.isPending}
											onClick={() => {
												setFlushMsg(null);
												flushSiem.mutate(s.id);
											}}
										>
											{flushSiem.isPending && flushSiem.variables === s.id
												? "Flushing…"
												: "Flush now"}
										</Button>
										<Button
											size="sm"
											variant="danger"
											disabled={removeSiem.isPending}
											onClick={() => {
												if (window.confirm(`Delete SIEM sink "${s.name}"?`))
													removeSiem.mutate(s.id);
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
			</Card>
		</>
	);
}
