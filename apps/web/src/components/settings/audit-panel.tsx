import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { APIError, api, type ResponseOf } from "../../lib/api";
import { Button, Card, Disclosure, EmptyState, Input, Notice, Pager, Table, Time } from "../ui";

type AuditResponse = ResponseOf<"/audit-events", "get">;
type AuditEvent = AuditResponse["events"][number];

interface Filters {
	q: string;
	action: string;
	subject: string;
}

const PAGE_SIZES = [25, 50, 100];

function download(format: "csv" | "json", filters: Filters): void {
	const params = new URLSearchParams({ format });
	if (filters.q.trim()) params.set("q", filters.q.trim());
	if (filters.action.trim()) params.set("action", filters.action.trim());
	if (filters.subject.trim()) params.set("subject", filters.subject.trim());
	void (async () => {
		const res = await fetch(`/api/v1/audit-events?${params.toString()}`, {
			credentials: "include",
		});
		if (!res.ok) throw new Error(res.statusText);
		const blob = await res.blob();
		const url = URL.createObjectURL(blob);
		const a = document.createElement("a");
		a.href = url;
		a.download = `audit-events.${format}`;
		document.body.appendChild(a);
		a.click();
		a.remove();
		URL.revokeObjectURL(url);
	})().catch(() => undefined);
}

export function AuditPanel() {
	const [draft, setDraft] = useState<Filters>({ q: "", action: "", subject: "" });
	const [filters, setFilters] = useState<Filters>({ q: "", action: "", subject: "" });
	const [offset, setOffset] = useState(0);
	const [pageSize, setPageSize] = useState(25);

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

	return (
		<Card
			title="Audit trail"
			sub="Administrator-visible organization activity"
			testId="audit-panel"
			actions={
				<span className="row-actions">
					<Button size="sm" onClick={() => download("csv", filters)}>
						Export CSV
					</Button>
					<Button size="sm" onClick={() => download("json", filters)}>
						Export JSON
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
						{query.error instanceof APIError ? query.error.message : "Could not load audit events."}
					</Notice>
				)}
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
	);
}
