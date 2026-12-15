import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { APIError, api, type ResponseOf } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import {
	Button,
	Card,
	EmptyState,
	Input,
	KV,
	Notice,
	Pager,
	SlideDrawer,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../ui";

type Deliveries = ResponseOf<"/webhook-deliveries", "get">;
type DeliverySummary = Deliveries["deliveries"][number];
type DeliveryDetail = ResponseOf<"/webhook-deliveries/{id}", "get">["delivery"];

const PAGE_SIZE = 25;
const ACTIVE_STATUSES = new Set(["queued", "running", "pending", "processing"]);

export function WebhookInspector() {
	const { user } = useAuth();
	const isAdmin = user?.role === "admin" || user?.role === "owner";
	const qc = useQueryClient();
	const [offset, setOffset] = useState(0);
	const [statusFilter, setStatusFilter] = useState("");
	const [providerFilter, setProviderFilter] = useState("");
	const [appliedProvider, setAppliedProvider] = useState("");
	const [selectedId, setSelectedId] = useState<string | null>(null);
	const [feedback, setFeedback] = useState<{ tone: "ok" | "err"; text: string } | null>(null);

	const params = new URLSearchParams({
		limit: String(PAGE_SIZE),
		offset: String(offset),
	});
	if (statusFilter) params.set("status", statusFilter);
	if (appliedProvider.trim()) params.set("provider", appliedProvider.trim());
	const qs = params.toString();

	const deliveries = useQuery({
		queryKey: ["webhook-deliveries", qs],
		queryFn: () => api.get<Deliveries>(`/webhook-deliveries?${qs}`),
		refetchInterval: (q) => {
			const rows = q.state.data?.deliveries ?? [];
			return rows.some((d) => ACTIVE_STATUSES.has(d.status)) ? 5000 : 30000;
		},
	});
	const detail = useQuery({
		queryKey: ["webhook-delivery", selectedId],
		queryFn: () =>
			api.get<ResponseOf<"/webhook-deliveries/{id}", "get">>(`/webhook-deliveries/${selectedId}`),
		enabled: selectedId !== null,
	});

	const replay = useMutation({
		mutationFn: (id: string) =>
			api.post<ResponseOf<"/webhook-deliveries/{id}/replay", "post">>(
				`/webhook-deliveries/${id}/replay`,
			),
		onSuccess: (_res, id) => {
			setFeedback({ tone: "ok", text: `Replay queued for delivery ${id}.` });
			void qc.invalidateQueries({ queryKey: ["webhook-deliveries"] });
			void qc.invalidateQueries({ queryKey: ["webhook-delivery", id] });
			void qc.invalidateQueries({ queryKey: ["jobs"] });
		},
		onError: (err) => {
			setFeedback({
				tone: "err",
				text: err instanceof APIError ? err.message : "Replay failed.",
			});
		},
	});

	const rows = deliveries.data?.deliveries ?? [];
	const total = deliveries.data?.page.total ?? 0;
	const delivery: DeliveryDetail | undefined = detail.data?.delivery;

	const doReplay = (id: string) => {
		setFeedback(null);
		replay.mutate(id);
	};

	return (
		<Card
			title="Webhook deliveries"
			sub="Verified deliveries; open one to inspect its payload"
			testId="webhook-inspector"
			actions={
				<span className="row-actions">
					<select
						className="input w-36 max-w-full"
						aria-label="Filter deliveries by status"
						value={statusFilter}
						onChange={(e) => {
							setStatusFilter(e.target.value);
							setOffset(0);
						}}
					>
						<option value="">All statuses</option>
						<option value="processed">processed</option>
						<option value="failed">failed</option>
						<option value="ignored">ignored</option>
						<option value="queued">queued</option>
					</select>
					<Input
						value={providerFilter}
						onChange={(e) => setProviderFilter(e.target.value)}
						onKeyDown={(e) => {
							if (e.key === "Enter") {
								setAppliedProvider(providerFilter);
								setOffset(0);
							}
						}}
						placeholder="Provider filter, Enter to apply"
						aria-label="Filter deliveries by provider"
						className="w-52 max-w-full"
						spellCheck={false}
					/>
				</span>
			}
		>
			<div className="pad stack-sm">
				{feedback && <Notice tone={feedback.tone}>{feedback.text}</Notice>}
				{deliveries.isError && (
					<Notice tone="err">
						{deliveries.error instanceof APIError
							? deliveries.error.message
							: "Could not load webhook deliveries."}
					</Notice>
				)}
			</div>
			{!deliveries.isLoading && rows.length === 0 ? (
				<EmptyState
					title="No webhook deliveries"
					hint="Push, repository and installation events appear here once webhooks are delivered."
				/>
			) : (
				<Table<DeliverySummary>
					rows={rows}
					rowKey={(d) => d.id}
					minWidth={820}
					columns={[
						{
							key: "event",
							label: "Event",
							primary: true,
							render: (d) => (
								<>
									<span className="cell-main mono">
										{d.provider} · {d.event}
									</span>
									<div className="cell-sub mono">{d.delivery_id || d.scope_key}</div>
								</>
							),
						},
						{
							key: "signature",
							label: "Signature",
							nowrap: true,
							render: (d) => (
								<Tag tone={d.signature_ok ? "ok" : "err"}>
									{d.signature_ok ? "verified" : "invalid"}
								</Tag>
							),
						},
						{
							key: "status",
							label: "Status",
							nowrap: true,
							render: (d) => <StatusTag status={d.status} />,
						},
						{
							key: "received",
							label: "Received",
							nowrap: true,
							render: (d) => <Time value={d.received_at} />,
						},
						{
							key: "detail",
							label: "Detail",
							render: (d) => d.detail || <span className="muted">—</span>,
						},
						{
							key: "actions",
							label: "Actions",
							hideLabel: true,
							align: "right",
							render: (d) => (
								<span className="row-actions">
									<Button size="sm" onClick={() => setSelectedId(d.id)}>
										Inspect
									</Button>
									{isAdmin && (
										<Button
											size="sm"
											variant="primary"
											disabled={replay.isPending && replay.variables === d.id}
											onClick={() => doReplay(d.id)}
										>
											Replay
										</Button>
									)}
								</span>
							),
						},
					]}
				/>
			)}
			<Pager offset={offset} total={total} page={PAGE_SIZE} onChange={setOffset} />

			<SlideDrawer
				open={selectedId !== null}
				onClose={() => setSelectedId(null)}
				title={delivery ? `${delivery.provider} · ${delivery.event}` : "Webhook delivery"}
				subtitle={selectedId ?? undefined}
				testId="webhook-delivery-drawer"
				actions={
					isAdmin && selectedId ? (
						<Button
							size="sm"
							variant="primary"
							disabled={replay.isPending && replay.variables === selectedId}
							onClick={() => doReplay(selectedId)}
						>
							Replay delivery
						</Button>
					) : undefined
				}
			>
				<div className="stack-sm">
					{feedback && <Notice tone={feedback.tone}>{feedback.text}</Notice>}
					{detail.isLoading && <p className="note">Loading delivery…</p>}
					{detail.isError && (
						<Notice tone="err">
							{detail.error instanceof APIError
								? detail.error.message
								: "Could not load this delivery (admins only)."}
						</Notice>
					)}
					{delivery && (
						<>
							<KV
								rows={[
									["Provider", delivery.provider],
									["Event", <code key="event">{delivery.event}</code>],
									["Delivery ID", <code key="id">{delivery.delivery_id}</code>],
									["Scope key", <code key="scope">{delivery.scope_key}</code>],
									[
										"Signature",
										<Tag key="sig" tone={delivery.signature_ok ? "ok" : "err"}>
											{delivery.signature_ok ? "verified" : "invalid"}
										</Tag>,
									],
									["Status", <StatusTag key="status" status={delivery.status} />],
									["Detail", delivery.detail || "—"],
									["Received", <Time key="received" value={delivery.received_at} />],
									["Processed", <Time key="processed" value={delivery.processed_at} />],
								]}
							/>
							<h3 className="text-[13px] font-medium">Payload</h3>
							<pre className="pre">{JSON.stringify(delivery.payload, null, 2)}</pre>
						</>
					)}
				</div>
			</SlideDrawer>
		</Card>
	);
}
