import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { APIError, api, type ResponseOf } from "../../lib/api";
import { Button, Card, EmptyState, Notice, Table, Tag, Time } from "../ui";

type Sessions = ResponseOf<"/auth/sessions", "get">;
type Session = Sessions["sessions"][number];

export function SessionsPanel() {
	const qc = useQueryClient();
	const sessions = useQuery({
		queryKey: ["auth-sessions"],
		queryFn: () => api.get<Sessions>("/auth/sessions"),
	});
	const revokeOne = useMutation({
		mutationFn: (id: string) => api.delete(`/auth/sessions/${id}`),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["auth-sessions"] }),
	});
	const revokeOthers = useMutation({
		mutationFn: () => api.delete("/auth/sessions"),
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["auth-sessions"] }),
	});
	const rows = sessions.data?.sessions ?? [];
	const error = revokeOne.error ?? revokeOthers.error;

	return (
		<Card
			title="Active sessions"
			sub="Signed-in browsers for your account"
			testId="sessions-panel"
			actions={
				<Button
					size="sm"
					variant="danger"
					disabled={revokeOthers.isPending || rows.filter((s) => !s.current).length === 0}
					onClick={() => {
						if (window.confirm("Revoke every other session? Other browsers will be signed out.")) {
							revokeOthers.mutate();
						}
					}}
				>
					{revokeOthers.isPending ? "Revoking…" : "Revoke all other sessions"}
				</Button>
			}
		>
			<div className="pad stack-sm">
				{sessions.isError && (
					<Notice tone="err">
						{sessions.error instanceof APIError
							? sessions.error.message
							: "Could not load sessions."}
					</Notice>
				)}
				{revokeOthers.isSuccess && <Notice tone="ok">All other sessions revoked.</Notice>}
				{error && (
					<Notice tone="err">
						{error instanceof APIError ? error.message : "Session revocation failed."}
					</Notice>
				)}
			</div>
			{!sessions.isLoading && rows.length === 0 ? (
				<EmptyState title="No active sessions" hint="The current session list is empty." />
			) : (
				<Table<Session>
					rows={rows}
					rowKey={(s) => s.id}
					minWidth={760}
					columns={[
						{
							key: "agent",
							label: "Session",
							primary: true,
							render: (s) => (
								<>
									<span className="cell-main">
										{s.user_agent || "Unknown browser"}{" "}
										{s.current && <Tag tone="live">current</Tag>}
									</span>
									<div className="cell-sub mono">{s.ip_address || "—"}</div>
								</>
							),
						},
						{
							key: "created",
							label: "Signed in",
							nowrap: true,
							render: (s) => <Time value={s.created_at} />,
						},
						{
							key: "seen",
							label: "Last seen",
							nowrap: true,
							render: (s) => <Time value={s.last_seen_at} />,
						},
						{
							key: "expires",
							label: "Expires",
							nowrap: true,
							render: (s) => <Time value={s.expires_at} />,
						},
						{
							key: "actions",
							label: "Actions",
							hideLabel: true,
							align: "right",
							render: (s) =>
								s.current ? (
									<span className="muted">current</span>
								) : (
									<Button
										size="sm"
										variant="danger"
										disabled={revokeOne.isPending}
										onClick={() => {
											if (window.confirm("Revoke this session?")) revokeOne.mutate(s.id);
										}}
									>
										Revoke
									</Button>
								),
						},
					]}
				/>
			)}
		</Card>
	);
}
