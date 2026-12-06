import type { ReactNode } from "react";
import { ButtonLink, Card, Notice, PageHeader, Tag } from "../components/ui";

const COPY: Record<
	"agents",
	{
		title: string;
		phase: string;
		status: string;
		tone: "warn" | "outline";
		body: ReactNode;
		actions?: ReactNode;
	}
> = {
	agents: {
		title: "Agents",
		phase: "Phase 6",
		status: "partial",
		tone: "warn",
		body: (
			<>
				Read-only integration is live today through the authenticated <code>hexu-mcp</code> stdio
				server (20 read-only tools). Write-capable remediation agents inside isolated workspaces
				with task-scoped credentials and approvals remain planned; HEXU stays useful without AI
				providers.
			</>
		),
		actions: (
			<div className="row-actions">
				<ButtonLink to="/settings" size="sm">
					API tokens
				</ButtonLink>
			</div>
		),
	},
};

export function PlannedPage({ kind }: { kind: keyof typeof COPY }) {
	const copy = COPY[kind];
	return (
		<>
			<PageHeader
				title={copy.title}
				meta={
					<Tag tone={copy.tone}>
						{copy.phase} · {copy.status}
					</Tag>
				}
				actions={copy.actions}
			/>
			<Card title="Capability boundary">
				<div className="pad stack-sm">
					<p>{copy.body}</p>
					<Notice tone="warn">
						This state is intentional: no fake rows, dead buttons or synthetic findings are shown.
						Implementation order and interfaces are documented in{" "}
						<code>docs/product/roadmap.md</code>.
					</Notice>
				</div>
			</Card>
		</>
	);
}
