import type { ReactNode } from "react";
import { ButtonLink, Card, Notice, PageHeader, Tag } from "../components/ui";

const COPY: Record<
	"updates" | "sbom" | "agents",
	{
		title: string;
		phase: string;
		status: string;
		tone: "warn" | "outline";
		body: ReactNode;
		actions?: ReactNode;
	}
> = {
	sbom: {
		title: "SBOM",
		phase: "Phase 3",
		status: "partial",
		tone: "warn",
		body: (
			<>
				Syft 1.57.2 manifest-evidence CycloneDX 1.7 generation (<code>sbom-analysis</code>) and
				deterministic CycloneDX 1.6 export are implemented against immutable manifest and lockfile
				snapshots. External SBOM upload, SPDX output, portfolio SBOM history and container-image
				scanning remain planned.
			</>
		),
		actions: (
			<div className="row-actions">
				<ButtonLink to="/projects" variant="primary" size="sm">
					Open projects
				</ButtonLink>
				<ButtonLink to="/scans" size="sm">
					Browse scans
				</ButtonLink>
			</div>
		),
	},
	updates: {
		title: "Updates",
		phase: "Phase 5",
		status: "planned",
		tone: "outline",
		body: (
			<>
				Renovate orchestration, grouped security updates, scheduling and approval-gated pull
				requests will run inside isolated workers rather than inside <code>hexu-api</code>.
				Automatic merging stays disabled by default.
			</>
		),
	},
	agents: {
		title: "Agents",
		phase: "Phase 6",
		status: "partial",
		tone: "warn",
		body: (
			<>
				Read-only integration is live today through the authenticated <code>hexu-mcp</code> stdio
				server (15 read-only tools). Write-capable remediation agents inside isolated workspaces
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
