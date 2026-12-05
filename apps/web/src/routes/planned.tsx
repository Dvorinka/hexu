import type { ReactNode } from "react";
import { Card, Notice, PageHeader, Tag } from "../components/ui";

const COPY: Record<string, { title: string; phase: string; body: ReactNode }> = {
	dependencies: {
		title: "Dependencies",
		phase: "Phase 2",
		body: "Cross-repository normalized package inventory, direct/transitive graph edges, blast radius and dependency-diff history. Project detail already shows per-snapshot Package URL rows; portfolio-wide graph views are not implemented yet.",
	},
	intelligence: {
		title: "Intelligence",
		phase: "Phase 4",
		body: "A first-class feed preserving original evidence, source links, confidence and relevance. Research monitoring is designed but ingestion is not yet implemented.",
	},
	updates: {
		title: "Updates",
		phase: "Phase 2",
		body: "Renovate orchestration, grouped security updates, scheduling and policy controls. HEXU will orchestrate Renovate rather than reimplement it.",
	},
	sbom: {
		title: "SBOM",
		phase: "Phase 3",
		body: "Syft CycloneDX generation is implemented for sbom-analysis scans of immutable manifest/lockfile-only repository snapshots, preserving raw CycloneDX and normalized package artifacts. This is manifest-evidence generation, not full-repository or container-image scanning. Import, comparison, SPDX, portfolio history, full-source/image generation, and a dedicated UI start action remain planned.",
	},
	agents: {
		title: "Agents",
		phase: "Phase 5",
		body: "Optional isolated agent execution for investigation and remediation. HEXU remains fully useful without AI providers.",
	},
};

export function PlannedPage({ kind }: { kind: keyof typeof COPY }) {
	const copy = COPY[kind]!;
	return (
		<>
			<PageHeader title={copy.title} meta={<Tag tone="outline">{copy.phase} · planned</Tag>} />
			<Card title="Capability boundary">
				<div className="pad stack-sm">
					<p>{copy.body}</p>
					<Notice tone="warn">
						This state is intentional: no fake rows, dead buttons or synthetic findings are shown.
						Implementation order and interfaces are documented in docs/product/roadmap.md.
					</Notice>
				</div>
			</Card>
		</>
	);
}
