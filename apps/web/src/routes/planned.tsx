import type { ReactNode } from "react";
import { PageHeader, Panel } from "../components/ui";

const COPY: Record<string, { title: string; phase: string; body: ReactNode }> = {
	dependencies: { title: "Dependencies", phase: "Phase 2", body: "Cross-repository normalized package inventory, direct/transitive graph edges, blast radius and dependency-diff history. Project detail already shows per-snapshot Package URL rows; portfolio-wide graph views are not implemented yet." },
	vulnerabilities: { title: "Vulnerabilities", phase: "Phase 3", body: "Scanner-orchestrated findings from OSV-Scanner, Grype, Trivy and advisory correlation. This page will never mix AI interpretation with verified scanner evidence." },
	intelligence: { title: "Intelligence", phase: "Phase 4", body: "A first-class feed preserving original evidence, source links, confidence and relevance. Research monitoring is designed but ingestion is not yet implemented." },
	updates: { title: "Updates", phase: "Phase 2", body: "Renovate orchestration, grouped security updates, scheduling and policy controls. TORQ will orchestrate Renovate rather than reimplement it." },
	sbom: { title: "SBOM", phase: "Phase 3", body: "CycloneDX and SPDX generation, import, comparison, export and history through Syft and compatible engines." },
	agents: { title: "Agents", phase: "Phase 5", body: "Optional isolated agent execution for investigation and remediation. TORQ remains fully useful without AI providers." },
};

export function PlannedPage({ kind }: { kind: keyof typeof COPY }) {
	const copy = COPY[kind]!;
	return (
		<div className="stack">
			<PageHeader title={copy.title} sub={<span><span className="chip">{copy.phase} · planned</span></span>} />
			<Panel title="Capability boundary">
				<div className="pad"><p>{copy.body}</p><p className="muted">This state is intentional: no fake rows, dead buttons or synthetic findings are shown. Implementation order and interfaces are documented in docs/product/roadmap.md.</p></div>
			</Panel>
		</div>
	);
}
