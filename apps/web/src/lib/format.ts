export function shortSHA(value: string | undefined | null, n = 12) {
	return value ? value.slice(0, n) : "unknown";
}

/** Short label for an immutable scan target. Only snapshot targets name a
 * commit; archive and SBOM targets are content digests, so they say so. */
export function targetRef(target: { kind?: unknown; reference?: unknown }, n = 10) {
	const ref = typeof target.reference === "string" ? target.reference : "";
	switch (target.kind) {
		case "filesystem-archive":
			return `archive ${shortSHA(ref, n)}`;
		case "sbom-artifact":
			return `sbom ${shortSHA(ref, n)}`;
		case "container-image":
			return `image ${shortSHA(ref.replace(/^sha256:/, ""), n)}`;
		default:
			return shortSHA(ref, n);
	}
}

export function fileSize(bytes: number | null | undefined) {
	if (bytes === null || bytes === undefined) return "unknown";
	if (bytes < 1024) return `${bytes} B`;
	if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
	return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

/** Severity strings are stored exactly as the scanner reported them. */
export function severityClass(severity: string) {
	const s = severity.toUpperCase();
	if (s.startsWith("CRITICAL")) return "sev-critical";
	if (s.startsWith("HIGH")) return "sev-high";
	if (s.startsWith("MODERATE") || s.startsWith("MEDIUM")) return "sev-mid";
	if (s.startsWith("LOW")) return "sev-low";
	return "sev-unknown";
}

const GO_PSEUDO_VER_RE = /^(v?\d+\.\d+\.\d+)-0\.\d{14}-([0-9a-f]{7,})$/i;

/** Compact long versions (e.g. Go pseudo-versions) for dense tables while preserving title tooltips. */
export function compactVersion(value: string | undefined | null, max = 18): string {
	const v = (value ?? "").trim();
	if (!v || v.length <= max) return v;
	const m = GO_PSEUDO_VER_RE.exec(v);
	if (m?.[1] && m[2]) {
		return `${m[1]}-…${m[2].slice(-6)}`;
	}
	return `${v.slice(0, Math.max(1, max - 1))}…`;
}

/** Human-friendly label for scan_type identifiers. */
export function scanTypeLabel(scanType: string): string {
	switch (scanType) {
		case "dependency-vulnerabilities":
			return "Dependencies";
		case "sbom-analysis":
			return "SBOM";
		case "secret-detection":
			return "Secrets";
		case "misconfiguration-detection":
			return "Misconfig";
		default:
			return scanType;
	}
}
