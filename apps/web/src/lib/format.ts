export function shortSHA(value: string | undefined | null, n = 12) {
	return value ? value.slice(0, n) : "unknown";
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
