import type { ResponseOf } from "./api";

export type PortfolioFindingsResponse = ResponseOf<"/findings", "get">;
export type PortfolioFinding = PortfolioFindingsResponse["findings"][number];

export type PackageFindingGroup = {
	key: string;
	projectId: string;
	projectName: string;
	ecosystem: string;
	packageName: string;
	packageVersion: string;
	packagePurl: string;
	sourcePath: string;
	vulnerabilityIds: string[];
	fixedVersions: string[];
	suggestedVersion: string;
	maxSeverity: string;
	maxRank: number;
	kevExploited: boolean;
	maxEpss: number | null;
	unassessedCount: number;
	openPrNumber: number;
	openPrUrl: string;
	openIssueNumber: number;
	openIssueUrl: string;
	findings: PortfolioFinding[];
};

const SEV_RANK: Record<string, number> = {
	CRITICAL: 4,
	HIGH: 3,
	MEDIUM: 2,
	MODERATE: 2,
	LOW: 1,
};

export function severityRank(value?: string | null): number {
	if (!value) return 0;
	return SEV_RANK[value.trim().toUpperCase()] ?? 0;
}

type ParsedVer = { major: number; minor: number; patch: number; pre: string };

function parseSemverLoose(raw: string): ParsedVer | null {
	const cleaned = raw.trim().replace(/^v/i, "").split("+")[0];
	if (!cleaned) return null;
	const dashIdx = cleaned.indexOf("-");
	const core = dashIdx >= 0 ? cleaned.slice(0, dashIdx) : cleaned;
	const pre = dashIdx >= 0 ? cleaned.slice(dashIdx + 1) : "";
	const parts = core.split(".");
	if (parts.length === 0 || parts.length > 3) return null;
	const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : NaN));
	if (nums.some((n) => Number.isNaN(n))) return null;
	return {
		major: nums[0] ?? 0,
		minor: nums[1] ?? 0,
		patch: nums[2] ?? 0,
		pre,
	};
}

function cmpSemverLoose(a: ParsedVer, b: ParsedVer): number {
	if (a.major !== b.major) return a.major - b.major;
	if (a.minor !== b.minor) return a.minor - b.minor;
	if (a.patch !== b.patch) return a.patch - b.patch;
	if (!a.pre && b.pre) return 1;
	if (a.pre && !b.pre) return -1;
	return a.pre.localeCompare(b.pre);
}

/** Pick the safest non-downgrading fixed version, preferring same-major bumps over breaking jumps. */
export function selectSafeFixedVersion(current: string, candidates: string[]): string {
	const uniq = Array.from(new Set(candidates.map((v) => v.trim()).filter(Boolean)));
	if (uniq.length === 0) return "";
	const curParsed = parseSemverLoose(current);
	const parsed = uniq
		.map((raw) => ({ raw, parsed: parseSemverLoose(raw) }))
		.filter((item): item is { raw: string; parsed: ParsedVer } => item.parsed !== null);
	if (curParsed && parsed.length > 0) {
		const upgrades = parsed.filter((item) => cmpSemverLoose(item.parsed, curParsed) > 0);
		if (upgrades.length === 0) return "";
		const sameMajor = upgrades.filter((item) => item.parsed.major === curParsed.major);
		const pool = sameMajor.length > 0 ? sameMajor : upgrades;
		pool.sort((a, b) => cmpSemverLoose(a.parsed, b.parsed));
		return pool[0]?.raw ?? "";
	}
	return uniq.find((v) => v !== current.trim()) ?? uniq[0] ?? "";
}

export function groupPortfolioFindings(findings: PortfolioFinding[]): PackageFindingGroup[] {
	const map = new Map<string, PackageFindingGroup>();
	for (const f of findings) {
		const key = `${f.project_id}\0${f.ecosystem.toLowerCase()}\0${f.package_name}\0${f.package_version}\0${f.source_path}`;
		const rank = severityRank(f.severity);
		let g = map.get(key);
		if (!g) {
			g = {
				key,
				projectId: f.project_id,
				projectName: f.project_name,
				ecosystem: f.ecosystem,
				packageName: f.package_name,
				packageVersion: f.package_version,
				packagePurl: f.package_purl,
				sourcePath: f.source_path,
				vulnerabilityIds: [],
				fixedVersions: [],
				suggestedVersion: "",
				maxSeverity: f.severity || "UNKNOWN",
				maxRank: rank,
				kevExploited: f.kev_exploited,
				maxEpss: f.max_epss ?? null,
				unassessedCount: 0,
				openPrNumber: f.open_pr_number,
				openPrUrl: f.open_pr_url,
				openIssueNumber: f.open_issue_number,
				openIssueUrl: f.open_issue_url,
				findings: [],
			};
			map.set(key, g);
		}
		g.findings.push(f);
		if (f.vulnerability_id && !g.vulnerabilityIds.includes(f.vulnerability_id)) {
			g.vulnerabilityIds.push(f.vulnerability_id);
		}
		for (const fv of f.fixed_versions) {
			if (fv && !g.fixedVersions.includes(fv)) {
				g.fixedVersions.push(fv);
			}
		}
		if (rank > g.maxRank) {
			g.maxRank = rank;
			g.maxSeverity = f.severity || g.maxSeverity;
		}
		if (f.kev_exploited) g.kevExploited = true;
		if (f.max_epss !== null && f.max_epss !== undefined) {
			g.maxEpss = g.maxEpss === null ? f.max_epss : Math.max(g.maxEpss, f.max_epss);
		}
		if (!f.assessment_state) {
			g.unassessedCount++;
		}
		if (f.open_pr_number > 0 && !g.openPrUrl) {
			g.openPrNumber = f.open_pr_number;
			g.openPrUrl = f.open_pr_url;
		}
		if (f.open_issue_number > 0 && !g.openIssueUrl) {
			g.openIssueNumber = f.open_issue_number;
			g.openIssueUrl = f.open_issue_url;
		}
	}

	const groups = Array.from(map.values());
	for (const g of groups) {
		g.suggestedVersion = selectSafeFixedVersion(g.packageVersion, g.fixedVersions);
	}
	groups.sort((a, b) => {
		if (a.kevExploited !== b.kevExploited) return a.kevExploited ? -1 : 1;
		if (a.maxRank !== b.maxRank) return b.maxRank - a.maxRank;
		const epssA = a.maxEpss ?? -1;
		const epssB = b.maxEpss ?? -1;
		if (epssA !== epssB) return epssB - epssA;
		if (a.findings.length !== b.findings.length) return b.findings.length - a.findings.length;
		const projCmp = a.projectName.localeCompare(b.projectName);
		if (projCmp !== 0) return projCmp;
		return a.packageName.localeCompare(b.packageName);
	});
	return groups;
}
