import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import { APIError, api, type ResponseOf } from "../../lib/api";
import { Button, Card, CheckRow, Field, FormGrid, Input, KV, Notice, Time } from "../ui";

type PolicyResponse = ResponseOf<"/org/policy", "get">;
type Policy = PolicyResponse["policy"];
type Severity = "critical" | "high" | "medium" | "low";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

function parseLicenses(text: string): string[] {
	return text.split(/[\s,]+/).filter(Boolean);
}

export function PolicyPanel() {
	const qc = useQueryClient();
	const query = useQuery({
		queryKey: ["org-policy"],
		queryFn: () => api.get<PolicyResponse>("/org/policy"),
	});
	const policy: Policy | undefined = query.data?.policy;

	const [allowed, setAllowed] = useState("");
	const [denied, setDenied] = useState("");
	const [warnUnknown, setWarnUnknown] = useState(false);
	const [blockMalicious, setBlockMalicious] = useState(false);
	const [warnUnpinned, setWarnUnpinned] = useState(false);
	const [warnFloating, setWarnFloating] = useState(false);
	const [failOn, setFailOn] = useState<Policy["fail_on_severity"]>("");
	const [sla, setSla] = useState<Record<Severity, string>>({
		critical: "",
		high: "",
		medium: "",
		low: "",
	});

	useEffect(() => {
		if (!policy) return;
		setAllowed(policy.allowed_licenses.join(", "));
		setDenied(policy.denied_licenses.join(", "));
		setWarnUnknown(policy.warn_unknown_licenses);
		setBlockMalicious(policy.block_malicious);
		setWarnUnpinned(policy.warn_unpinned_actions);
		setWarnFloating(policy.warn_floating_images);
		setFailOn(policy.fail_on_severity);
		setSla({
			critical: String(policy.sla_days.critical ?? ""),
			high: String(policy.sla_days.high ?? ""),
			medium: String(policy.sla_days.medium ?? ""),
			low: String(policy.sla_days.low ?? ""),
		});
	}, [policy]);

	const save = useMutation({
		mutationFn: () => {
			const slaDays: Record<string, number> = {};
			for (const sev of SEVERITIES) {
				const n = Number.parseInt(sla[sev], 10);
				if (Number.isFinite(n) && n >= 0) slaDays[sev] = n;
			}
			return api.put<PolicyResponse>("/org/policy", {
				allowed_licenses: parseLicenses(allowed),
				denied_licenses: parseLicenses(denied),
				warn_unknown_licenses: warnUnknown,
				block_malicious: blockMalicious,
				warn_unpinned_actions: warnUnpinned,
				warn_floating_images: warnFloating,
				fail_on_severity: failOn,
				sla_days: slaDays,
			});
		},
		onSuccess: () => void qc.invalidateQueries({ queryKey: ["org-policy"] }),
	});

	const submit = (e: FormEvent) => {
		e.preventDefault();
		save.mutate();
	};

	return (
		<Card title="Organization policy" sub="License, severity, and SLA gates" testId="policy-panel">
			<form className="pad stack-sm" onSubmit={submit}>
				{query.isError && (
					<Notice tone="err">
						{query.error instanceof APIError ? query.error.message : "Could not load policy."}
					</Notice>
				)}
				{policy && (
					<KV
						rows={[
							["Revision", String(policy.revision)],
							["Updated", <Time key="updated" value={policy.updated_at} />],
						]}
					/>
				)}
				<FormGrid>
					<Field
						label="Allowed licenses (SPDX IDs)"
						hint="Comma or newline separated. Empty allows any license not denied."
					>
						<textarea
							className="input"
							rows={3}
							value={allowed}
							onChange={(e) => setAllowed(e.target.value)}
							placeholder="MIT, Apache-2.0"
							spellCheck={false}
						/>
					</Field>
					<Field label="Denied licenses (SPDX IDs)" hint="Comma or newline separated.">
						<textarea
							className="input"
							rows={3}
							value={denied}
							onChange={(e) => setDenied(e.target.value)}
							placeholder="GPL-3.0-only"
							spellCheck={false}
						/>
					</Field>
				</FormGrid>
				<div className="grid-2">
					<CheckRow label="Warn on unknown licenses" hint="Flag packages with no declared license.">
						<input
							type="checkbox"
							checked={warnUnknown}
							onChange={(e) => setWarnUnknown(e.target.checked)}
						/>
					</CheckRow>
					<CheckRow
						label="Block malicious packages"
						hint="Fail when a known-malicious package is present."
					>
						<input
							type="checkbox"
							checked={blockMalicious}
							onChange={(e) => setBlockMalicious(e.target.checked)}
						/>
					</CheckRow>
					<CheckRow
						label="Warn on unpinned Actions"
						hint="Flag workflow uses: without a full commit SHA."
					>
						<input
							type="checkbox"
							checked={warnUnpinned}
							onChange={(e) => setWarnUnpinned(e.target.checked)}
						/>
					</CheckRow>
					<CheckRow
						label="Warn on floating images"
						hint="Flag container images without an immutable digest."
					>
						<input
							type="checkbox"
							checked={warnFloating}
							onChange={(e) => setWarnFloating(e.target.checked)}
						/>
					</CheckRow>
				</div>
				<FormGrid>
					<Field label="Fail on severity">
						<select
							className="input"
							value={failOn}
							onChange={(e) => setFailOn(e.target.value as Policy["fail_on_severity"])}
						>
							<option value="">Never fail on severity</option>
							<option value="critical">critical and above</option>
							<option value="high">high and above</option>
							<option value="medium">medium and above</option>
							<option value="low">low and above</option>
						</select>
					</Field>
				</FormGrid>
				<FormGrid>
					{SEVERITIES.map((sev) => (
						<Field key={sev} label={`${sev} SLA (days)`} hint="Blank leaves the severity unset.">
							<Input
								type="number"
								min={0}
								inputMode="numeric"
								value={sla[sev]}
								onChange={(e) => setSla((prev) => ({ ...prev, [sev]: e.target.value }))}
								placeholder="—"
							/>
						</Field>
					))}
				</FormGrid>
				{save.isSuccess && (
					<Notice tone="ok">Policy saved (revision {save.data.policy.revision}).</Notice>
				)}
				{save.isError && (
					<Notice tone="err">
						{save.error instanceof APIError ? save.error.message : "Could not save policy."}
					</Notice>
				)}
				<div>
					<Button type="submit" variant="primary" disabled={save.isPending || !policy}>
						{save.isPending ? "Saving…" : "Save policy"}
					</Button>
				</div>
			</form>
		</Card>
	);
}
