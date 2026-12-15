import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { APIError, api, type ResponseOf } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import {
	Button,
	Card,
	CheckRow,
	EmptyState,
	Field,
	FormGrid,
	Input,
	KV,
	Notice,
	StatusTag,
	Table,
	Time,
} from "../ui";

type Registries = ResponseOf<"/connections/registries", "get">;
type Registry = Registries["connections"][number];
type ResolveResult = ResponseOf<"/connections/registries/{id}/resolve", "post">;
type ScanResult = ResponseOf<"/connections/registries/{id}/scan", "post">;
type RegistryImages = ResponseOf<"/connections/registries/{id}/images", "get">;
type RegistryImage = RegistryImages["images"][number];
type Projects = ResponseOf<"/projects", "get">;

export function RegistriesPanel() {
	const { user } = useAuth();
	const isAdmin = user?.role === "admin" || user?.role === "owner";
	const qc = useQueryClient();
	const registries = useQuery({
		queryKey: ["registry-connections"],
		queryFn: () => api.get<Registries>("/connections/registries"),
	});

	const [name, setName] = useState("");
	const [registryURL, setRegistryURL] = useState("");
	const [username, setUsername] = useState("");
	const [secret, setSecret] = useState("");
	const [insecureSkipVerify, setInsecureSkipVerify] = useState(false);
	const [resolveText, setResolveText] = useState<Record<string, string>>({});
	const [resolved, setResolved] = useState<Record<string, ResolveResult>>({});
	const [selectedID, setSelectedID] = useState("");
	const [scanProjectID, setScanProjectID] = useState("");
	const [scanEngine, setScanEngine] = useState<"grype" | "trivy" | "syft">("grype");
	const [feedback, setFeedback] = useState("");
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
		enabled: isAdmin,
	});
	const projectList = projects.data?.projects ?? [];
	const images = useQuery({
		queryKey: ["registry-images", selectedID],
		queryFn: () => api.get<RegistryImages>(`/connections/registries/${selectedID}/images`),
		enabled: selectedID !== "",
	});

	const invalidate = () => void qc.invalidateQueries({ queryKey: ["registry-connections"] });
	const create = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/connections/registries", "post">>("/connections/registries", {
				name: name.trim() || undefined,
				registry_url: registryURL.trim(),
				username: username.trim() || undefined,
				secret: secret || undefined,
				insecure_skip_verify: insecureSkipVerify,
			}),
		onSuccess: () => {
			setName("");
			setRegistryURL("");
			setUsername("");
			setSecret("");
			setInsecureSkipVerify(false);
			invalidate();
		},
	});
	const remove = useMutation({
		mutationFn: (id: string) => api.delete(`/connections/registries/${id}`),
		onSuccess: invalidate,
	});
	const resolve = useMutation({
		mutationFn: ({ id, image }: { id: string; image: string }) =>
			api.post<ResolveResult>(`/connections/registries/${id}/resolve`, { image }),
		onSuccess: (res, vars) => {
			setFeedback("");
			setResolved((prev) => ({ ...prev, [vars.id]: res }));
			invalidate();
			void qc.invalidateQueries({ queryKey: ["registry-images", vars.id] });
		},
	});
	const scanImage = useMutation({
		mutationFn: (image: RegistryImage) =>
			api.post<ScanResult>(`/connections/registries/${selectedID}/scan`, {
				repository: image.repository,
				tag: image.tag,
				project_id: scanProjectID,
				engine: scanEngine,
				scan_type: scanEngine === "syft" ? "sbom-analysis" : "container-vulnerabilities",
			}),
		onSuccess: (res) => {
			setFeedback(
				res.scan_request
					? `Digest-pinned scan queued: ${res.repository}@${res.digest}`
					: `Resolved ${res.repository}@${res.digest}`,
			);
			void qc.invalidateQueries({ queryKey: ["registry-images", selectedID] });
			void qc.invalidateQueries({ queryKey: ["scans"] });
		},
		onError: () => setFeedback(""),
	});

	const submitCreate = (e: FormEvent) => {
		e.preventDefault();
		setFeedback("");
		create.mutate();
	};
	const rows = registries.data?.connections ?? [];

	return (
		<Card
			title="OCI registries"
			sub="Container registries for image scanning"
			testId="registries-panel"
		>
			<div className="pad stack-sm">
				{registries.isError && (
					<Notice tone="err">
						{registries.error instanceof APIError
							? registries.error.message
							: "Could not load registries."}
					</Notice>
				)}
				{isAdmin ? (
					<form className="stack-sm" onSubmit={submitCreate}>
						<FormGrid>
							<Field label="Name" hint="Optional; defaults to the registry URL.">
								<Input
									value={name}
									onChange={(e) => setName(e.target.value)}
									placeholder="ghcr.io"
									spellCheck={false}
								/>
							</Field>
							<Field label="Registry URL">
								<Input
									type="url"
									value={registryURL}
									onChange={(e) => setRegistryURL(e.target.value)}
									placeholder="https://ghcr.io"
									required
									spellCheck={false}
								/>
							</Field>
							<Field label="Username" hint="Optional robot / service account user.">
								<Input
									value={username}
									onChange={(e) => setUsername(e.target.value)}
									placeholder="robot-user"
									spellCheck={false}
									autoComplete="off"
								/>
							</Field>
							<Field
								label="Password / token"
								hint="Verified against the registry, then stored encrypted."
							>
								<Input
									type="password"
									value={secret}
									onChange={(e) => setSecret(e.target.value)}
									autoComplete="new-password"
								/>
							</Field>
						</FormGrid>
						<CheckRow
							label="Skip TLS verification"
							hint="Only for registries with a self-signed certificate."
						>
							<input
								type="checkbox"
								checked={insecureSkipVerify}
								onChange={(e) => setInsecureSkipVerify(e.target.checked)}
							/>
						</CheckRow>
						{create.isSuccess && <Notice tone="ok">Registry connected and verified.</Notice>}
						{create.isError && (
							<Notice tone="err">
								{create.error instanceof APIError
									? create.error.message
									: "Registry verification failed."}
							</Notice>
						)}
						<div>
							<Button
								type="submit"
								variant="primary"
								disabled={create.isPending || !registryURL.trim()}
							>
								{create.isPending ? "Verifying…" : "Register registry"}
							</Button>
						</div>
					</form>
				) : (
					<p className="note">Registry registration requires an administrator.</p>
				)}
				{remove.isError && (
					<Notice tone="err">
						{remove.error instanceof APIError ? remove.error.message : "Could not delete registry."}
					</Notice>
				)}
				{resolve.isError && (
					<Notice tone="err">
						{resolve.error instanceof APIError ? resolve.error.message : "Could not resolve image."}
					</Notice>
				)}
				{feedback && <Notice tone="ok">{feedback}</Notice>}
				{scanImage.isError && (
					<Notice tone="err">
						{scanImage.error instanceof APIError
							? scanImage.error.message
							: "Could not queue container scan."}
					</Notice>
				)}
			</div>
			{!registries.isLoading && rows.length === 0 ? (
				<EmptyState
					title="No OCI registries"
					hint="Register a registry to resolve image digests for container scans."
				/>
			) : (
				<Table<Registry>
					rows={rows}
					rowKey={(r) => r.id}
					minWidth={820}
					columns={[
						{
							key: "registry",
							label: "Registry",
							primary: true,
							render: (r) => (
								<>
									<span className="cell-main">{r.name}</span>
									<div className="cell-sub mono">
										{r.registry_url}
										{r.username ? ` · ${r.username}` : ""}
										{r.insecure_skip_verify ? " · insecure" : ""}
									</div>
									{r.last_error && <div className="cell-sub wrap errtext">{r.last_error}</div>}
								</>
							),
						},
						{
							key: "status",
							label: "Status",
							nowrap: true,
							render: (r) => (
								<span className="stack-sm">
									<StatusTag status={r.status} />
									{r.last_checked_at && <Time value={r.last_checked_at} />}
								</span>
							),
						},
						{
							key: "resolve",
							label: "Resolve image",
							render: (r) => {
								const result = resolved[r.id];
								return (
									<span className="stack-sm">
										<span className="row-actions">
											<Input
												value={resolveText[r.id] ?? ""}
												onChange={(e) =>
													setResolveText((prev) => ({ ...prev, [r.id]: e.target.value }))
												}
												placeholder="library/nginx:latest or repo@sha256:…"
												aria-label={`Image reference for ${r.name}`}
												spellCheck={false}
												disabled={!isAdmin}
											/>
											<Button
												size="sm"
												variant="primary"
												disabled={
													!isAdmin ||
													!(resolveText[r.id] ?? "").trim() ||
													(resolve.isPending && resolve.variables?.id === r.id)
												}
												onClick={() =>
													resolve.mutate({ id: r.id, image: (resolveText[r.id] ?? "").trim() })
												}
											>
												Resolve
											</Button>
											<Button
												size="sm"
												variant="ghost"
												onClick={() => {
													setFeedback("");
													setSelectedID((prev) => (prev === r.id ? "" : r.id));
												}}
											>
												{selectedID === r.id ? "Hide images" : "Images"}
											</Button>
											{isAdmin && (
												<Button
													size="sm"
													variant="danger"
													disabled={remove.isPending}
													onClick={() => {
														if (window.confirm(`Delete registry "${r.name}"?`)) {
															remove.mutate(r.id);
														}
													}}
												>
													Delete
												</Button>
											)}
										</span>
										{result && (
											<KV
												rows={
													[
														["Repository", <code key="repo">{result.repository}</code>],
														["Tag", result.tag || "—"],
														["Digest", <code key="digest">{result.digest}</code>],
														["Registry", <code key="url">{result.registry_url}</code>],
														...(result.scan_request
															? [["Scan request", result.scan_request.id] as [string, string]]
															: []),
													] as [ReactNode, ReactNode][]
												}
											/>
										)}
									</span>
								);
							},
						},
					]}
				/>
			)}
			{selectedID !== "" && (
				<div className="pad stack-sm">
					<h3>Resolved images</h3>
					<p className="note">
						Digest-pinned history for the selected registry. Scans always target the immutable
						sha256 digest, never the floating tag.
					</p>
					<FormGrid>
						<Field label="Project for new scans">
							<select
								className="input"
								aria-label="Project for container scan"
								value={scanProjectID}
								onChange={(e) => {
									setFeedback("");
									setScanProjectID(e.target.value);
								}}
								disabled={!isAdmin}
							>
								<option value="">Select a project</option>
								{projectList.map((p) => (
									<option key={p.id} value={p.id}>
										{p.repo_full_name}
									</option>
								))}
							</select>
						</Field>
						<Field label="Engine">
							<select
								className="input"
								aria-label="Container scan engine"
								value={scanEngine}
								onChange={(e) => {
									setFeedback("");
									setScanEngine(e.target.value as "grype" | "trivy" | "syft");
								}}
								disabled={!isAdmin}
							>
								<option value="grype">Grype (vulnerabilities)</option>
								<option value="trivy">Trivy (vulnerabilities)</option>
								<option value="syft">Syft (SBOM)</option>
							</select>
						</Field>
					</FormGrid>
					{images.isLoading && <p className="note">Loading resolved images…</p>}
					{images.isError && (
						<Notice tone="err">
							{images.error instanceof APIError
								? images.error.message
								: "Could not load resolved images."}
						</Notice>
					)}
					{!images.isLoading && (images.data?.images.length ?? 0) === 0 && (
						<EmptyState
							title="No resolved images"
							hint="Resolve an image above to record its immutable digest here."
						/>
					)}
					{(images.data?.images.length ?? 0) > 0 && (
						<Table<RegistryImage>
							rows={images.data?.images ?? []}
							rowKey={(im) => im.id}
							minWidth={760}
							columns={[
								{
									key: "image",
									label: "Repository:tag -> digest",
									primary: true,
									render: (im) => (
										<>
											<span className="cell-main mono">
												{im.repository}
												{im.tag ? `:${im.tag}` : ""}
											</span>
											<div className="cell-sub mono" title={im.digest}>
												{im.digest}
											</div>
										</>
									),
								},
								{
									key: "resolved",
									label: "Resolved",
									nowrap: true,
									render: (im) => <Time value={im.resolved_at} />,
								},
								{
									key: "scan",
									label: "Last scan",
									nowrap: true,
									render: (im) =>
										im.last_scan_request_id ? (
											<span className="stack-sm">
												{im.scan_status ? <StatusTag status={im.scan_status} /> : null}
												<Link className="link mono" to={`/scans/${im.last_scan_request_id}`}>
													{im.last_scan_request_id.slice(0, 8)}
												</Link>
											</span>
										) : (
											<span className="note">never scanned</span>
										),
								},
								{
									key: "action",
									label: "Scan",
									nowrap: true,
									render: (im) => (
										<Button
											size="sm"
											variant="primary"
											disabled={
												!isAdmin ||
												scanProjectID === "" ||
												(scanImage.isPending && scanImage.variables?.id === im.id)
											}
											onClick={() => {
												setFeedback("");
												scanImage.mutate(im);
											}}
										>
											Scan digest
										</Button>
									),
								},
							]}
						/>
					)}
				</div>
			)}
		</Card>
	);
}
