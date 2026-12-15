import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";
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
			setResolved((prev) => ({ ...prev, [vars.id]: res }));
			invalidate();
		},
	});

	const submitCreate = (e: FormEvent) => {
		e.preventDefault();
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
		</Card>
	);
}
