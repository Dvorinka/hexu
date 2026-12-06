import type { paths } from "./api.gen";

type JSONContent<T> = T extends { content: { "application/json": infer J } } ? J : never;
export type ResponseOf<P extends keyof paths, M extends keyof paths[P]> = JSONContent<
	NonNullable<paths[P][M]> extends { responses: infer R }
		? R extends { 200: infer OK }
			? OK
			: R extends { 201: infer Created }
				? Created
				: R extends { 202: infer Accepted }
					? Accepted
					: never
		: never
>;

export class APIError extends Error {
	status: number;
	code: string;
	constructor(status: number, code: string, message: string) {
		super(message);
		this.status = status;
		this.code = code;
	}
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
	const res = await fetch(`/api/v1${path}`, {
		method,
		credentials: "include",
		headers: body === undefined ? {} : { "content-type": "application/json" },
		body: body === undefined ? undefined : JSON.stringify(body),
	});
	if (res.status === 204) return undefined as T;
	const data: unknown = await res.json().catch(() => ({}));
	if (!res.ok) {
		const err = data as { error?: { code?: string; message?: string } };
		throw new APIError(
			res.status,
			err.error?.code ?? "request_failed",
			err.error?.message ?? res.statusText,
		);
	}
	return data as T;
}

export const api = {
	get: <T>(path: string) => request<T>("GET", path),
	post: <T>(path: string, body?: unknown) => request<T>("POST", path, body),
	postRaw: async <T>(
		path: string,
		rawBody: BodyInit,
		contentType = "application/json",
	): Promise<T> => {
		const res = await fetch(`/api/v1${path}`, {
			method: "POST",
			credentials: "include",
			headers: { "content-type": contentType },
			body: rawBody,
		});
		if (res.status === 204) return undefined as T;
		const data: unknown = await res.json().catch(() => ({}));
		if (!res.ok) {
			const err = data as { error?: { code?: string; message?: string } };
			throw new APIError(
				res.status,
				err.error?.code ?? "request_failed",
				err.error?.message ?? res.statusText,
			);
		}
		return data as T;
	},
	put: <T>(path: string, body?: unknown) => request<T>("PUT", path, body),
	patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, body),
	delete: <T>(path: string) => request<T>("DELETE", path),
};
