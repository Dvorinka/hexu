type SentryEvent = {
	message: string;
	url?: string;
	stack?: string;
};

const secretPattern =
	/(authorization|cookie|x-api-key|api[-_ ]?key|secret|password|token|bearer)\s*[:=]\s*[^\s,;]+/gi;
const bearerPattern = /bearer\s+[A-Za-z0-9._+/=-]+/gi;
const hexuTokenPattern = /hexu_[A-Za-z0-9._-]+/g;

export function scrubSentryText(value: string): string {
	return value
		.replace(bearerPattern, "Bearer [redacted]")
		.replace(secretPattern, "$1=[redacted]")
		.replace(hexuTokenPattern, "[redacted]")
		.slice(0, 2000);
}

function parseDsn(dsn: string): { envelopeUrl: string; publicKey: string } | null {
	try {
		const url = new URL(dsn);
		if ((url.protocol !== "https:" && url.protocol !== "http:") || !url.username) return null;
		const parts = url.pathname.split("/").filter(Boolean);
		const projectId = parts[parts.length - 1];
		if (!projectId) return null;
		url.username = "";
		url.password = "";
		url.pathname = `${url.pathname.replace(/\/$/, "")}/envelope/`;
		// Standard Sentry envelope endpoint is /api/<project>/envelope/ on the DSN host.
		url.pathname = `/api/${projectId}/envelope/`;
		return { envelopeUrl: url.toString(), publicKey: "" };
	} catch {
		return null;
	}
}

function dsnPublicKey(dsn: string): string {
	try {
		return new URL(dsn).username;
	} catch {
		return "";
	}
}

export function captureSentryEvent(event: SentryEvent): void {
	const dsn = import.meta.env.VITE_SENTRY_DSN as string | undefined;
	if (!dsn) return;
	const parsed = parseDsn(dsn);
	if (!parsed) return;
	const publicKey = dsnPublicKey(dsn);
	const eventId = Array.from(crypto.getRandomValues(new Uint8Array(16)))
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
	const payload = {
		event_id: eventId,
		timestamp: new Date().toISOString(),
		platform: "javascript",
		level: "error",
		message: scrubSentryText(event.message),
		request: { url: scrubSentryText(event.url ?? window.location.href) },
		exception: event.stack
			? {
					values: [
						{ type: "Error", value: scrubSentryText(event.message), stacktrace: { frames: [] } },
					],
				}
			: undefined,
	};
	const header = JSON.stringify({ event_id: eventId, sent_at: new Date().toISOString(), dsn });
	const item = JSON.stringify({
		type: "event",
		length: JSON.stringify(payload).length,
		content_type: "application/json",
	});
	const body = `${header}\n${item}\n${JSON.stringify(payload)}\n`;
	const headers: Record<string, string> = { "Content-Type": "application/x-sentry-envelope" };
	if (publicKey) {
		headers["X-Sentry-Auth"] =
			`Sentry sentry_version=7, sentry_key=${publicKey}, sentry_client=hexu-web/1`;
	}
	void fetch(parsed.envelopeUrl, { method: "POST", body, headers, keepalive: true }).catch(
		() => undefined,
	);
}

export function initSentry(): void {
	const dsn = import.meta.env.VITE_SENTRY_DSN as string | undefined;
	if (!dsn) return;
	window.addEventListener("error", (event) => {
		captureSentryEvent({
			message: event.message || "window error",
			stack: event.error instanceof Error ? event.error.stack : undefined,
		});
	});
	window.addEventListener("unhandledrejection", (event) => {
		const reason = event.reason;
		captureSentryEvent({
			message: reason instanceof Error ? reason.message : String(reason ?? "unhandled rejection"),
			stack: reason instanceof Error ? reason.stack : undefined,
		});
	});
}
