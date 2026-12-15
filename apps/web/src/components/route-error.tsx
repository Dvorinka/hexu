import { useEffect } from "react";
import { isRouteErrorResponse, useRouteError } from "react-router-dom";
import { AlertTriangle } from "lucide-react";
import { captureSentryEvent } from "../lib/sentry";
import { Button, ButtonLink, Card, EmptyState, PageHeader } from "./ui";

function describeRouteError(error: unknown): { title: string; detail: string } {
	if (isRouteErrorResponse(error)) {
		const statusLabel = error.statusText
			? `${error.status} ${error.statusText}`
			: String(error.status);
		const detail =
			typeof error.data === "string" && error.data.trim()
				? error.data
				: "The requested view could not be rendered.";
		return { title: `Request failed (${statusLabel})`, detail };
	}
	if (error instanceof Error) {
		return {
			title: "Something went wrong on this page",
			detail: error.message || "An unexpected client error occurred.",
		};
	}
	return {
		title: "Something went wrong on this page",
		detail: "An unexpected client error occurred.",
	};
}

export function RouteErrorBoundary({ embedded = false }: { embedded?: boolean }) {
	const error = useRouteError();
	const { title, detail } = describeRouteError(error);

	useEffect(() => {
		captureSentryEvent({
			message: error instanceof Error ? error.message : title,
			url: window.location.href,
			stack: error instanceof Error ? error.stack : undefined,
		});
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, []);

	const content = (
		<>
			<PageHeader
				title="Unable to render view"
				crumbs={[{ to: "/", label: "Overview" }]}
				actions={
					<div className="row-actions">
						<Button size="sm" onClick={() => window.location.reload()}>
							Reload page
						</Button>
						<ButtonLink to="/" size="sm" variant="primary">
							Back to overview
						</ButtonLink>
					</div>
				}
			/>
			<Card>
				<EmptyState
					icon={<AlertTriangle size={18} strokeWidth={1.6} />}
					title={title}
					hint={detail}
					action={
						<div className="row-actions">
							<Button size="sm" onClick={() => window.location.reload()}>
								Reload page
							</Button>
							<ButtonLink to="/projects" size="sm">
								Projects
							</ButtonLink>
						</div>
					}
				/>
			</Card>
		</>
	);

	if (embedded) return content;
	return <div className="mx-auto max-w-4xl p-6">{content}</div>;
}
