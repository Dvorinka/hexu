import "@fontsource-variable/ibm-plex-sans/wght.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "@fontsource/ibm-plex-mono/latin-500.css";
import "@fontsource/ibm-plex-mono/latin-600.css";
import { StrictMode, Suspense, lazy } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "./index.css";
import { AuthProvider } from "./lib/auth";
import { initSentry } from "./lib/sentry";
import { Layout } from "./components/layout";
import { RouteErrorBoundary } from "./components/route-error";
import { Loading } from "./components/ui";

const LoginPage = lazy(() => import("./routes/login").then((m) => ({ default: m.LoginPage })));
const CLIAuthPage = lazy(() =>
	import("./routes/cli-auth").then((m) => ({ default: m.CLIAuthPage })),
);
const OverviewPage = lazy(() =>
	import("./routes/overview").then((m) => ({ default: m.OverviewPage })),
);
const ProjectsPage = lazy(() =>
	import("./routes/projects").then((m) => ({ default: m.ProjectsPage })),
);
const ProjectDetailPage = lazy(() =>
	import("./routes/project-detail").then((m) => ({ default: m.ProjectDetailPage })),
);
const ScansPage = lazy(() => import("./routes/scans").then((m) => ({ default: m.ScansPage })));
const ScanDetailPage = lazy(() =>
	import("./routes/scans").then((m) => ({ default: m.ScanDetailPage })),
);
const VulnerabilitiesPage = lazy(() =>
	import("./routes/vulnerabilities").then((m) => ({ default: m.VulnerabilitiesPage })),
);
const JobsPage = lazy(() => import("./routes/jobs").then((m) => ({ default: m.JobsPage })));
const IntelligencePage = lazy(() =>
	import("./routes/intelligence").then((m) => ({ default: m.IntelligencePage })),
);
const NotificationsPage = lazy(() =>
	import("./routes/notifications").then((m) => ({ default: m.NotificationsPage })),
);
const IntegrationsPage = lazy(() =>
	import("./routes/integrations").then((m) => ({ default: m.IntegrationsPage })),
);
const DependenciesPage = lazy(() =>
	import("./routes/dependencies").then((m) => ({ default: m.DependenciesPage })),
);
const SBOMPage = lazy(() => import("./routes/sbom").then((m) => ({ default: m.SBOMPage })));
const SettingsPage = lazy(() =>
	import("./routes/settings").then((m) => ({ default: m.SettingsPage })),
);
const UpdatesPage = lazy(() =>
	import("./routes/updates").then((m) => ({ default: m.UpdatesPage })),
);
const AgentsPage = lazy(() => import("./routes/agents").then((m) => ({ default: m.AgentsPage })));
const load = (el: React.ReactNode) => (
	<Suspense
		fallback={
			<Loading>
				<div className="h-64" />
			</Loading>
		}
	>
		{el}
	</Suspense>
);

const router = createBrowserRouter([
	{ path: "/login", element: load(<LoginPage />), errorElement: <RouteErrorBoundary /> },
	{ path: "/cli-auth", element: load(<CLIAuthPage />), errorElement: <RouteErrorBoundary /> },
	{
		path: "/",
		element: <Layout />,
		errorElement: <RouteErrorBoundary />,
		children: [
			{
				errorElement: <RouteErrorBoundary embedded />,
				children: [
					{ index: true, element: load(<OverviewPage />) },
					{ path: "projects", element: load(<ProjectsPage />) },
					{ path: "projects/:id", element: load(<ProjectDetailPage />) },
					{ path: "jobs", element: load(<JobsPage />) },
					{ path: "scans", element: load(<ScansPage />) },
					{ path: "scans/:id", element: load(<ScanDetailPage />) },
					{ path: "integrations", element: load(<IntegrationsPage />) },
					{ path: "notifications", element: load(<NotificationsPage />) },
					{ path: "settings", element: load(<SettingsPage />) },
					{ path: "dependencies", element: load(<DependenciesPage />) },
					{ path: "vulnerabilities", element: load(<VulnerabilitiesPage />) },
					{ path: "intelligence", element: load(<IntelligencePage />) },
					{ path: "updates", element: load(<UpdatesPage />) },
					{ path: "sbom", element: load(<SBOMPage />) },
					{ path: "agents", element: load(<AgentsPage />) },
				],
			},
		],
	},
]);

initSentry();

const qc = new QueryClient({
	defaultOptions: {
		queries: { staleTime: 15000, gcTime: 5 * 60_000, retry: 1, refetchOnWindowFocus: false },
	},
});
createRoot(document.getElementById("root")!).render(
	<StrictMode>
		<QueryClientProvider client={qc}>
			<AuthProvider>
				<RouterProvider router={router} />
			</AuthProvider>
		</QueryClientProvider>
	</StrictMode>,
);
