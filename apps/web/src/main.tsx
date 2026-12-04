import "@fontsource/space-grotesk/latin-400.css";
import "@fontsource/space-grotesk/latin-500.css";
import "@fontsource/space-grotesk/latin-600.css";
import "@fontsource/space-grotesk/latin-700.css";
import "@fontsource/space-grotesk/latin-ext-400.css";
import "@fontsource/space-grotesk/latin-ext-500.css";
import "@fontsource/space-grotesk/latin-ext-600.css";
import "@fontsource/space-grotesk/latin-ext-700.css";
import "@fontsource/jetbrains-mono/latin-400.css";
import "@fontsource/jetbrains-mono/latin-500.css";
import "@fontsource/jetbrains-mono/latin-600.css";
import "@fontsource/jetbrains-mono/latin-ext-400.css";
import "@fontsource/jetbrains-mono/latin-ext-500.css";
import "@fontsource/jetbrains-mono/latin-ext-600.css";
import { StrictMode, Suspense, lazy } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "./index.css";
import { AuthProvider } from "./lib/auth";
import { Layout } from "./components/layout";
import { Loading } from "./components/ui";

const LoginPage = lazy(() => import("./routes/login").then((m) => ({ default: m.LoginPage })));
const OverviewPage = lazy(() => import("./routes/overview").then((m) => ({ default: m.OverviewPage })));
const ProjectsPage = lazy(() => import("./routes/projects").then((m) => ({ default: m.ProjectsPage })));
const ProjectDetailPage = lazy(() => import("./routes/project-detail").then((m) => ({ default: m.ProjectDetailPage })));
const ScansPage = lazy(() => import("./routes/scans").then((m) => ({ default: m.ScansPage })));
const ScanDetailPage = lazy(() => import("./routes/scans").then((m) => ({ default: m.ScanDetailPage })));
const VulnerabilitiesPage = lazy(() => import("./routes/vulnerabilities").then((m) => ({ default: m.VulnerabilitiesPage })));
const JobsPage = lazy(() => import("./routes/jobs").then((m) => ({ default: m.JobsPage })));
const IntegrationsPage = lazy(() => import("./routes/integrations").then((m) => ({ default: m.IntegrationsPage })));
const SettingsPage = lazy(() => import("./routes/settings").then((m) => ({ default: m.SettingsPage })));
const PlannedPage = lazy(() => import("./routes/planned").then((m) => ({ default: m.PlannedPage })));
const load = (el: React.ReactNode) => <Suspense fallback={<Loading><div className="h-64" /></Loading>}>{el}</Suspense>;

const router = createBrowserRouter([
	{ path: "/login", element: load(<LoginPage />) },
	{
		path: "/",
		element: <Layout />,
		children: [
			{ index: true, element: load(<OverviewPage />) },
			{ path: "projects", element: load(<ProjectsPage />) },
			{ path: "projects/:id", element: load(<ProjectDetailPage />) },
			{ path: "jobs", element: load(<JobsPage />) },
			{ path: "scans", element: load(<ScansPage />) },
			{ path: "scans/:id", element: load(<ScanDetailPage />) },
			{ path: "integrations", element: load(<IntegrationsPage />) },
			{ path: "settings", element: load(<SettingsPage />) },
			{ path: "dependencies", element: load(<PlannedPage kind="dependencies" />) },
			{ path: "vulnerabilities", element: load(<VulnerabilitiesPage />) },
			{ path: "intelligence", element: load(<PlannedPage kind="intelligence" />) },
			{ path: "updates", element: load(<PlannedPage kind="updates" />) },
			{ path: "sbom", element: load(<PlannedPage kind="sbom" />) },
			{ path: "agents", element: load(<PlannedPage kind="agents" />) },
		],
	},
]);

const qc = new QueryClient({ defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } } });
createRoot(document.getElementById("root")!).render(
	<StrictMode><QueryClientProvider client={qc}><AuthProvider><RouterProvider router={router} /></AuthProvider></QueryClientProvider></StrictMode>,
);
