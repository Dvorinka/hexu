import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import {
	useEffect,
	useRef,
	useState,
	type ButtonHTMLAttributes,
	type CSSProperties,
	type InputHTMLAttributes,
	type ReactNode,
} from "react";
import { Link } from "react-router-dom";
import { Skeleton } from "boneyard-js/react";
import { Check, Copy, Inbox, X } from "lucide-react";

export type ThemeMode = "paper" | "ink";

export function useTheme(): [ThemeMode, () => void] {
	const [theme, setTheme] = useState<ThemeMode>(() =>
		document.documentElement.dataset.theme === "ink" ? "ink" : "paper",
	);
	const toggle = () => {
		const next: ThemeMode = theme === "paper" ? "ink" : "paper";
		document.documentElement.dataset.theme = next;
		localStorage.setItem("hexu-theme", next);
		const meta = document.querySelector('meta[name="theme-color"]');
		if (meta) meta.setAttribute("content", next === "ink" ? "#09090b" : "#fafafa");
		setTheme(next);
	};
	return [theme, toggle];
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
	const [copied, setCopied] = useState(false);
	const timerRef = useRef<number | undefined>(undefined);
	useEffect(() => () => window.clearTimeout(timerRef.current), []);
	return (
		<Button
			size="sm"
			onClick={async () => {
				try {
					await navigator.clipboard.writeText(value);
					setCopied(true);
					window.clearTimeout(timerRef.current);
					timerRef.current = window.setTimeout(() => setCopied(false), 1800);
				} catch {
					setCopied(false);
				}
			}}
		>
			{copied ? (
				<Check size={13} strokeWidth={1.8} aria-hidden="true" />
			) : (
				<Copy size={13} strokeWidth={1.8} aria-hidden="true" />
			)}
			{copied ? "Copied" : label}
		</Button>
	);
}

export function cn(...inputs: ClassValue[]) {
	return twMerge(clsx(inputs));
}

export type Tone = "ok" | "err" | "warn" | "live" | "outline";

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
	variant?: "default" | "primary" | "accent" | "danger" | "ghost";
	size?: "md" | "sm";
};

export function Button({
	className,
	variant = "default",
	size = "md",
	type = "button",
	...props
}: ButtonProps) {
	return (
		<button
			type={type}
			className={cn(
				"btn",
				variant !== "default" && `btn-${variant}`,
				size === "sm" && "btn-sm",
				className,
			)}
			{...props}
		/>
	);
}

/** A router link styled as a button. Navigation stays a real anchor. */
export function ButtonLink({
	to,
	variant = "default",
	size = "md",
	className,
	children,
}: {
	to: string;
	variant?: ButtonProps["variant"];
	size?: ButtonProps["size"];
	className?: string;
	children: ReactNode;
}) {
	return (
		<Link
			to={to}
			className={cn(
				"btn",
				variant !== "default" && `btn-${variant}`,
				size === "sm" && "btn-sm",
				className,
			)}
		>
			{children}
		</Link>
	);
}

export function Input({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
	return <input className={cn("input", className)} {...props} />;
}

export function PageHeader({
	title,
	desc,
	meta,
	actions,
	crumbs,
}: {
	title: ReactNode;
	desc?: ReactNode;
	meta?: ReactNode;
	actions?: ReactNode;
	crumbs?: { to: string; label: string }[];
}) {
	return (
		<header className="ph">
			<div className="ph-main">
				{crumbs && (
					<nav className="crumbs" aria-label="Breadcrumb">
						{crumbs.map((c) => (
							<span key={c.to} className="contents">
								<Link to={c.to}>{c.label}</Link>
								<span aria-hidden>/</span>
							</span>
						))}
					</nav>
				)}
				<h1>{title}</h1>
				{desc && <p className="ph-desc">{desc}</p>}
				{meta && <div className="ph-meta">{meta}</div>}
			</div>
			{actions && <div className="ph-actions">{actions}</div>}
		</header>
	);
}

export function Card({
	title,
	sub,
	actions,
	children,
	foot,
	className,
	testId,
}: {
	title?: ReactNode;
	sub?: ReactNode;
	actions?: ReactNode;
	children: ReactNode;
	foot?: ReactNode;
	className?: string;
	testId?: string;
}) {
	return (
		<section className={cn("card", className)} data-testid={testId}>
			{(title || actions) && (
				<header className="card-head">
					<div className="card-heading">
						{title && <h2 className="card-title">{title}</h2>}
						{sub && <p className="card-sub">{sub}</p>}
					</div>
					{actions && <div className="card-actions">{actions}</div>}
				</header>
			)}
			{children}
			{foot && <footer className="card-foot">{foot}</footer>}
		</section>
	);
}

export function Stat({
	label,
	value,
	hint,
	tone,
	to,
}: {
	label: string;
	value: ReactNode;
	hint?: ReactNode;
	tone?: Exclude<Tone, "outline">;
	to?: string;
}) {
	const rendered = typeof value === "number" ? value.toLocaleString() : value;
	const body = (
		<>
			<span className="stat-label">{label}</span>
			<span className="stat-value">{rendered}</span>
			{hint && <span className="stat-hint">{hint}</span>}
		</>
	);
	return to ? (
		<Link to={to} className="stat" data-tone={tone}>
			{body}
		</Link>
	) : (
		<div className="stat" data-tone={tone}>
			{body}
		</div>
	);
}

export function Stats({ children, label }: { children: ReactNode; label: string }) {
	return (
		<div className="stats" role="group" aria-label={label}>
			{children}
		</div>
	);
}

export function Tag({
	tone,
	dot,
	children,
	title,
}: {
	tone?: Tone;
	dot?: boolean;
	children: ReactNode;
	title?: string;
}) {
	return (
		<span className="tag" data-tone={tone} title={title}>
			{dot && <i aria-hidden="true" />}
			{children}
		</span>
	);
}

const STATUS_TONE: Record<string, Tone> = {
	connected: "ok",
	succeeded: "ok",
	processed: "ok",
	fetched: "ok",
	parsed: "ok",
	online: "ok",
	active: "ok",
	failed: "err",
	error: "err",
	running: "live",
	queued: "live",
	cancelling: "live",
	skipped: "warn",
	unsupported: "warn",
	setup_pending: "warn",
	removed: "warn",
	deferred: "warn",
	draining: "warn",
	offline: "warn",
	pr_opened: "ok",
	verified: "ok",
	pass: "ok",
	ready: "ok",
	rejected: "err",
	fail: "err",
	approved: "live",
	in_progress: "live",
	verifying: "live",
	pending: "live",
	proposed: "warn",
	partial: "warn",
	warn: "warn",
	missing_evidence: "warn",
	disabled: "outline",
	revoked: "outline",
	cancelled: "outline",
};

export function statusTone(status: string): Tone | undefined {
	return STATUS_TONE[status];
}

function formatStatusLabel(status: string): string {
	const text = status.replaceAll("_", " ");
	return text.length > 0 ? text.charAt(0).toUpperCase() + text.slice(1) : text;
}

export function StatusTag({ status, label }: { status: string; label?: string }) {
	return (
		<span className="status-ind" data-tone={statusTone(status)}>
			<i aria-hidden="true" />
			<span>{label ?? formatStatusLabel(status)}</span>
		</span>
	);
}

export function Notice({
	tone,
	children,
}: {
	tone?: "ok" | "warn" | "err" | "live";
	children: ReactNode;
}) {
	return (
		<div
			className="notice"
			data-tone={tone}
			role={tone === "err" ? "alert" : undefined}
			aria-live={tone === "err" ? undefined : "polite"}
		>
			<div>{children}</div>
		</div>
	);
}

export function EmptyState({
	title,
	hint,
	action,
	icon,
}: {
	title: string;
	hint?: ReactNode;
	action?: ReactNode;
	icon?: ReactNode;
}) {
	return (
		<div className="empty">
			<span className="empty-icon" aria-hidden>
				{icon ?? <Inbox size={18} strokeWidth={1.6} />}
			</span>
			<b>{title}</b>
			{hint && <p>{hint}</p>}
			{action}
		</div>
	);
}

export function KV({ rows }: { rows: [ReactNode, ReactNode][] }) {
	return (
		<div className="kv">
			{rows.map(([k, v], i) => (
				<Pair key={i} k={k} v={v} />
			))}
		</div>
	);
}

function Pair({ k, v }: { k: ReactNode; v: ReactNode }) {
	return (
		<>
			<span>{k}</span>
			<span>{v}</span>
		</>
	);
}

export type Column<T> = {
	key: string;
	label: string;
	header?: ReactNode;
	render: (row: T) => ReactNode;
	/** Primary cells lead each stacked record on narrow screens. */
	primary?: boolean;
	/** Header is visually hidden (e.g. an actions column). */
	hideLabel?: boolean;
	align?: "right";
	nowrap?: boolean;
};

export function Table<T>({
	rows,
	columns,
	rowKey,
	minWidth,
	testId,
}: {
	rows: T[];
	columns: Column<T>[];
	rowKey: (row: T) => string;
	minWidth?: number;
	testId?: string;
}) {
	const style = minWidth ? ({ "--table-min": `${minWidth}px` } as CSSProperties) : undefined;
	return (
		<div className="table-wrap" data-testid={testId}>
			<table className="dt" style={style}>
				<thead>
					<tr>
						{columns.map((c) => (
							<th key={c.key} scope="col" className={cn(c.align === "right" && "right")}>
								{c.header ?? (c.hideLabel ? <span className="sr-only">{c.label}</span> : c.label)}
							</th>
						))}
					</tr>
				</thead>
				<tbody>
					{rows.map((row) => (
						<tr key={rowKey(row)}>
							{columns.map((c) => (
								<td
									key={c.key}
									data-label={c.primary || c.hideLabel ? undefined : c.label}
									data-primary={c.primary || undefined}
									className={cn(c.align === "right" && "right", c.nowrap && "nowrap")}
								>
									{c.render(row)}
								</td>
							))}
						</tr>
					))}
				</tbody>
			</table>
		</div>
	);
}

export function Pager({
	offset,
	total,
	page,
	onChange,
	pageSizeOptions,
	onPageSizeChange,
}: {
	offset: number;
	total: number;
	page: number;
	onChange: (offset: number) => void;
	pageSizeOptions?: number[];
	onPageSizeChange?: (size: number) => void;
}) {
	const minPage =
		pageSizeOptions && pageSizeOptions.length > 0 ? Math.min(...pageSizeOptions) : page;
	const showSizeSelector = Boolean(pageSizeOptions && onPageSizeChange && total > minPage);
	if (total <= page && !showSizeSelector) return null;
	return (
		<span className="pager">
			{showSizeSelector && pageSizeOptions && onPageSizeChange && (
				<select
					className="input pager-size"
					aria-label="Rows per page"
					value={page}
					onChange={(e) => onPageSizeChange(Number(e.target.value))}
				>
					{pageSizeOptions.map((n) => (
						<option key={n} value={n}>
							{n} / page
						</option>
					))}
				</select>
			)}
			<Button
				size="sm"
				disabled={offset === 0}
				onClick={() => onChange(Math.max(0, offset - page))}
			>
				Previous
			</Button>
			<span>
				{(offset + 1).toLocaleString()}–{Math.min(offset + page, total).toLocaleString()} of{" "}
				{total.toLocaleString()}
			</span>
			<Button size="sm" disabled={offset + page >= total} onClick={() => onChange(offset + page)}>
				Next
			</Button>
		</span>
	);
}

export function Segmented<T extends string>({
	value,
	options,
	onChange,
	label,
}: {
	value: T;
	options: { id: T; label: string; count?: number }[];
	onChange: (id: T) => void;
	label: string;
}) {
	return (
		<div className="seg" role="group" aria-label={label}>
			{options.map((o) => (
				<button
					key={o.id}
					type="button"
					aria-pressed={value === o.id}
					onClick={() => onChange(o.id)}
				>
					{o.label}
					{o.count !== undefined && <span className="seg-count">{o.count.toLocaleString()}</span>}
				</button>
			))}
		</div>
	);
}

export function Loading({ children }: { children: ReactNode }) {
	return (
		<Skeleton
			name="panel"
			loading
			fallback={
				<div className="bones-page" aria-busy="true" aria-label="Loading content">
					<div className="bones-bar" />
					<div className="bones-stats">
						<div className="bones-stat" />
						<div className="bones-stat" />
						<div className="bones-stat" />
						<div className="bones-stat" />
					</div>
					<div className="bones-card">
						<div className="bones-row" />
						<div className="bones-row" />
						<div className="bones-row" />
						<div className="bones-row" />
					</div>
				</div>
			}
		>
			{children}
		</Skeleton>
	);
}

export function PageLoading() {
	return (
		<Loading>
			<div className="h-64" />
		</Loading>
	);
}

export function Time({ value }: { value?: string | null }) {
	if (!value) return <span className="muted">never</span>;
	const d = new Date(value);
	if (Number.isNaN(d.getTime())) return <span className="muted">unknown</span>;
	return (
		<time dateTime={value} title={d.toLocaleString()}>
			{d.toLocaleString(undefined, {
				month: "short",
				day: "numeric",
				hour: "2-digit",
				minute: "2-digit",
			})}
		</time>
	);
}

export function SlideDrawer({
	open,
	onClose,
	title,
	subtitle,
	actions,
	testId,
	children,
}: {
	open: boolean;
	onClose: () => void;
	title: ReactNode;
	subtitle?: ReactNode;
	actions?: ReactNode;
	testId?: string;
	children: ReactNode;
}) {
	useEffect(() => {
		if (!open) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") onClose();
		};
		const prevOverflow = document.body.style.overflow;
		document.body.style.overflow = "hidden";
		window.addEventListener("keydown", onKey);
		return () => {
			document.body.style.overflow = prevOverflow;
			window.removeEventListener("keydown", onKey);
		};
	}, [open, onClose]);

	if (!open) return null;

	return (
		<div className="drawer-layer" role="dialog" aria-modal="true" data-testid={testId}>
			<button
				type="button"
				className="drawer-backdrop"
				aria-label="Close inspector"
				onClick={onClose}
			/>
			<aside className="drawer-panel">
				<header className="drawer-head">
					<div className="drawer-heading">
						<h2 className="drawer-title">{title}</h2>
						{subtitle && <div className="drawer-sub">{subtitle}</div>}
					</div>
					<div className="drawer-head-actions">
						{actions}
						<button
							type="button"
							className="iconbtn"
							aria-label="Close panel"
							title="Close (Esc)"
							onClick={onClose}
						>
							<X size={16} strokeWidth={1.8} aria-hidden="true" />
						</button>
					</div>
				</header>
				<div className="drawer-body">{children}</div>
			</aside>
		</div>
	);
}

export function Field({
	label,
	hint,
	error,
	className,
	children,
}: {
	label: string;
	hint?: ReactNode;
	error?: ReactNode;
	className?: string;
	children: ReactNode;
}) {
	return (
		<label className={cn("field form-field", className)}>
			<span className="form-field-label">{label}</span>
			{children}
			{hint && !error && <span className="form-field-hint">{hint}</span>}
			{error && (
				<span className="form-field-error" role="alert">
					{error}
				</span>
			)}
		</label>
	);
}

export function FormGrid({ children, className }: { children: ReactNode; className?: string }) {
	return <div className={cn("form-grid", className)}>{children}</div>;
}

export function CheckRow({
	label,
	hint,
	className,
	children,
}: {
	label: string;
	hint?: ReactNode;
	className?: string;
	children: ReactNode;
}) {
	return (
		<label className={cn("check-row", className)}>
			{children}
			<span className="check-row-text">
				<span>{label}</span>
				{hint && <span className="check-row-hint">{hint}</span>}
			</span>
		</label>
	);
}

export function Disclosure({
	title,
	summary,
	open,
	defaultOpen,
	className,
	children,
}: {
	title: ReactNode;
	summary?: ReactNode;
	open?: boolean;
	defaultOpen?: boolean;
	className?: string;
	children: ReactNode;
}) {
	return (
		<details className={cn("disclosure", className)} open={open ?? defaultOpen}>
			<summary className="disclosure-summary disclosure-head">
				<span className="disclosure-title">{title}</span>
				{summary && <span className="muted text-[12px]">{summary}</span>}
				<span className="disclosure-chev" aria-hidden="true">
					▾
				</span>
			</summary>
			<div className="disclosure-body">{children}</div>
		</details>
	);
}

export function Subpanel({
	title,
	sub,
	className,
	children,
}: {
	title?: ReactNode;
	sub?: ReactNode;
	className?: string;
	children: ReactNode;
}) {
	return (
		<section className={cn("subpanel surface-well", className)}>
			{(title || sub) && (
				<div className="subpanel-head">
					{title && <h3 className="subpanel-title">{title}</h3>}
					{sub && <p className="card-sub">{sub}</p>}
				</div>
			)}
			{children}
		</section>
	);
}
