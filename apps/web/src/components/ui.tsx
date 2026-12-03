import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode } from "react";
import { Skeleton } from "boneyard-js/react";

export function cn(...inputs: ClassValue[]) {
	return twMerge(clsx(inputs));
}

export function Button({ className, variant = "default", ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "default" | "primary" | "danger" | "ghost" }) {
	return <button className={cn("btn", variant !== "default" && `btn-${variant}`, className)} {...props} />;
}

export function Input({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
	return <input className={cn("input", className)} {...props} />;
}

export function PageHeader({ title, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
	return (
		<div className="ph">
			<span className="torque-mark small" aria-hidden />
			<div className="phb">
				<h1>{title}</h1>
				{sub && <p>{sub}</p>}
			</div>
			{actions && <div className="pha">{actions}</div>}
		</div>
	);
}

export function Panel({ title, sub, actions, children, className }: { title?: string; sub?: string; actions?: ReactNode; children: ReactNode; className?: string }) {
	return (
		<section className={cn("panel", className)}>
			{title && (
				<header className="phead">
					<span className="pt">{title}</span>
					<span className="pr">
						{sub}
						{actions}
					</span>
				</header>
			)}
			{children}
		</section>
	);
}

export function EmptyState({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
	return (
		<div className="empty">
			<span className="empty-ring" />
			<b>{title}</b>
			{hint && <p>{hint}</p>}
			{action}
		</div>
	);
}

export function Loading({ children }: { children: ReactNode }) {
	return (
		<Skeleton name="panel" loading fallback={<div className="bones-fallback"><i /><i /><i /></div>}>
			{children}
		</Skeleton>
	);
}

export function StatusTag({ status }: { status: string }) {
	const cls = status === "connected" || status === "succeeded" || status === "processed" ? "ok" : status === "failed" || status === "error" ? "err" : status === "running" || status === "queued" ? "live" : "dim";
	return <span className={`tag ${cls}`}><i />{status}</span>;
}

export function Time({ value }: { value?: string | null }) {
	if (!value) return <span className="muted">never</span>;
	const d = new Date(value);
	if (Number.isNaN(d.getTime())) return <span className="muted">unknown</span>;
	return <time dateTime={value} title={d.toLocaleString()}>{d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}</time>;
}
