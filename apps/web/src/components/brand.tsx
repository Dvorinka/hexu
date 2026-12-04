export function TorqueMark({ size = 24, title }: { size?: number; title?: string }) {
	return (
		<svg width={size} height={size} viewBox="0 0 64 64" role={title ? "img" : "presentation"} aria-label={title} aria-hidden={title ? undefined : true}>
			<circle className="tm-loop" cx="32" cy="32" r="20.5" pathLength="100" fill="none" strokeWidth="7" strokeLinecap="round" strokeDasharray="79 21" transform="rotate(-38 32 32)" />
			<path className="tm-tail" d="M42.5 42.5L56 56" fill="none" strokeWidth="7" strokeLinecap="round" />
			<rect className="tm-pivot" x="26.8" y="26.8" width="10.4" height="10.4" rx="2.4" transform="rotate(45 32 32)" />
		</svg>
	);
}
