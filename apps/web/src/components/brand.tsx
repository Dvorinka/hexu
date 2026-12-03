export function TorqueMark({ size = 24, title }: { size?: number; title?: string }) {
	return (
		<svg width={size} height={size} viewBox="0 0 64 64" role={title ? "img" : "presentation"} aria-label={title} aria-hidden={title ? undefined : true}>
			<path className="tm-ring" d="M47.6 14.7a21.5 21.5 0 1 0 5.9 20.2" fill="none" strokeWidth="5.5" strokeLinecap="round" />
			<path className="tm-ring" d="M53.5 26.2v9.2h-9.2" fill="none" strokeWidth="5.5" strokeLinecap="round" strokeLinejoin="round" />
			<path className="tm-node-line" d="M20.5 18.5l7.2 8M16.8 44.2l9.2-4" fill="none" strokeWidth="2.6" strokeLinecap="round" />
			<circle className="tm-node" cx="19.5" cy="18" r="4" strokeWidth="2.6" />
			<circle className="tm-node" cx="16" cy="45" r="4" strokeWidth="2.6" />
			<path className="tm-nut" d="M32 21.5l9.1 5.25v10.5L32 42.5l-9.1-5.25v-10.5L32 21.5z" fill="none" strokeWidth="4" strokeLinejoin="round" />
			<circle className="tm-nut" cx="32" cy="32" r="3.8" fill="none" strokeWidth="3" />
		</svg>
	);
}
