export function TorqueMark({ size = 24, title }: { size?: number; title?: string }) {
	return (
		<svg width={size} height={size} viewBox="0 0 256 256" role={title ? "img" : "presentation"} aria-label={title} aria-hidden={title ? undefined : true}>
			<circle className="tm-loop" cx="128" cy="128" r="74" pathLength="100" fill="none" strokeWidth="24" strokeLinecap="round" strokeDasharray="76 24" transform="rotate(-42 128 128)" />
			<path className="tm-tail" d="M164 164L218 218" fill="none" strokeWidth="24" strokeLinecap="round" />
			<circle className="tm-node" cx="198" cy="71" r="15" />
			<circle className="tm-node" cx="59" cy="157" r="15" />
			<circle className="tm-tail" cx="164" cy="164" r="17" />
			<rect className="tm-pivot" x="113" y="113" width="30" height="30" rx="6" transform="rotate(45 128 128)" />
		</svg>
	);
}
