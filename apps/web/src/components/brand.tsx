export function TorqueMark({ size = 24, title }: { size?: number; title?: string }) {
	return (
		<svg
			width={size}
			height={size}
			viewBox="0 0 256 256"
			role={title ? "img" : "presentation"}
			aria-label={title}
			aria-hidden={title ? undefined : true}
		>
			<path
				className="tm-loop"
				d="M196 167L128 206L60 167L60 89L128 50L196 89"
				fill="none"
				strokeWidth="24"
				strokeLinecap="round"
				strokeLinejoin="round"
			/>
			<path
				className="tm-tail"
				d="M196 167L226 197"
				fill="none"
				strokeWidth="24"
				strokeLinecap="round"
			/>
			<circle className="tm-node" cx="196" cy="89" r="15" />
			<circle className="tm-node" cx="60" cy="167" r="15" />
			<circle className="tm-tail" cx="196" cy="167" r="17" />
			<rect
				className="tm-pivot"
				x="113"
				y="113"
				width="30"
				height="30"
				rx="6"
				transform="rotate(45 128 128)"
			/>
		</svg>
	);
}
