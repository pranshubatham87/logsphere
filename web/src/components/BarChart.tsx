export interface BarPoint {
  label: string;
  value: number;
}

const W = 640;
const H = 160;
const PAD = { l: 44, r: 8, t: 8, b: 22 };

/**
 * A plain SVG column chart. Labels are untrusted and only rendered as SVG text nodes.
 * Colours come from CSS classes (the CSP forbids inline style).
 */
export function BarChart({ points, title }: { points: BarPoint[]; title: string }) {
  const max = Math.max(1, ...points.map((p) => p.value));
  const innerW = W - PAD.l - PAD.r;
  const innerH = H - PAD.t - PAD.b;
  const slot = points.length > 0 ? innerW / points.length : innerW;
  const barW = Math.max(1, slot - 2);
  const total = points.reduce((sum, p) => sum + p.value, 0);
  const first = points[0]?.label ?? "";
  const last = points[points.length - 1]?.label ?? "";
  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`${title}: ${total} in total across ${points.length} intervals`}>
        <title>{title}</title>
        <line className="axis" x1={PAD.l} y1={PAD.t + innerH} x2={W - PAD.r} y2={PAD.t + innerH} />
        <line className="axis" x1={PAD.l} y1={PAD.t} x2={PAD.l} y2={PAD.t + innerH} />
        <text className="tick" x={PAD.l - 4} y={PAD.t + 8} textAnchor="end">
          {max}
        </text>
        <text className="tick" x={PAD.l - 4} y={PAD.t + innerH} textAnchor="end">
          0
        </text>
        {points.map((p, i) => {
          const h = (p.value / max) * innerH;
          return (
            <rect
              key={i}
              className="bar"
              x={PAD.l + i * slot + 1}
              y={PAD.t + innerH - h}
              width={barW}
              height={h}
            >
              <title>{`${p.label}: ${p.value}`}</title>
            </rect>
          );
        })}
        <text className="tick" x={PAD.l} y={H - 6} textAnchor="start">
          {first}
        </text>
        <text className="tick" x={W - PAD.r} y={H - 6} textAnchor="end">
          {last}
        </text>
      </svg>
    </figure>
  );
}
