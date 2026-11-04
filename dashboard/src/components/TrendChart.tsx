import type { TrendPoint } from "../api/types";

const W = 640;
const H = 180;
const PAD = { l: 32, r: 8, t: 8, b: 22 };

const SERIES: { key: "critical" | "high" | "total"; label: string; color: string }[] = [
  { key: "critical", label: "Critical", color: "var(--sev-critical)" },
  { key: "high", label: "High", color: "var(--sev-high)" },
  { key: "total", label: "All findings", color: "var(--muted)" },
];

/** Dependency-free SVG line chart of open findings over time. */
export function TrendChart({ points }: { points: TrendPoint[] }) {
  if (points.length === 0) {
    return <p className="muted">No scan history yet. Upload a scan to see trends.</p>;
  }
  const max = Math.max(1, ...points.map((p) => p.total));
  const x = (i: number) => PAD.l + (points.length === 1 ? (W - PAD.l - PAD.r) / 2 : (i * (W - PAD.l - PAD.r)) / (points.length - 1));
  const y = (v: number) => PAD.t + (H - PAD.t - PAD.b) * (1 - v / max);
  const last = points[points.length - 1];
  const summary = `Open findings over ${points.length} day${points.length === 1 ? "" : "s"}; latest: ${last.critical} critical, ${last.high} high, ${last.total} total.`;

  return (
    <figure>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={summary} className="w-full">
        <line x1={PAD.l} y1={y(0)} x2={W - PAD.r} y2={y(0)} stroke="var(--border)" />
        <line x1={PAD.l} y1={y(max)} x2={W - PAD.r} y2={y(max)} stroke="var(--border)" strokeDasharray="3 3" />
        <text x={PAD.l - 6} y={y(max) + 4} textAnchor="end" fontSize="10" fill="var(--muted)">
          {max}
        </text>
        <text x={PAD.l - 6} y={y(0) + 4} textAnchor="end" fontSize="10" fill="var(--muted)">
          0
        </text>
        <text x={PAD.l} y={H - 6} fontSize="10" fill="var(--muted)">
          {points[0].date}
        </text>
        <text x={W - PAD.r} y={H - 6} textAnchor="end" fontSize="10" fill="var(--muted)">
          {last.date}
        </text>
        {SERIES.map((s) => (
          <g key={s.key}>
            <polyline
              fill="none"
              stroke={s.color}
              strokeWidth="2"
              points={points.map((p, i) => `${x(i)},${y(p[s.key])}`).join(" ")}
            />
            {points.length === 1 && <circle cx={x(0)} cy={y(points[0][s.key])} r="3" fill={s.color} />}
          </g>
        ))}
      </svg>
      <figcaption className="mt-1 flex flex-wrap gap-4 text-sm">
        {SERIES.map((s) => (
          <span key={s.key} className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="inline-block h-0.5 w-4" style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </figcaption>
    </figure>
  );
}
