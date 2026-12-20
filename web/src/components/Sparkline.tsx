interface SparklineProps {
  values: number[];
  fixedMax?: number | null;
  stroke: string;
}

export function Sparkline({ values, fixedMax, stroke }: SparklineProps) {
  const W = 320;
  const H = 76;
  const PAD = 6;

  if (!values || values.length === 0) {
    return (
      <svg className="vigil-sparkline" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none">
        <line x1="0" y1={H / 2} x2={W} y2={H / 2} stroke="var(--vigil-border)" strokeWidth="1" strokeDasharray="3 3" />
      </svg>
    );
  }

  const maxData = Math.max(...values, 1e-6);
  const maxVal = fixedMax !== null && fixedMax !== undefined ? Math.max(fixedMax, maxData, 1e-6) : maxData;
  const minVal = fixedMax !== null && fixedMax !== undefined ? 0 : Math.min(...values);
  const span = Math.max(maxVal - minVal, 1e-6);

  const pts = values.map((v, i) => {
    const x = values.length === 1 ? W : (i / (values.length - 1)) * W;
    const y = H - PAD - ((v - minVal) / span) * (H - PAD * 2);
    return { x, y };
  });

  const lineD = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const areaD = `${lineD} L${W},${H} L0,${H} Z`;
  const last = pts[pts.length - 1];

  return (
    <svg className="vigil-sparkline" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none">
      <line x1="0" y1={H - 1} x2={W} y2={H - 1} stroke="var(--vigil-border)" strokeWidth="1" />
      <path d={areaD} fill={stroke} fillOpacity="0.08" />
      <path d={lineD} fill="none" stroke={stroke} strokeWidth="1.75" strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={last.x} cy={last.y} r="2.6" fill={stroke} />
    </svg>
  );
}
