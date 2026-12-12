export interface FeatureImportance {
  name: string;
  meanAbs: number;
}

const chartWidth = 536;
const plotLeft = 114;
const plotWidth = 388;
const rowGap = 30;
const rowY = (index: number) => 19 + index * rowGap;

export function ShapImportance({ features }: { features: readonly FeatureImportance[] }) {
  const max = Math.max(...features.map((feature) => feature.meanAbs), 0);
  const height = features.length * rowGap + 32;
  return (
    <svg className="shap-chart" role="img" aria-label="TreeSHAP feature importance bars" viewBox={`0 0 ${String(chartWidth)} ${String(height)}`}>
      <line x1={plotLeft - 1} y1={5} x2={plotLeft - 1} y2={height - 30} className="shap-axis" />
      {features.map((feature, i) => {
        const width = max > 0 ? feature.meanAbs / max * (plotWidth - 53) : 0;
        return (
          <g key={feature.name}>
            <text x={plotLeft - 10} y={rowY(i)} dy="0.35em" textAnchor="end">{feature.name}</text>
            <rect x={plotLeft} y={rowY(i) - 7} width={width} height={14} rx={2} fill="var(--color-accent)" />
            <text x={plotLeft + width + 8} y={rowY(i)} dy="0.35em">{feature.meanAbs.toPrecision(3)}</text>
          </g>
        );
      })}
      <text x={plotLeft} y={height - 8} className="chart-caption">Mean absolute SHAP value</text>
    </svg>
  );
}

function swarmRow(values: readonly number[], max: number) {
  const counts = new Map<number, number>();
  return values.map((value) => {
    const x = plotLeft + (value / max + 1) * plotWidth / 2;
    const bin = Math.floor(x / 7);
    const count = counts.get(bin) ?? 0;
    counts.set(bin, count + 1);
    const step = count % 7;
    const offset = Math.ceil(step / 2) * (step % 2 === 0 ? -1 : 1) * 3.2;
    return { x, offset, value };
  });
}

export function ShapBeeswarm({ features, values }: {
  features: readonly FeatureImportance[];
  values: ReadonlyMap<string, readonly number[]>;
}) {
  let max = 0;
  for (const row of values.values()) {
    for (const value of row) max = Math.max(max, Math.abs(value));
  }
  if (max === 0) max = 1;
  const height = features.length * rowGap + 32;
  return (
    <svg className="shap-chart" role="img" aria-label="TreeSHAP per-well beeswarm" viewBox={`0 0 ${String(chartWidth)} ${String(height)}`}>
      {[-1, 0, 1].map((position) => {
        const x = plotLeft + (position + 1) * plotWidth / 2;
        return (
          <g key={position}>
            <line x1={x} x2={x} y1={4} y2={height - 34} className={position === 0 ? "shap-zero" : "shap-axis"} />
            <text x={x} y={height - 20} textAnchor="middle" className="chart-caption">
              {position === 0 ? "0" : (position * max).toPrecision(3)}
            </text>
          </g>
        );
      })}
      {features.map((feature, i) => {
        const points = swarmRow(values.get(feature.name) ?? [], max);
        return (
          <g key={feature.name}>
            <text x={plotLeft - 10} y={rowY(i)} dy="0.35em" textAnchor="end">{feature.name}</text>
            {points.map(({ x, offset, value }, j) => (
              <circle key={j} cx={x} cy={rowY(i) + offset} r={2.4}
                fill={value < 0 ? "var(--color-muted)" : "var(--color-accent)"} opacity={0.72} />
            ))}
          </g>
        );
      })}
      <text x={plotLeft + plotWidth / 2} y={height - 3} textAnchor="middle" className="chart-caption">
        Signed SHAP contribution
      </text>
    </svg>
  );
}
