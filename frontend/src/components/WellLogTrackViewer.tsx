import { Crosshair, Maximize2, Minus, Plus } from "lucide-react";
import { useId, useMemo, useRef, useState } from "react";
import type { KeyboardEvent, PointerEvent } from "react";
import type { LogSample, TocSample } from "../workspaces/wellLogFixture";

interface DepthSample { depth: number }
interface MeasuredSample extends DepthSample { measured: number }
interface LogAlert { from: number; to: number; severity: "minor" | "severe" }
type DepthRange = readonly [number, number];
type Point = readonly [number, number];
interface Curve {
  name: string;
  color: string;
  dashed?: boolean;
  sampleRadius?: number;
  values: readonly Point[];
  scale: (value: number) => number;
}
interface Track {
  title: string;
  scale: string;
  curves: readonly Curve[];
  band?: readonly (readonly [Point, Point])[];
}

const plotTop = 68;
const plotHeight = 554;
const depthWidth = 82;
const trackWidth = 186;
const noLogs: readonly LogSample[] = [];
const noMeasured: readonly MeasuredSample[] = [];
const clamp = (value: number, min: number, max: number) => Math.min(max, Math.max(min, value));
const depthFormat = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 2 });
const linear = (from: number, to: number) => (value: number) => (value - from) / (to - from);

function line<T extends DepthSample>(
  rows: readonly T[], read: (row: T) => number, name: string, color: string,
  scale: Curve["scale"], dashed = false,
): Curve {
  return { name, color, scale, dashed, values: rows.map((row) => [read(row), row.depth]) };
}

function getTracks(logs: readonly LogSample[], toc: readonly TocSample[], measured: readonly MeasuredSample[], splitPorosity: boolean): Track[] {
  const rhob = linear(1.9, 2.9);
  const nphi = linear(0.5, -0.1);
  const grMax = logs.some(({ gr }) => gr > 150) ? 350 : 150;
  const density = line(logs, (row) => row.rhob, "RHOB", "var(--color-rhob)", rhob);
  const neutron = line(logs, (row) => row.nphi, "NPHI", "var(--color-nphi)", nphi, true);
  const porosity: Track[] = splitPorosity ? [
    { title: "RHOB", scale: "1.9–2.9 g/cm³", curves: [density] },
    { title: "NPHI", scale: "0.5–−0.1 v/v", curves: [neutron] },
  ] : [{
    title: "RHOB / NPHI", scale: "1.9–2.9 g/cm³ · 0.5–−0.1 v/v", curves: [density, neutron],
    band: logs.map((row) => [[rhob(row.rhob), row.depth], [nphi(row.nphi), row.depth]]),
  }];
  const tracks: Track[] = logs.length ? [
    { title: "GR", scale: `0 – ${String(grMax)} API`, curves: [line(logs, (row) => row.gr, "GR", "var(--color-gr)", linear(0, grMax))] },
    ...porosity,
    { title: "DT", scale: "40 – 160 μs/ft", curves: [line(logs, (row) => row.dt, "DT", "var(--color-dt)", linear(40, 160))] },
    { title: "RES", scale: "0.1 – 1,000 Ω·m · log₁₀", curves: [
      line(logs, (row) => row.resistivity, "RES", "var(--color-res)", (value) => linear(-1, 3)(Math.log10(value))),
    ] },
  ] : [];

  let min = 0;
  let max = 6;
  for (const row of toc) {
    min = Math.min(min, Math.floor(Math.min(row.lower, row.measured ?? 0, row.prediction)));
    max = Math.max(max, Math.ceil(Math.max(row.upper, row.measured ?? 0, row.prediction)));
  }
  for (const row of measured) max = Math.max(max, Math.ceil(row.measured));
  const tocScale = linear(min, max);
  const assays = toc.length ? toc.flatMap(({ depth, measured }) => measured === null ? [] : [{ depth, measured }]) : measured;
  const measuredCurve = line(assays, (row) => row.measured, "Measured", "var(--color-measured)", tocScale);
  // Sparse assays are points. Never interpolate across unsampled depths.
  if (assays.length < toc.length && toc[0] && toc[1]) measuredCurve.sampleRadius = (toc[1].depth - toc[0].depth) / 2;
  tracks.push({ title: "TOC", scale: `${String(min)} – ${String(max)} wt%`, curves: toc.length ? [
    line(toc, (row) => row.prediction, "Prediction", "var(--color-predicted)", tocScale),
    measuredCurve,
  ] : [measuredCurve], band: toc.map((row) => [[tocScale(row.lower), row.depth], [tocScale(row.upper), row.depth]]) });
  return tracks;
}

function nearest({ values, sampleRadius }: Curve, depth: number) {
  let start = 0;
  let end = values.length - 1;
  while (start < end) {
    const mid = Math.floor((start + end) / 2);
    if ((values[mid]?.[1] ?? depth) < depth) start = mid + 1;
    else end = mid;
  }
  const left = values[start - 1];
  const right = values[start];
  const sample = left && right && depth - left[1] < right[1] - depth ? left : right;
  return sample && sampleRadius !== undefined && Math.abs(sample[1] - depth) > sampleRadius ? undefined : sample;
}

function visibleRows<T>(rows: readonly T[], depth: (row: T) => number, [from, to]: DepthRange) {
  const start = rows.findIndex((row) => depth(row) >= from);
  if (start === -1) return [];
  const end = rows.findIndex((row, index) => index >= start && depth(row) > to);
  return rows.slice(Math.max(0, start - 1), end === -1 ? undefined : end + 1);
}

function drawTrack(track: Track, index: number, width: number, range: DepthRange) {
  const x = (value: number) => depthWidth + index * width + 8 + value * (width - 16);
  const y = (depth: number) => plotTop + (depth - range[0]) / (range[1] - range[0]) * plotHeight;
  const point = ([value, depth]: Point) => `${x(value).toFixed(2)},${y(depth).toFixed(2)}`;
  const paths = track.curves.map((curve) => {
    const samples = visibleRows(curve.values, (sample) => sample[1], range);
    if (curve.sampleRadius) return samples.map(([value, depth]) => `M${point([curve.scale(value), depth])}h0.1`).join("");
    const path = samples.map(([value, depth]) => point([curve.scale(value), depth])).join("L");
    // A single sample is visible as a short stroke.
    return path && (samples.length === 1 ? `M${path}h0.1` : `M${path}`);
  });
  const band = visibleRows(track.band ?? [], ([a]) => a[1], range);
  if (track.title === "TOC" && band.length > 0) {
    const lower = band.map(([a]) => point(a)).join("L");
    const upper = band.slice().reverse().map(([, b]) => point(b)).join("L");
    return { paths, band: `M${lower}L${upper}Z` };
  }
  // Fill only the crossover lobe. Interpolate the crossing when a segment changes sign.
  const crossover = band.flatMap(([a, b], i) => {
    const previous = band[i - 1];
    if (!previous) return [];
    const [c, d] = previous;
    const start = c[0] - d[0];
    const end = a[0] - b[0];
    if (start <= 0 && end <= 0) return [];
    if (start >= 0 && end >= 0) return [`M${point(c)}L${point(a)}L${point(b)}L${point(d)}Z`];
    const fraction = start / (start - end);
    const crossing = point([c[0] + (a[0] - c[0]) * fraction, c[1] + (a[1] - c[1]) * fraction]);
    return [start > 0 ? `M${point(c)}L${crossing}L${point(d)}Z` : `M${crossing}L${point(a)}L${point(b)}Z`];
  }).join("");
  return { paths, band: crossover };
}

function depthTicks([from, to]: DepthRange) {
  const rough = (to - from) / 8;
  const power = 10 ** Math.floor(Math.log10(rough));
  const step = (rough / power <= 2 ? 2 : rough / power <= 5 ? 5 : 10) * power;
  const first = Math.ceil(from / step) * step;
  return Array.from({ length: Math.max(0, Math.floor((to - first) / step) + 1) }, (_, i) => first + i * step);
}

export function WellLogTrackViewer({ logs = noLogs, toc, measured = noMeasured, alert, initialDepth, splitPorosity = false }: {
  logs?: readonly LogSample[]; toc: readonly TocSample[]; measured?: readonly MeasuredSample[]; alert?: LogAlert | null;
  initialDepth?: number | undefined;
  splitPorosity?: boolean;
}) {
  const clipId = useId();
  const referenceRows = logs.length ? logs : toc;
  const first = referenceRows[0]?.depth ?? 0;
  const last = referenceRows.at(-1)?.depth ?? first;
  const full: DepthRange = last > first ? [first, last] : [first - 0.5, first + 0.5];
  const [range, setRange] = useState<DepthRange>(() =>
    initialDepth !== undefined && initialDepth > first && initialDepth < last ? [initialDepth, last] : full);
  const [cursorState, setCursor] = useState<{ depth: number; x: number | null } | null>(null);
  const drag = useRef<{ pointer: number; y: number; range: DepthRange } | null>(null);
  const tracks = useMemo(() => getTracks(logs, toc, measured, splitPorosity), [logs, toc, measured, splitPorosity]);
  const width = logs.length ? trackWidth : 620;
  const plotWidth = depthWidth + tracks.length * width;
  const drawings = useMemo(() => tracks.map((track, index) => drawTrack(track, index, width, range)), [tracks, width, range]);
  const span = range[1] - range[0];
  const fullSpan = full[1] - full[0];
  const zoomed = span < fullSpan - fullSpan * 1e-9;
  const y = (value: number) => plotTop + (value - range[0]) / span * plotHeight;
  const cursor = cursorState ? clamp(cursorState.depth, range[0], range[1]) : null;
  const alertVisible = alert && alert.to > range[0] && alert.from < range[1];

  function moveWindow(start: number, length: number) {
    const from = clamp(start, full[0], full[1] - length);
    setRange(length === fullSpan ? full : [from, from + length]);
  }

  function zoom(factor: number) {
    const center = cursor ?? (range[0] + range[1]) / 2;
    const length = clamp(span * factor, Math.min(1, fullSpan), fullSpan);
    moveWindow(center - length * (center - range[0]) / span, length);
  }

  function localPoint(event: PointerEvent<SVGSVGElement>) {
    const transforms = event.currentTarget.getScreenCTM();
    return transforms && new DOMPoint(event.clientX, event.clientY).matrixTransform(transforms.inverse());
  }

  function pointerMove(event: PointerEvent<SVGSVGElement>) {
    const point = localPoint(event);
    if (!point) return;
    if (drag.current?.pointer === event.pointerId) {
      const { y: startY, range: startRange } = drag.current;
      moveWindow(startRange[0] - (point.y - startY) / plotHeight * span, span);
      return;
    }
    const fraction = (point.y - plotTop) / plotHeight;
    setCursor(fraction >= 0 && fraction <= 1
      ? { depth: range[0] + fraction * span, x: point.x >= depthWidth ? point.x : null }
      : null);
  }

  function keyboardDepth(event: KeyboardEvent<SVGSVGElement>) {
    const current = cursor ?? (range[0] + range[1]) / 2;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      setCursor({ depth: clamp(current + (event.key === "ArrowDown" ? 1 : -1) * span / 50, range[0], range[1]), x: null });
    } else if (event.key === "Escape") {
      setCursor(null);
    }
  }

  return (
    <div>
      <div className="log-toolbar">
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Depth controls">
          <button className="button button-secondary" type="button" onClick={() => { zoom(0.55); }} disabled={span <= 1.000001}>
            <Plus size={15} aria-hidden="true" /> Zoom in
          </button>
          <button className="button button-secondary" type="button" onClick={() => { zoom(1 / 0.55); }} disabled={!zoomed}>
            <Minus size={15} aria-hidden="true" /> Zoom out
          </button>
          <button className="button button-secondary" type="button" onClick={() => { moveWindow(range[0] - span * 0.4, span); }}
            disabled={!zoomed || range[0] <= full[0]}>Shallower</button>
          <button className="button button-secondary" type="button" onClick={() => { moveWindow(range[0] + span * 0.4, span); }}
            disabled={!zoomed || range[1] >= full[1] - 1e-8}>Deeper</button>
          <button className="button button-secondary" type="button" onClick={() => { setRange(full); setCursor(null); }} disabled={!zoomed && cursor === null}>
            <Maximize2 size={15} aria-hidden="true" /> Reset depth
          </button>
        </div>
        <div className="log-readout">
          <Crosshair size={16} aria-hidden="true" />
          <span>Depth</span>
          <output aria-label="Cursor depth" aria-live="off" data-testid="depth-readout">
            {cursor === null ? "—" : `${depthFormat.format(cursor)} m`}
          </output>
        </div>
      </div>
      <div className="log-range">
        <span>Visible interval <strong>{depthFormat.format(range[0])}–{depthFormat.format(range[1])} m</strong></span>
        <span>Hover or use the up and down keys to inspect depth. Drag to pan when zoomed.</span>
      </div>
      <div className="log-viewport">
        <svg className="log-chart" style={{ minWidth: logs.length ? 820 : 440 }}
          viewBox={`0 0 ${String(plotWidth)} ${String(plotTop + plotHeight + 1)}`}
          tabIndex={0} role="group" aria-label="Synchronized depth tracks" data-testid="well-log-svg"
          data-zoomed={zoomed}
          onKeyDown={keyboardDepth} onPointerMove={pointerMove}
          onPointerLeave={() => { setCursor(null); }}
          onPointerDown={(event) => {
            const point = localPoint(event);
            if (zoomed && point && point.y >= plotTop && event.button === 0) {
              drag.current = { pointer: event.pointerId, y: point.y, range };
              setCursor(null);
              event.currentTarget.setPointerCapture(event.pointerId);
            }
          }}
          onLostPointerCapture={() => { drag.current = null; }}>
          <defs>
            {tracks.map((track, i) => (
              <clipPath id={`${clipId}-${String(i)}`} key={track.title}>
                <rect x={depthWidth + i * width} y={plotTop} width={width} height={plotHeight} />
              </clipPath>
            ))}
          </defs>
          <text x={depthWidth / 2} y={27} textAnchor="middle" className="log-title">Depth</text>
          <text x={depthWidth / 2} y={49} textAnchor="middle" className="log-axis">MD · m</text>
          <line x1={0} x2={plotWidth} y1={plotTop} y2={plotTop} className="log-grid-strong" />
          {alertVisible && <rect x={depthWidth} width={plotWidth - depthWidth}
            y={y(Math.max(alert.from, range[0]))}
            height={y(Math.min(alert.to, range[1])) - y(Math.max(alert.from, range[0]))}
            className={`log-washout ${alert.severity}`} aria-label={`${alert.severity} washout interval`} />}
          {depthTicks(range).map((tick) => (
            <g key={tick}>
              <line x1={depthWidth} x2={plotWidth} y1={y(tick)} y2={y(tick)} className="log-grid" />
              <text x={depthWidth - 12} y={y(tick)} dy="0.35em" textAnchor="end" className="log-axis">
                {depthFormat.format(tick)}
              </text>
            </g>
          ))}
          {tracks.map((track, index) => {
            const left = depthWidth + index * width;
            const drawing = drawings[index];
            return (
              <g key={track.title} data-testid="well-log-track" aria-label={track.title}>
                <line x1={left} x2={left} y1={0} y2={plotTop + plotHeight} className="log-grid-strong" />
                <text x={left + width / 2} y={27} textAnchor="middle" className="log-title">{track.title}</text>
                <text x={left + width / 2} y={49} textAnchor="middle" className="log-axis">{track.scale}</text>
                <g clipPath={`url(#${clipId}-${String(index)})`}>
                  {[0.25, 0.5, 0.75].map((position) => {
                    const x = left + 8 + position * (width - 16);
                    return <line key={position} x1={x} x2={x} y1={plotTop} y2={plotTop + plotHeight} className="log-grid" />;
                  })}
                  {drawing?.band && <path d={drawing.band} className={track.title === "TOC" ? "interval-band" : "crossover-band"} />}
                  {track.curves.map((curve, i) => (
                    <path key={curve.name} d={drawing?.paths[i]} fill="none" stroke={curve.color}
                      strokeWidth={curve.sampleRadius ? 4 : 1.5} strokeDasharray={curve.dashed ? "5 3" : undefined}
                      strokeLinecap="round" vectorEffect="non-scaling-stroke" />
                  ))}
                </g>
              </g>
            );
          })}
          {cursor !== null && (
            <g pointerEvents="none" data-testid="depth-crosshair">
              <line x1={0} x2={plotWidth} y1={y(cursor)} y2={y(cursor)} className="depth-crosshair" />
              {cursorState?.x != null && (
                <line x1={cursorState.x} x2={cursorState.x} y1={plotTop} y2={plotTop + plotHeight} className="depth-crosshair cursor-guide" />
              )}
              {tracks.flatMap((track, i) => track.curves.map((curve) => {
                const sample = nearest(curve, cursor);
                if (!sample) return null;
                const x = depthWidth + i * width + 8 + curve.scale(sample[0]) * (width - 16);
                return (
                  <circle key={curve.name} cx={x} cy={y(cursor)} r={3.2} fill={curve.color}
                    stroke="var(--color-white)" strokeWidth={1} clipPath={`url(#${clipId}-${String(i)})`} />
                );
              }))}
            </g>
          )}
        </svg>
      </div>
      <div className="log-legend" aria-label="Curve legend and cursor values">
        {tracks.flatMap((track) => track.curves.map((curve) => (
          <span key={curve.name} className="inline-flex items-center gap-1.5">
            <svg width="20" height="10" aria-hidden="true">
              {curve.sampleRadius ? <circle cx={10} cy={5} r={2.5} fill={curve.color} /> :
                <path d="M0 5H20" stroke={curve.color} strokeWidth={2} strokeDasharray={curve.dashed ? "5 3" : undefined} />}
            </svg>
            {curve.name}{cursor !== null && <strong>{nearest(curve, cursor)?.[0].toFixed(2) ?? "—"}</strong>}
          </span>
        )))}
        {logs.length > 0 && !splitPorosity && <span className="legend-band legend-crossover">Density–neutron crossover</span>}
        {toc.length > 0 && <span className="legend-band">90% conformal bands (lower bound, prediction, upper bound)</span>}
        {alert && <span className="legend-band legend-washout capitalize">{alert.severity} washout</span>}
      </div>
    </div>
  );
}
