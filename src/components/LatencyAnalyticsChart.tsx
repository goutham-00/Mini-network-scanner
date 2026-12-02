import React, { useMemo } from 'react';
import type { AlgorithmTelemetry, PortScanResult } from '../types/scanner';

interface LatencyAnalyticsChartProps {
  results: PortScanResult[];
  telemetry: AlgorithmTelemetry | null;
  selectedPort: number | null;
  onSelectPort: (result: PortScanResult) => void;
}

export const LatencyAnalyticsChart: React.FC<LatencyAnalyticsChartProps> = ({
  results,
  telemetry,
  selectedPort,
  onSelectPort,
}) => {
  const sorted = useMemo(() => [...results].sort((a, b) => a.port - b.port), [results]);

  const maxRtt = useMemo(() => {
    const rtts = sorted.map((r) => r.latencyMs);
    const rto = telemetry?.rtoMs ?? 0;
    return Math.max(100, rto, ...rtts);
  }, [sorted, telemetry?.rtoMs]);

  const chartHeight = 148;
  const chartWidth = 420;
  const padTop = 14;
  const padBottom = 22;
  const innerHeight = chartHeight - padTop - padBottom;

  const srttY =
    telemetry && maxRtt > 0
      ? padTop + innerHeight - Math.min(1, telemetry.srttMs / maxRtt) * innerHeight
      : null;

  const rtoY =
    telemetry && maxRtt > 0
      ? padTop + innerHeight - Math.min(1, telemetry.rtoMs / maxRtt) * innerHeight
      : null;

  return (
    <section
      aria-label="RTT Latency Analytics"
      className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
    >
      <div className="flex items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-50">
            RTT Latency &amp; Adaptive RTO Curve
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Per-port response time vs RFC 6298 smoothed RTT and timeout threshold.
          </p>
        </div>
        {telemetry && (
          <span className="font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
            Max {maxRtt} ms
          </span>
        )}
      </div>

      {sorted.length === 0 ? (
        <div className="py-10 text-center text-xs text-slate-500 dark:text-slate-400">
          Latency telemetry plots live here once port probes begin returning.
        </div>
      ) : (
        <div className="mt-3">
          <svg
            viewBox={`0 0 ${chartWidth} ${chartHeight}`}
            className="h-40 w-full overflow-visible"
            role="img"
            aria-label="Port round-trip latency bar chart"
          >
            {/* Baseline */}
            <line
              x1="0"
              y1={padTop + innerHeight}
              x2={chartWidth}
              y2={padTop + innerHeight}
              stroke="currentColor"
              strokeWidth="1"
              className="text-slate-200 dark:text-slate-800"
            />

            {/* Bars */}
            {sorted.map((item, index) => {
              const slotWidth = chartWidth / sorted.length;
              const barWidth = Math.max(2, Math.min(18, slotWidth * 0.68));
              const x = index * slotWidth + (slotWidth - barWidth) / 2;
              const barHeight = Math.max(3, (item.latencyMs / maxRtt) * innerHeight);
              const y = padTop + innerHeight - barHeight;
              const isSelected = selectedPort === item.port;

              let barFill = 'fill-slate-400 dark:fill-slate-600';
              if (item.state === 'open') barFill = 'fill-emerald-500 dark:fill-emerald-400';
              else if (item.state === 'filtered') barFill = 'fill-amber-500 dark:fill-amber-400';

              return (
                <g
                  key={item.port}
                  onClick={() => onSelectPort(item)}
                  className="cursor-pointer"
                >
                  <title>{`Port ${item.port} (${item.state.toUpperCase()}): ${item.latencyMs} ms`}</title>
                  <rect
                    x={x}
                    y={y}
                    width={barWidth}
                    height={barHeight}
                    rx={1.5}
                    className={`${barFill} ${isSelected ? 'stroke-sky-400 stroke-2' : ''}`}
                  />
                </g>
              );
            })}

            {/* SRTT Line */}
            {srttY !== null && (
              <g>
                <line
                  x1="0"
                  y1={srttY}
                  x2={chartWidth}
                  y2={srttY}
                  stroke="currentColor"
                  strokeWidth="1.25"
                  strokeDasharray="4 3"
                  className="text-sky-500"
                />
                <text
                  x={chartWidth - 2}
                  y={Math.max(10, srttY - 4)}
                  textAnchor="end"
                  className="fill-sky-600 font-mono text-[9px] font-semibold dark:fill-sky-400"
                >
                  SRTT {telemetry?.srttMs}ms
                </text>
              </g>
            )}

            {/* RTO Line */}
            {rtoY !== null && (
              <g>
                <line
                  x1="0"
                  y1={rtoY}
                  x2={chartWidth}
                  y2={rtoY}
                  stroke="currentColor"
                  strokeWidth="1"
                  strokeDasharray="2 3"
                  className="text-amber-500"
                />
                <text
                  x="2"
                  y={Math.max(10, rtoY - 4)}
                  textAnchor="start"
                  className="fill-amber-600 font-mono text-[9px] font-semibold dark:fill-amber-400"
                >
                  RTO {telemetry?.rtoMs}ms
                </text>
              </g>
            )}
          </svg>

          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
            <div className="flex items-center gap-3">
              <span className="text-emerald-600 dark:text-emerald-400 font-medium">Green: Open</span>
              <span className="text-slate-500 dark:text-slate-400 font-medium">Gray: Closed</span>
              <span className="text-amber-600 dark:text-amber-400 font-medium">Amber: Filtered</span>
            </div>
            <span className="font-mono tabular-nums">{sorted.length} samples</span>
          </div>
        </div>
      )}
    </section>
  );
};
