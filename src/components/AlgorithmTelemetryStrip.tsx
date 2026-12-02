import React from 'react';
import type { AlgorithmTelemetry, ExposureSummary, PortScanResult } from '../types/scanner';

interface AlgorithmTelemetryStripProps {
  target: string;
  resolvedIp: string;
  family: 4 | 6;
  telemetry: AlgorithmTelemetry | null;
  results: PortScanResult[];
  exposure: ExposureSummary | null;
  isScanning: boolean;
  durationMs: number | null;
}

export const AlgorithmTelemetryStrip: React.FC<AlgorithmTelemetryStripProps> = ({
  target,
  resolvedIp,
  family,
  telemetry,
  results,
  exposure,
  isScanning,
  durationMs,
}) => {
  const openCount = results.filter((r) => r.state === 'open').length;
  const closedCount = results.filter((r) => r.state === 'closed').length;
  const filteredCount = results.filter((r) => r.state === 'filtered').length;

  const totalPorts = telemetry?.totalPorts ?? results.length;
  const scannedCount = telemetry?.scannedCount ?? results.length;
  const progressPct = totalPorts > 0 ? Math.min(100, Math.round((scannedCount / totalPorts) * 100)) : 0;

  const exposureColor =
    !exposure
      ? 'text-slate-500 dark:text-slate-400'
      : exposure.score >= 45
        ? 'text-red-600 dark:text-red-400'
        : exposure.score >= 20
          ? 'text-amber-600 dark:text-amber-400'
          : 'text-emerald-600 dark:text-emerald-400';

  return (
    <section
      aria-label="Live algorithm telemetry"
      className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900"
    >
      {/* Live Stream Progress Bar */}
      <div className="h-1 w-full bg-slate-100 dark:bg-slate-800">
        <div
          className={`h-full transition-all duration-150 ${
            isScanning ? 'bg-sky-500' : scannedCount > 0 ? 'bg-emerald-500' : 'bg-transparent'
          }`}
          style={{ width: `${progressPct}%` }}
        />
      </div>

      <div className="grid grid-cols-2 divide-y divide-slate-200 sm:grid-cols-5 sm:divide-x sm:divide-y-0 dark:divide-slate-800">
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Resolved Host
          </div>
          <div className="mt-1 truncate font-mono text-base font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {resolvedIp || '—'}
          </div>
          <div className="mt-0.5 truncate text-xs text-slate-500 dark:text-slate-400">
            {resolvedIp ? `${target} · IPv${family}` : 'Awaiting DNS resolution'}
          </div>
        </div>

        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Port States
          </div>
          <div className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            <span className="text-emerald-600 dark:text-emerald-400">{openCount} Open</span>
            <span className="mx-1.5 text-slate-400">/</span>
            <span>{scannedCount}</span>
          </div>
          <div className="mt-0.5 font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {closedCount} Closed · {filteredCount} Filtered
          </div>
        </div>

        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            RFC 6298 RTT / RTO
          </div>
          <div className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {telemetry ? `${telemetry.srttMs} ms` : '—'}
          </div>
          <div className="mt-0.5 font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {telemetry
              ? `RTO ${telemetry.rtoMs} ms · Var ${telemetry.rttvarMs} ms`
              : 'Adaptive timeout'}
          </div>
        </div>

        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            AIMD Window &amp; Speed
          </div>
          <div className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {telemetry ? `${telemetry.portsPerSec} ports/s` : '—'}
          </div>
          <div className="mt-0.5 font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {telemetry
              ? `cwnd=${telemetry.cwnd} · Wave ${telemetry.waveIndex}${durationMs ? ` · ${durationMs}ms` : ''}`
              : 'Dynamic concurrency'}
          </div>
        </div>

        <div className="col-span-2 px-5 py-4 sm:col-span-1">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Exposure Index
          </div>
          <div className={`mt-1 font-mono text-base font-semibold tabular-nums ${exposureColor}`}>
            {exposure ? `${exposure.score} / 100 (${exposure.rating})` : isScanning ? 'Evaluating...' : '—'}
          </div>
          <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            {exposure
              ? `${exposure.findings.length} finding${exposure.findings.length === 1 ? '' : 's'} weighted`
              : 'Weighted rule engine'}
          </div>
        </div>
      </div>
    </section>
  );
};
