import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  ShieldAlert,
} from 'lucide-react';
import type { ScanResponse } from '../types/scanner';

interface SecurityReportPanelProps {
  scan: ScanResponse | null;
}

function formatTerminalOutput(scan: ScanResponse): string {
  const lines: string[] = [];
  lines.push('==========================================================');
  lines.push('  MINI NETWORK SCANNER — ADAPTIVE TCP & SERVICE REPORT');
  lines.push('==========================================================');
  lines.push(`Target     : ${scan.target} (${scan.resolvedIp}, IPv${scan.family})`);
  lines.push(`Started    : ${scan.startedAt}`);
  lines.push(
    `Algorithms : order=${scan.telemetry.probeOrder}, timeout=${scan.telemetry.timeoutMode} (SRTT=${scan.telemetry.srttMs}ms, RTO=${scan.telemetry.rtoMs}ms), window=${scan.telemetry.concurrencyMode} (cwnd=${scan.telemetry.cwnd})`
  );
  lines.push(`Throughput : ${scan.telemetry.portsPerSec} ports/sec (${scan.durationMs} ms total)`);
  lines.push('----------------------------------------------------------');

  for (const r of scan.results) {
    if (r.state === 'open') {
      lines.push(`[OPEN]     ${String(r.port).padEnd(5)} ${r.service} (${r.latencyMs} ms)`);
      lines.push(`           Fingerprint: ${r.fingerprint}`);
      lines.push(`           Banner     : ${r.banner || 'No Banner'}`);
      if (r.tls) {
        lines.push(
          `           TLS        : ${r.tls.protocol} | ${r.tls.cipher} | CN=${r.tls.subject} (${r.tls.daysRemaining ?? '?'}d left)`
        );
      }
    } else if (r.state === 'filtered') {
      lines.push(`[FILTERED] ${String(r.port).padEnd(5)} ${r.service} (${r.latencyMs} ms)`);
    } else {
      lines.push(`[CLOSED]   ${String(r.port).padEnd(5)} ${r.service} (${r.latencyMs} ms)`);
    }
  }

  lines.push('----------------------------------------------------------');
  lines.push(`EXPOSURE SCORE: ${scan.exposure.score}/100 (${scan.exposure.rating})`);
  lines.push('');

  for (const f of scan.exposure.findings) {
    const prefix =
      f.severity === 'critical' || f.severity === 'high'
        ? '[!]'
        : f.severity === 'medium' || f.severity === 'info'
          ? '[*]'
          : '[+]';
    lines.push(`${prefix} (+${f.points} pts) ${f.title}`);
    lines.push(`    Fix: ${f.remediation}`);
  }

  lines.push('');
  lines.push(`Finished At: ${scan.finishedAt}`);
  return lines.join('\n');
}

function formatCsvOutput(scan: ScanResponse): string {
  const escape = (v: string | number) => `"${String(v).replace(/"/g, '""')}"`;
  const rows = [
    ['Port', 'Service', 'State', 'LatencyMs', 'Fingerprint', 'Banner', 'TLSProtocol', 'TLSCipher'].join(','),
  ];
  for (const r of scan.results) {
    rows.push(
      [
        r.port,
        escape(r.service),
        r.state,
        r.latencyMs,
        escape(r.fingerprint),
        escape(r.banner),
        escape(r.tls?.protocol ?? ''),
        escape(r.tls?.cipher ?? ''),
      ].join(',')
    );
  }
  return rows.join('\n');
}

export const SecurityReportPanel: React.FC<SecurityReportPanelProps> = ({ scan }) => {
  const [view, setView] = useState<'findings' | 'console'>('findings');
  const [copied, setCopied] = useState(false);

  const consoleText = useMemo(() => (scan ? formatTerminalOutput(scan) : ''), [scan]);

  const handleCopy = async () => {
    if (!consoleText) return;
    try {
      await navigator.clipboard.writeText(consoleText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const triggerDownload = (content: string, ext: 'txt' | 'csv' | 'json', mime: string) => {
    if (!scan) return;
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `scan-${scan.target.replace(/[^a-z0-9.-]/gi, '_')}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      id="security-report"
      aria-label="Exposure report and exports"
      className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-50">
            Weighted Exposure Report
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Itemized security findings, remediation priorities, and structured report exports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center rounded-lg bg-slate-100 p-1 dark:bg-slate-800">
            <button
              type="button"
              onClick={() => setView('findings')}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                view === 'findings'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-300'
              }`}
            >
              Findings
            </button>
            <button
              type="button"
              onClick={() => setView('console')}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                view === 'console'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-300'
              }`}
            >
              Raw Transcript
            </button>
          </div>

          {scan && (
            <>
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </button>
              <button
                type="button"
                onClick={() => triggerDownload(consoleText, 'txt', 'text/plain;charset=utf-8')}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" />
                <span>TXT</span>
              </button>
              <button
                type="button"
                onClick={() => triggerDownload(formatCsvOutput(scan), 'csv', 'text/csv;charset=utf-8')}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" />
                <span>CSV</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerDownload(JSON.stringify(scan, null, 2), 'json', 'application/json;charset=utf-8')
                }
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" />
                <span>JSON</span>
              </button>
            </>
          )}
        </div>
      </div>

      {!scan ? (
        <div className="px-5 py-8 text-sm text-slate-500 dark:text-slate-400">
          Complete a live scan to generate the itemized risk score, remediation advice, and downloadable TXT/CSV/JSON artifacts.
        </div>
      ) : view === 'findings' ? (
        <div className="divide-y divide-slate-100 dark:divide-slate-800">
          {scan.exposure.findings.map((finding, idx) => (
            <div key={`${finding.code}-${idx}`} className="px-5 py-4">
              <div className="flex items-start justify-between gap-4">
                <div className="flex items-start gap-3">
                  {finding.severity === 'critical' || finding.severity === 'high' ? (
                    <ShieldAlert
                      className="mt-0.5 h-4 w-4 shrink-0 text-red-600 dark:text-red-400"
                      aria-hidden="true"
                    />
                  ) : finding.severity === 'medium' || finding.severity === 'info' ? (
                    <AlertTriangle
                      className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400"
                      aria-hidden="true"
                    />
                  ) : (
                    <CheckCircle2
                      className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400"
                      aria-hidden="true"
                    />
                  )}

                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {finding.title}
                    </div>
                    <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
                      {finding.detail}
                    </p>
                    <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-semibold text-slate-700 dark:text-slate-200">
                        Remediation:
                      </span>{' '}
                      {finding.remediation}
                    </p>
                  </div>
                </div>

                <div className="shrink-0 font-mono text-xs font-semibold text-slate-500 tabular-nums dark:text-slate-400">
                  {finding.points > 0 ? `+${finding.points} pts` : '0 pts'}
                </div>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="p-4">
          <pre className="max-h-[420px] overflow-auto rounded-lg bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-100">
            {consoleText}
          </pre>
        </div>
      )}
    </section>
  );
};
