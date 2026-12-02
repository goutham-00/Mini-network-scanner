import React from 'react';
import { CheckCircle2, Lock, ShieldAlert, XCircle } from 'lucide-react';
import type { AlgorithmTelemetry, PortScanResult } from '../types/scanner';

interface PortInspectorPanelProps {
  result: PortScanResult | null;
  telemetry: AlgorithmTelemetry | null;
}

export const PortInspectorPanel: React.FC<PortInspectorPanelProps> = ({ result, telemetry }) => {
  if (!result) {
    return (
      <section
        aria-label="Port and protocol inspector"
        className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
      >
        <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-50">
          Deep Port Inspector
        </h2>
        <p className="mt-2 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
          Select any scanned port from the matrix or table to inspect its raw service banner, TLS certificate chain, HTTP security headers, and RTT metrics.
        </p>
      </section>
    );
  }

  const srtt = telemetry?.srttMs ?? result.latencyMs;
  const rttDelta = result.latencyMs - srtt;

  return (
    <section
      aria-label="Port and protocol inspector"
      className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
    >
      <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-3.5 dark:border-slate-800">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-50">
            Port <span className="font-mono tabular-nums">{result.port}</span> · {result.service}
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            {result.reason}
          </p>
        </div>
        <span
          className={`font-mono text-xs font-semibold uppercase ${
            result.state === 'open'
              ? 'text-emerald-600 dark:text-emerald-400'
              : result.state === 'filtered'
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-slate-500 dark:text-slate-400'
          }`}
        >
          {result.state}
        </span>
      </div>

      {/* RTT & RTO Metrics */}
      <div className="mt-3 grid grid-cols-3 divide-x divide-slate-200 rounded-lg border border-slate-200 bg-slate-50 text-xs dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-950">
        <div className="px-3 py-2.5">
          <div className="text-[11px] text-slate-500 dark:text-slate-400">Probe RTT</div>
          <div className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {result.latencyMs} ms
          </div>
        </div>
        <div className="px-3 py-2.5">
          <div className="text-[11px] text-slate-500 dark:text-slate-400">vs SRTT</div>
          <div className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {rttDelta >= 0 ? `+${rttDelta}` : rttDelta} ms
          </div>
        </div>
        <div className="px-3 py-2.5">
          <div className="text-[11px] text-slate-500 dark:text-slate-400">RTO Limit</div>
          <div className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {result.rtoUsedMs} ms
          </div>
        </div>
      </div>

      {/* Service Fingerprint & Raw Banner */}
      <div className="mt-4 space-y-2">
        <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
          Captured Banner &amp; Fingerprint
        </div>
        <div className="rounded-lg bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-100 break-all">
          {result.state === 'open' ? result.banner || 'No Banner' : 'No application payload (port not open)'}
        </div>
      </div>

      {/* TLS Certificate Details */}
      {result.tls && (
        <div className="mt-4 space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
            <Lock className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
            <span>TLS Handshake &amp; Certificate</span>
          </div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Protocol</dt>
              <dd className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {result.tls.protocol}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Cipher Suite</dt>
              <dd className="truncate font-mono text-slate-900 dark:text-slate-100" title={result.tls.cipher}>
                {result.tls.cipher}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Subject CN</dt>
              <dd className="truncate font-mono text-slate-900 dark:text-slate-100">
                {result.tls.subject}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Issuer</dt>
              <dd className="truncate text-slate-900 dark:text-slate-100">
                {result.tls.issuer}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Expiry</dt>
              <dd
                className={`font-mono font-semibold tabular-nums ${
                  result.tls.daysRemaining !== null && result.tls.daysRemaining <= 14
                    ? 'text-red-600 dark:text-red-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {result.tls.daysRemaining !== null
                  ? `${result.tls.daysRemaining} days left`
                  : result.tls.validTo || 'Unknown'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Trust Chain</dt>
              <dd className="text-slate-900 dark:text-slate-100">
                {result.tls.selfSigned ? (
                  <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400">
                    <ShieldAlert className="h-3.5 w-3.5" /> Self-Signed
                  </span>
                ) : (
                  'CA Signed'
                )}
              </dd>
            </div>
          </dl>
        </div>
      )}

      {/* HTTP Security Header Audit */}
      {result.http && (
        <div className="mt-4 space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800">
          <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
            HTTP Security Headers Audit
          </div>
          <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
            {result.http.statusLine} · Server: {result.http.serverHeader}
          </div>
          <div className="grid grid-cols-2 gap-2 pt-1 text-xs">
            {(
              [
                { label: 'HSTS', active: result.http.securityHeaders.hsts },
                { label: 'CSP', active: result.http.securityHeaders.csp },
                { label: 'X-Frame-Options', active: result.http.securityHeaders.xFrameOptions },
                { label: 'X-Content-Type', active: result.http.securityHeaders.xContentTypeOptions },
              ] as const
            ).map((hdr) => (
              <div
                key={hdr.label}
                className="flex items-center justify-between rounded-md border border-slate-200 px-2.5 py-1.5 dark:border-slate-800"
              >
                <span className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  {hdr.label}
                </span>
                {hdr.active ? (
                  <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2 className="h-3 w-3" /> Set
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-400">
                    <XCircle className="h-3 w-3" /> Missing
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
