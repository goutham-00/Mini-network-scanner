import React from 'react';
import { CheckCircle2, Globe, Mail, Server, ShieldAlert } from 'lucide-react';
import type { DnsReconResult } from '../types/scanner';

interface DnsReconPanelProps {
  recon: DnsReconResult | null;
  isLoading: boolean;
}

export const DnsReconPanel: React.FC<DnsReconPanelProps> = ({ recon, isLoading }) => {
  return (
    <section
      id="dns-recon"
      aria-label="DNS and domain reconnaissance"
      className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
        <div>
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-50">
            DNS &amp; Infrastructure Reconnaissance
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Live resolution of A, AAAA, PTR, NS, MX, CNAME, SPF, and DMARC records for the target host.
          </p>
        </div>

        {recon && (
          <span className="font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
            Resolved in {recon.lookupMs} ms
          </span>
        )}
      </div>

      {isLoading && !recon ? (
        <div className="grid grid-cols-1 gap-4 pt-5 md:grid-cols-3 animate-pulse">
          <div className="h-24 rounded-lg bg-slate-100 dark:bg-slate-800" />
          <div className="h-24 rounded-lg bg-slate-100 dark:bg-slate-800" />
          <div className="h-24 rounded-lg bg-slate-100 dark:bg-slate-800" />
        </div>
      ) : !recon ? (
        <div className="py-8 text-sm text-slate-500 dark:text-slate-400">
          Run a scan to inspect the target&apos;s DNS topology, reverse PTR pointer, and email authentication posture.
        </div>
      ) : (
        <div className="mt-5 grid grid-cols-1 gap-5 md:grid-cols-3">
          {/* Address & Reverse DNS */}
          <div className="rounded-lg border border-slate-200 bg-slate-50/60 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
              <Globe className="h-4 w-4 text-sky-600 dark:text-sky-400" aria-hidden="true" />
              <span>IP &amp; Reverse PTR</span>
            </div>

            <dl className="mt-3 space-y-2.5 text-xs">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">A (IPv4)</dt>
                <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                  {recon.aRecords.length > 0 ? recon.aRecords.join(', ') : 'None'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">AAAA (IPv6)</dt>
                <dd className="mt-0.5 break-all font-mono text-slate-900 dark:text-slate-100">
                  {recon.aaaaRecords.length > 0 ? recon.aaaaRecords.join(', ') : 'None'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Reverse PTR ({recon.resolvedIp})</dt>
                <dd className="mt-0.5 break-all font-mono text-slate-900 dark:text-slate-100">
                  {recon.ptrRecords.length > 0 ? recon.ptrRecords.join(', ') : 'No PTR record'}
                </dd>
              </div>
              {recon.cnameRecords.length > 0 && (
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">CNAME</dt>
                  <dd className="mt-0.5 break-all font-mono text-slate-900 dark:text-slate-100">
                    {recon.cnameRecords.join(', ')}
                  </dd>
                </div>
              )}
            </dl>
          </div>

          {/* Nameservers & Mail Exchange */}
          <div className="rounded-lg border border-slate-200 bg-slate-50/60 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
              <Server className="h-4 w-4 text-sky-600 dark:text-sky-400" aria-hidden="true" />
              <span>Nameservers &amp; MX Routing</span>
            </div>

            <dl className="mt-3 space-y-2.5 text-xs">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Authoritative NS</dt>
                <dd className="mt-0.5 space-y-0.5 font-mono text-slate-900 dark:text-slate-100">
                  {recon.nsRecords.length > 0
                    ? recon.nsRecords.slice(0, 4).map((ns) => <div key={ns}>{ns}</div>)
                    : 'None'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">MX Records</dt>
                <dd className="mt-0.5 space-y-0.5 font-mono text-slate-900 dark:text-slate-100">
                  {recon.mxRecords.length > 0
                    ? recon.mxRecords.slice(0, 4).map((mx) => (
                        <div key={`${mx.priority}-${mx.exchange}`}>
                          [{mx.priority}] {mx.exchange}
                        </div>
                      ))
                    : 'No MX records'}
                </dd>
              </div>
            </dl>
          </div>

          {/* Email Security & TXT Records */}
          <div className="rounded-lg border border-slate-200 bg-slate-50/60 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
              <Mail className="h-4 w-4 text-sky-600 dark:text-sky-400" aria-hidden="true" />
              <span>SPF, DMARC &amp; TXT Posture</span>
            </div>

            <div className="mt-3 space-y-2.5 text-xs">
              <div className="flex items-start justify-between gap-2">
                <span className="text-slate-600 dark:text-slate-300">SPF Policy</span>
                {recon.spfRecord ? (
                  <span className="inline-flex items-center gap-1 font-semibold text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2 className="h-3.5 w-3.5" /> Configured
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 font-medium text-amber-600 dark:text-amber-400">
                    <ShieldAlert className="h-3.5 w-3.5" /> Missing
                  </span>
                )}
              </div>
              {recon.spfRecord && (
                <div className="rounded bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-100 break-all">
                  {recon.spfRecord}
                </div>
              )}

              <div className="flex items-start justify-between gap-2 pt-1">
                <span className="text-slate-600 dark:text-slate-300">DMARC Policy</span>
                {recon.dmarcRecord ? (
                  <span className="inline-flex items-center gap-1 font-semibold text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2 className="h-3.5 w-3.5" /> Configured
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 font-medium text-amber-600 dark:text-amber-400">
                    <ShieldAlert className="h-3.5 w-3.5" /> Missing
                  </span>
                )}
              </div>
              {recon.dmarcRecord && (
                <div className="rounded bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-100 break-all">
                  {recon.dmarcRecord}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
