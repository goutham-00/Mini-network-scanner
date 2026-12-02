import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpDown,
  CheckCircle2,
  Clock,
  Search,
  ShieldAlert,
  Terminal,
  XCircle,
} from 'lucide-react';
import type { PortScanResult, PortState } from '../types/scanner';

interface PortMatrixAndTableProps {
  queuedPorts: number[];
  results: PortScanResult[];
  isScanning: boolean;
  selectedPort: number | null;
  onSelectPort: (result: PortScanResult) => void;
  onRunDefaultScan: () => void;
}

type StateFilter = 'all' | 'open' | 'closed' | 'filtered';
type SortKey = 'port' | 'latency' | 'state';

function getPortRiskMeta(result: PortScanResult): {
  label: string;
  tone: 'critical' | 'high' | 'medium' | 'safe';
} {
  if (result.state !== 'open') {
    return { label: result.state === 'filtered' ? 'Filtered' : 'Closed', tone: 'safe' };
  }
  if ([23, 2375, 6379, 27017].includes(result.port)) {
    return { label: 'Critical', tone: 'critical' };
  }
  if ([445, 3306, 3389, 5432, 5900, 9200].includes(result.port)) {
    return { label: 'High Risk', tone: 'high' };
  }
  if ([21, 22, 80, 8000, 8080, 8888].includes(result.port)) {
    return { label: 'Review', tone: 'medium' };
  }
  return { label: 'Standard', tone: 'safe' };
}

function renderStateCell(state: PortState) {
  if (state === 'open') {
    return (
      <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-emerald-600 dark:text-emerald-400">
        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>OPEN</span>
      </span>
    );
  }
  if (state === 'filtered') {
    return (
      <span className="inline-flex items-center gap-1.5 font-mono text-xs font-medium text-amber-600 dark:text-amber-400">
        <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>FILTERED</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-xs font-medium text-slate-500 dark:text-slate-400">
      <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>CLOSED</span>
    </span>
  );
}

export const PortMatrixAndTable: React.FC<PortMatrixAndTableProps> = ({
  queuedPorts,
  results,
  isScanning,
  selectedPort,
  onSelectPort,
  onRunDefaultScan,
}) => {
  const [filter, setFilter] = useState<StateFilter>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [sortBy, setSortBy] = useState<SortKey>('port');
  const [sortAsc, setSortAsc] = useState(true);

  const resultByPort = useMemo(() => {
    const map = new Map<number, PortScanResult>();
    for (const r of results) {
      map.set(r.port, r);
    }
    return map;
  }, [results]);

  const sortedMatrixPorts = useMemo(() => {
    const base = queuedPorts.length > 0 ? queuedPorts : results.map((r) => r.port);
    return Array.from(new Set(base)).sort((a, b) => a - b);
  }, [queuedPorts, results]);

  const counts = useMemo(() => {
    const open = results.filter((r) => r.state === 'open').length;
    const filtered = results.filter((r) => r.state === 'filtered').length;
    const closed = results.filter((r) => r.state === 'closed').length;
    return { all: results.length, open, closed, filtered };
  }, [results]);

  const visibleResults = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    const filteredList = results.filter((r) => {
      if (filter !== 'all' && r.state !== filter) return false;
      if (!q) return true;
      return (
        String(r.port).includes(q) ||
        r.service.toLowerCase().includes(q) ||
        r.fingerprint.toLowerCase().includes(q) ||
        r.banner.toLowerCase().includes(q)
      );
    });

    const stateOrder: Record<PortState, number> = { open: 0, filtered: 1, closed: 2 };
    filteredList.sort((a, b) => {
      let cmp = 0;
      if (sortBy === 'port') cmp = a.port - b.port;
      else if (sortBy === 'latency') cmp = a.latencyMs - b.latencyMs;
      else cmp = stateOrder[a.state] - stateOrder[b.state];
      return sortAsc ? cmp : -cmp;
    });

    return filteredList;
  }, [results, filter, searchTerm, sortBy, sortAsc]);

  const handleToggleSort = (key: SortKey) => {
    if (sortBy === key) {
      setSortAsc((prev) => !prev);
    } else {
      setSortBy(key);
      setSortAsc(true);
    }
  };

  return (
    <div id="port-matrix" className="space-y-6">
      {/* Live Port Heatmap Matrix */}
      {sortedMatrixPorts.length > 0 && (
        <section
          aria-label="Live port state matrix"
          className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-50">
                Live Port State Matrix
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Real-time probe grid updating as concurrent TCP waves complete. Click any tile to inspect.
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs text-slate-600 dark:text-slate-300">
              <span>Open: {counts.open}</span>
              <span aria-hidden="true">·</span>
              <span>Closed: {counts.closed}</span>
              <span aria-hidden="true">·</span>
              <span>Filtered: {counts.filtered}</span>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-5 gap-1.5 sm:grid-cols-8 md:grid-cols-10">
            {sortedMatrixPorts.map((port) => {
              const res = resultByPort.get(port);
              const isSelected = selectedPort === port;

              let tileClass =
                'border-slate-200 bg-slate-100 text-slate-500 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-500';
              if (res?.state === 'open') {
                tileClass =
                  'border-emerald-500/60 bg-emerald-50 text-emerald-800 dark:border-emerald-500/50 dark:bg-emerald-950/60 dark:text-emerald-300';
              } else if (res?.state === 'filtered') {
                tileClass =
                  'border-amber-500/60 bg-amber-50 text-amber-800 dark:border-amber-500/50 dark:bg-amber-950/50 dark:text-amber-300';
              } else if (res?.state === 'closed') {
                tileClass =
                  'border-slate-200 bg-white text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400';
              }

              return (
                <button
                  key={port}
                  type="button"
                  disabled={!res}
                  onClick={() => res && onSelectPort(res)}
                  title={res ? `Port ${port} (${res.service}): ${res.state.toUpperCase()} in ${res.latencyMs}ms` : `Port ${port}: Pending`}
                  className={`rounded-md border px-2 py-1.5 text-center font-mono text-xs font-semibold tabular-nums transition-colors ${tileClass} ${
                    isSelected ? 'ring-2 ring-sky-500 ring-offset-1 dark:ring-offset-slate-900' : ''
                  } disabled:cursor-default`}
                >
                  {port}
                </button>
              );
            })}
          </div>
        </section>
      )}

      {/* High-Density Results Table */}
      <section
        aria-label="Port scan results table"
        className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-50">
              Discovered Services &amp; Fingerprints
            </h2>
            <div className="relative">
              <Search
                aria-hidden="true"
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
              />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Filter port or banner..."
                className="w-44 rounded-lg border border-slate-200 bg-slate-50 py-1.5 pr-2.5 pl-8 text-xs text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
          </div>

          <div className="inline-flex items-center rounded-lg bg-slate-100 p-1 dark:bg-slate-800">
            {(
              [
                { id: 'all', label: `All (${counts.all})` },
                { id: 'open', label: `Open (${counts.open})` },
                { id: 'closed', label: `Closed (${counts.closed})` },
                { id: 'filtered', label: `Filtered (${counts.filtered})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                  filter === tab.id
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-300'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {results.length === 0 && !isScanning ? (
          <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
            <Terminal className="h-8 w-8 text-slate-400" aria-hidden="true" />
            <h3 className="mt-3 font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              No active scan results yet
            </h3>
            <p className="mt-1 max-w-md text-sm text-slate-500 dark:text-slate-400">
              Enter any public domain or IP above and launch an adaptive TCP scan to inspect open services, TLS certificates, HTTP security headers, and DNS records.
            </p>
            <button
              type="button"
              onClick={onRunDefaultScan}
              className="mt-4 rounded-lg bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-sky-700"
            >
              Run Live Scan on scanme.nmap.org
            </button>
          </div>
        ) : results.length === 0 && isScanning ? (
          <div className="divide-y divide-slate-100 dark:divide-slate-800" aria-busy="true">
            {Array.from({ length: 6 }).map((_, idx) => (
              <div key={idx} className="grid grid-cols-12 items-center gap-3 px-5 py-3 animate-pulse">
                <div className="col-span-2 h-4 rounded bg-slate-200 dark:bg-slate-800" />
                <div className="col-span-3 h-4 rounded bg-slate-200 dark:bg-slate-800" />
                <div className="col-span-2 h-4 rounded bg-slate-200 dark:bg-slate-800" />
                <div className="col-span-3 h-4 rounded bg-slate-200 dark:bg-slate-800" />
                <div className="col-span-2 h-4 rounded bg-slate-200 dark:bg-slate-800" />
              </div>
            ))}
          </div>
        ) : visibleResults.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
            No scanned ports match the active filter.
          </div>
        ) : (
          <div className="max-h-[460px] overflow-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead className="sticky top-0 z-10 border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300">
                <tr>
                  <th className="py-2.5 pl-5 pr-3">
                    <button
                      type="button"
                      onClick={() => handleToggleSort('port')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-white"
                    >
                      <span>Port</span>
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5">Service &amp; Fingerprint</th>
                  <th className="px-3 py-2.5">
                    <button
                      type="button"
                      onClick={() => handleToggleSort('state')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-white"
                    >
                      <span>State</span>
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => handleToggleSort('latency')}
                      className="inline-flex items-center justify-end gap-1 hover:text-slate-900 dark:hover:text-white"
                    >
                      <span>RTT</span>
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5">Banner / TLS / HTTP</th>
                  <th className="py-2.5 pl-3 pr-5 text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {visibleResults.map((row) => {
                  const isSelected = selectedPort === row.port;
                  const risk = getPortRiskMeta(row);

                  return (
                    <tr
                      key={row.port}
                      onClick={() => onSelectPort(row)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-sky-50/80 dark:bg-sky-950/40'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-2.5 pl-5 pr-3 font-mono text-xs font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                        {row.port}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                          {row.service}
                        </div>
                        {row.state === 'open' && row.fingerprint !== row.service && (
                          <div className="max-w-[200px] truncate font-mono text-[11px] text-sky-700 dark:text-sky-400">
                            {row.fingerprint}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">{renderStateCell(row.state)}</td>
                      <td className="px-3 py-2.5 text-right font-mono text-xs text-slate-600 tabular-nums dark:text-slate-400">
                        {row.latencyMs} ms
                      </td>
                      <td className="max-w-[260px] truncate px-3 py-2.5 font-mono text-xs text-slate-600 dark:text-slate-300">
                        {row.state === 'open' ? row.banner || 'No Banner' : row.reason}
                      </td>
                      <td className="py-2.5 pl-3 pr-5 text-right whitespace-nowrap">
                        {risk.tone === 'critical' || risk.tone === 'high' ? (
                          <span className="inline-flex items-center justify-end gap-1 text-xs font-semibold text-red-600 dark:text-red-400">
                            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{risk.label}</span>
                          </span>
                        ) : risk.tone === 'medium' ? (
                          <span className="inline-flex items-center justify-end gap-1 text-xs font-semibold text-amber-600 dark:text-amber-400">
                            <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{risk.label}</span>
                          </span>
                        ) : (
                          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                            {risk.label}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
