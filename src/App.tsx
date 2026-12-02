import React, { useEffect, useRef, useState } from 'react';
import { AlertCircle, History, Trash2 } from 'lucide-react';
import { AlgorithmTelemetryStrip } from './components/AlgorithmTelemetryStrip';
import { DnsReconPanel } from './components/DnsReconPanel';
import { Header } from './components/Header';
import { LatencyAnalyticsChart } from './components/LatencyAnalyticsChart';
import { PortInspectorPanel } from './components/PortInspectorPanel';
import { PortMatrixAndTable } from './components/PortMatrixAndTable';
import { SecurityReportPanel } from './components/SecurityReportPanel';
import { TargetControlBar } from './components/TargetControlBar';
import { PORT_PROFILES, parsePortExpression } from './data/portsCatalog';
import type {
  AlgorithmTelemetry,
  ConcurrencyMode,
  DnsReconResult,
  PortScanResult,
  ProbeOrderMode,
  ScanResponse,
  ScanStreamEvent,
  TimeoutMode,
} from './types/scanner';

export default function App() {
  const [theme, setTheme] = useState<'light' | 'dark'>('dark');
  const [target, setTarget] = useState<string>('scanme.nmap.org');
  const [profileId, setProfileId] = useState<'top20' | 'top50' | 'web' | 'infra' | 'custom'>('top20');
  const [customExpression, setCustomExpression] = useState<string>('21-25, 80, 443, 3306, 8080, 8443');
  const [timeoutMs, setTimeoutMs] = useState<number>(1200);
  const [probeOrder, setProbeOrder] = useState<ProbeOrderMode>('randomized');
  const [timeoutMode, setTimeoutMode] = useState<TimeoutMode>('adaptive');
  const [concurrencyMode, setConcurrencyMode] = useState<ConcurrencyMode>('aimd');
  const [deepInspect, setDeepInspect] = useState<boolean>(true);

  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [isReconLoading, setIsReconLoading] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [liveTargetInfo, setLiveTargetInfo] = useState<{
    target: string;
    resolvedIp: string;
    family: 4 | 6;
  }>({ target: '', resolvedIp: '', family: 4 });
  const [queuedPorts, setQueuedPorts] = useState<number[]>([]);
  const [liveResults, setLiveResults] = useState<PortScanResult[]>([]);
  const [liveTelemetry, setLiveTelemetry] = useState<AlgorithmTelemetry | null>(null);
  const [completedScan, setCompletedScan] = useState<ScanResponse | null>(null);
  const [selectedResult, setSelectedResult] = useState<PortScanResult | null>(null);
  const [dnsRecon, setDnsRecon] = useState<DnsReconResult | null>(null);
  const [history, setHistory] = useState<ScanResponse[]>([]);

  const targetInputRef = useRef<HTMLInputElement | null>(null);
  const abortControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [theme]);

  const startLiveScan = async (overrideTarget?: string) => {
    const cleanTarget = (overrideTarget ?? target).trim();
    if (!cleanTarget) {
      setErrorMessage('Enter a public domain or IP address before launching a scan.');
      return;
    }

    const activeProfile = PORT_PROFILES.find((p) => p.id === profileId) ?? PORT_PROFILES[0];
    const ports =
      profileId === 'custom'
        ? parsePortExpression(customExpression, 150)
        : activeProfile.ports;

    if (ports.length === 0) {
      setErrorMessage('Enter at least one valid TCP port or range (e.g. 20-25, 80, 443).');
      return;
    }

    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }

    const controller = new AbortController();
    abortControllerRef.current = controller;

    setErrorMessage(null);
    setIsScanning(true);
    setIsReconLoading(true);
    setCompletedScan(null);
    setSelectedResult(null);
    setLiveResults([]);
    setQueuedPorts(ports);
    setLiveTelemetry(null);
    setDnsRecon(null);

    // Fire DNS & infrastructure recon in parallel
    fetch('/api/recon', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: cleanTarget }),
      signal: controller.signal,
    })
      .then(async (res) => {
        if (!res.ok) return;
        const data = (await res.json()) as DnsReconResult;
        setDnsRecon(data);
      })
      .catch(() => {
        // Ignore abort / recon errors; primary scan reports target errors
      })
      .finally(() => {
        setIsReconLoading(false);
      });

    try {
      const response = await fetch('/api/scan/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: cleanTarget,
          ports,
          timeoutMs,
          probeOrder,
          timeoutMode,
          concurrencyMode,
          deepInspect,
        }),
        signal: controller.signal,
      });

      if (!response.ok || !response.body) {
        const errPayload = (await response.json().catch(() => ({}))) as { error?: string };
        setErrorMessage(errPayload.error ?? 'Scan request failed. Check your target and retry.');
        setIsScanning(false);
        return;
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';

        for (const rawLine of lines) {
          const line = rawLine.trim();
          if (!line) continue;

          const event = JSON.parse(line) as ScanStreamEvent;
          if (event.type === 'init') {
            setLiveTargetInfo({
              target: event.target,
              resolvedIp: event.resolvedIp,
              family: event.family,
            });
            setQueuedPorts(event.ports);
            setLiveTelemetry(event.telemetry);
          } else if (event.type === 'port_result') {
            setLiveResults((prev) => [...prev, event.result]);
            setSelectedResult((prev) => prev ?? (event.result.state === 'open' ? event.result : null));
          } else if (event.type === 'wave_metrics') {
            setLiveTelemetry(event.telemetry);
          } else if (event.type === 'complete') {
            setCompletedScan(event.scan);
            setLiveResults(event.scan.results);
            setLiveTelemetry(event.scan.telemetry);
            setSelectedResult((prev) => {
              if (prev) {
                return event.scan.results.find((r) => r.port === prev.port) ?? prev;
              }
              return (
                event.scan.results.find((r) => r.state === 'open') ??
                event.scan.results[0] ??
                null
              );
            });
            setHistory((prev) => [event.scan, ...prev].slice(0, 8));
          } else if (event.type === 'error') {
            setErrorMessage(event.error);
          }
        }
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return;
      }
      setErrorMessage('Connection to the scanner backend was interrupted. Please retry.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleCancelScan = () => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
      abortControllerRef.current = null;
    }
    setIsScanning(false);
    setIsReconLoading(false);
  };

  const handleHeaderScanClick = () => {
    document.getElementById('scanner')?.scrollIntoView({ behavior: 'smooth' });
    targetInputRef.current?.focus();
    void startLiveScan();
  };

  const handleLoadHistoryScan = (item: ScanResponse) => {
    setCompletedScan(item);
    setLiveTargetInfo({
      target: item.target,
      resolvedIp: item.resolvedIp,
      family: item.family,
    });
    setQueuedPorts(item.results.map((r) => r.port));
    setLiveResults(item.results);
    setLiveTelemetry(item.telemetry);
    setSelectedResult(item.results.find((r) => r.state === 'open') ?? item.results[0] ?? null);
    setErrorMessage(null);
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <Header onRunScanClick={handleHeaderScanClick} isScanning={isScanning} />

      <main className="mx-auto max-w-[1440px] space-y-6 px-6 py-7">
        {/* Workbench Title */}
        <section id="scanner" className="flex flex-wrap items-baseline justify-between gap-4">
          <div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl text-balance dark:text-white">
              Adaptive TCP Network Scanner &amp; Reconnaissance Console
            </h1>
            <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-300">
              Streaming multi-wave TCP probing powered by RFC 6298 adaptive RTT estimation, AIMD concurrency control, Fisher-Yates port randomization, TLS/HTTP inspection, and live DNS reconnaissance.
            </p>
          </div>
          <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
            Author: Goutham
          </div>
        </section>

        {/* Command & Algorithm Control Deck */}
        <TargetControlBar
          target={target}
          onTargetChange={setTarget}
          profileId={profileId}
          onProfileChange={setProfileId}
          customExpression={customExpression}
          onCustomExpressionChange={setCustomExpression}
          timeoutMs={timeoutMs}
          onTimeoutChange={setTimeoutMs}
          probeOrder={probeOrder}
          onProbeOrderChange={setProbeOrder}
          timeoutMode={timeoutMode}
          onTimeoutModeChange={setTimeoutMode}
          concurrencyMode={concurrencyMode}
          onConcurrencyModeChange={setConcurrencyMode}
          deepInspect={deepInspect}
          onDeepInspectChange={setDeepInspect}
          isScanning={isScanning}
          onStartScan={() => void startLiveScan()}
          onCancelScan={handleCancelScan}
          theme={theme}
          onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
          inputRef={targetInputRef}
        />

        {errorMessage && (
          <div
            role="alert"
            className="flex items-start gap-3 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-200"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* Live Telemetry & Algorithm Metrics */}
        <AlgorithmTelemetryStrip
          target={liveTargetInfo.target}
          resolvedIp={liveTargetInfo.resolvedIp}
          family={liveTargetInfo.family}
          telemetry={liveTelemetry}
          results={liveResults}
          exposure={completedScan?.exposure ?? null}
          isScanning={isScanning}
          durationMs={completedScan?.durationMs ?? null}
        />

        {/* Primary Two-Column Operations Grid */}
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 xl:items-start">
          <div className="space-y-6 xl:col-span-8">
            <PortMatrixAndTable
              queuedPorts={queuedPorts}
              results={liveResults}
              isScanning={isScanning}
              selectedPort={selectedResult?.port ?? null}
              onSelectPort={(result) => setSelectedResult(result)}
              onRunDefaultScan={() => {
                setTarget('scanme.nmap.org');
                void startLiveScan('scanme.nmap.org');
              }}
            />

            <SecurityReportPanel scan={completedScan} />
          </div>

          <div className="space-y-6 xl:col-span-4">
            <PortInspectorPanel result={selectedResult} telemetry={liveTelemetry} />

            <LatencyAnalyticsChart
              results={liveResults}
              telemetry={liveTelemetry}
              selectedPort={selectedResult?.port ?? null}
              onSelectPort={(result) => setSelectedResult(result)}
            />

            {/* Scan History */}
            <section
              aria-label="Recent scans"
              className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
            >
              <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
                <div className="flex items-center gap-2">
                  <History className="h-4 w-4 text-slate-500" aria-hidden="true" />
                  <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-50">
                    Scan History
                  </h2>
                </div>
                {history.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setHistory([])}
                    className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 transition-colors hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>Clear</span>
                  </button>
                )}
              </div>

              {history.length === 0 ? (
                <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                  Completed scans appear here for instant comparison across hosts or port profiles.
                </p>
              ) : (
                <div className="mt-3 divide-y divide-slate-100 dark:divide-slate-800">
                  {history.map((item, idx) => {
                    const openCount = item.results.filter((r) => r.state === 'open').length;
                    return (
                      <button
                        key={`${item.startedAt}-${idx}`}
                        type="button"
                        onClick={() => handleLoadHistoryScan(item)}
                        className="flex w-full items-center justify-between gap-3 py-2.5 text-left transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono text-xs font-semibold text-slate-800 dark:text-slate-100">
                            {item.target}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            {item.resolvedIp} · Exposure {item.exposure.score}/100
                          </div>
                        </div>
                        <div className="text-right font-mono text-xs tabular-nums">
                          <div className="font-semibold text-emerald-600 dark:text-emerald-400">
                            {openCount} open
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            {item.durationMs} ms
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        </div>

        {/* Full DNS & Infrastructure Reconnaissance */}
        <DnsReconPanel recon={dnsRecon} isLoading={isReconLoading} />

        {/* Minimal Footer */}
        <footer className="border-t border-slate-200 pt-6 pb-4 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <span>Mini Network Scanner · Author: Goutham</span>
            <span>Operate strictly on authorized public hosts and targets.</span>
          </div>
        </footer>
      </main>
    </div>
  );
}
