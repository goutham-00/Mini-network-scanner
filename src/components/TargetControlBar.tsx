import React from 'react';
import { Moon, Play, Search, Square, Sun } from 'lucide-react';
import { PORT_PROFILES, parsePortExpression } from '../data/portsCatalog';
import type { ConcurrencyMode, ProbeOrderMode, TimeoutMode } from '../types/scanner';

interface TargetControlBarProps {
  target: string;
  onTargetChange: (value: string) => void;
  profileId: 'top20' | 'top50' | 'web' | 'infra' | 'custom';
  onProfileChange: (id: 'top20' | 'top50' | 'web' | 'infra' | 'custom') => void;
  customExpression: string;
  onCustomExpressionChange: (value: string) => void;
  timeoutMs: number;
  onTimeoutChange: (ms: number) => void;
  probeOrder: ProbeOrderMode;
  onProbeOrderChange: (mode: ProbeOrderMode) => void;
  timeoutMode: TimeoutMode;
  onTimeoutModeChange: (mode: TimeoutMode) => void;
  concurrencyMode: ConcurrencyMode;
  onConcurrencyModeChange: (mode: ConcurrencyMode) => void;
  deepInspect: boolean;
  onDeepInspectChange: (enabled: boolean) => void;
  isScanning: boolean;
  onStartScan: () => void;
  onCancelScan: () => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
  inputRef: React.RefObject<HTMLInputElement | null>;
}

const QUICK_TARGETS = [
  'scanme.nmap.org',
  'example.com',
  'cloudflare.com',
  'github.com',
  '1.1.1.1',
];

export const TargetControlBar: React.FC<TargetControlBarProps> = ({
  target,
  onTargetChange,
  profileId,
  onProfileChange,
  customExpression,
  onCustomExpressionChange,
  timeoutMs,
  onTimeoutChange,
  probeOrder,
  onProbeOrderChange,
  timeoutMode,
  onTimeoutModeChange,
  concurrencyMode,
  onConcurrencyModeChange,
  deepInspect,
  onDeepInspectChange,
  isScanning,
  onStartScan,
  onCancelScan,
  theme,
  onToggleTheme,
  inputRef,
}) => {
  const activeProfile = PORT_PROFILES.find((p) => p.id === profileId) ?? PORT_PROFILES[0];
  const resolvedPortCount =
    profileId === 'custom'
      ? parsePortExpression(customExpression, 150).length
      : activeProfile.ports.length;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!isScanning) {
      onStartScan();
    }
  };

  return (
    <section
      aria-label="Scanner command deck"
      className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {/* Top Row: Target + Profile + Base Timeout + Execute */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 lg:items-end">
          <div className="lg:col-span-5">
            <label
              htmlFor="target-input"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
            >
              Target Hostname or Public IP
            </label>
            <div className="relative mt-1.5">
              <Search
                aria-hidden="true"
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
              />
              <input
                ref={inputRef}
                id="target-input"
                type="text"
                value={target}
                onChange={(e) => onTargetChange(e.target.value)}
                placeholder="scanme.nmap.org or 1.1.1.1"
                className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pr-3 pl-9 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
          </div>

          <div className="lg:col-span-3">
            <label
              htmlFor="profile-select"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
            >
              Port Profile ({resolvedPortCount} ports)
            </label>
            <select
              id="profile-select"
              value={profileId}
              onChange={(e) =>
                onProfileChange(e.target.value as 'top20' | 'top50' | 'web' | 'infra' | 'custom')
              }
              className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm font-medium text-slate-900 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              {PORT_PROFILES.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label} {p.id !== 'custom' ? `(${p.ports.length})` : ''}
                </option>
              ))}
            </select>
          </div>

          <div className="lg:col-span-2">
            <label
              htmlFor="timeout-select"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
            >
              Initial Timeout
            </label>
            <select
              id="timeout-select"
              value={timeoutMs}
              onChange={(e) => onTimeoutChange(Number(e.target.value))}
              className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 font-mono text-sm text-slate-900 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              <option value={800}>800 ms</option>
              <option value={1200}>1200 ms</option>
              <option value={2000}>2000 ms</option>
              <option value={3000}>3000 ms</option>
            </select>
          </div>

          <div className="lg:col-span-2 flex items-center gap-2">
            {isScanning ? (
              <button
                type="button"
                onClick={onCancelScan}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-red-300 bg-red-50 px-4 py-2.5 text-sm font-semibold text-red-700 transition-colors hover:bg-red-100 whitespace-nowrap dark:border-red-900 dark:bg-red-950/60 dark:text-red-300"
              >
                <Square className="h-3.5 w-3.5" />
                <span>Abort</span>
              </button>
            ) : (
              <button
                type="submit"
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-sky-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-500 whitespace-nowrap dark:bg-sky-600 dark:hover:bg-sky-500"
              >
                <Play className="h-3.5 w-3.5" />
                <span>Start Scan</span>
              </button>
            )}
          </div>
        </div>

        {/* Custom Port Range Expression */}
        {profileId === 'custom' && (
          <div>
            <label
              htmlFor="custom-range-input"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
            >
              Custom Ports &amp; Ranges (up to 150 ports, e.g. 20-25, 80, 443, 3000-3010, 8080)
            </label>
            <input
              id="custom-range-input"
              type="text"
              value={customExpression}
              onChange={(e) => onCustomExpressionChange(e.target.value)}
              placeholder="20-25, 80, 443, 3306, 8000-8010"
              className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
        )}

        {/* Algorithm Configuration Row */}
        <div className="flex flex-wrap items-center justify-between gap-4 border-t border-slate-200 pt-4 dark:border-slate-800">
          <div className="flex flex-wrap items-center gap-4 text-xs">
            {/* Probe Order */}
            <div className="flex items-center gap-2">
              <span className="font-semibold text-slate-600 dark:text-slate-300">Probe Order:</span>
              <div className="inline-flex rounded-lg bg-slate-100 p-0.5 dark:bg-slate-800">
                <button
                  type="button"
                  onClick={() => onProbeOrderChange('randomized')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                    probeOrder === 'randomized'
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-300'
                  }`}
                >
                  Fisher-Yates Shuffle
                </button>
                <button
                  type="button"
                  onClick={() => onProbeOrderChange('sequential')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                    probeOrder === 'sequential'
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-300'
                  }`}
                >
                  Sequential
                </button>
              </div>
            </div>

            {/* Timeout Mode */}
            <div className="flex items-center gap-2">
              <span className="font-semibold text-slate-600 dark:text-slate-300">Timeout:</span>
              <div className="inline-flex rounded-lg bg-slate-100 p-0.5 dark:bg-slate-800">
                <button
                  type="button"
                  onClick={() => onTimeoutModeChange('adaptive')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                    timeoutMode === 'adaptive'
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-300'
                  }`}
                >
                  RFC 6298 Adaptive
                </button>
                <button
                  type="button"
                  onClick={() => onTimeoutModeChange('fixed')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                    timeoutMode === 'fixed'
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-300'
                  }`}
                >
                  Fixed
                </button>
              </div>
            </div>

            {/* Concurrency Mode */}
            <div className="flex items-center gap-2">
              <span className="font-semibold text-slate-600 dark:text-slate-300">Window:</span>
              <div className="inline-flex rounded-lg bg-slate-100 p-0.5 dark:bg-slate-800">
                <button
                  type="button"
                  onClick={() => onConcurrencyModeChange('aimd')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                    concurrencyMode === 'aimd'
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-300'
                  }`}
                >
                  AIMD Dynamic
                </button>
                <button
                  type="button"
                  onClick={() => onConcurrencyModeChange('fixed')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                    concurrencyMode === 'fixed'
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-300'
                  }`}
                >
                  Fixed (16)
                </button>
              </div>
            </div>

            {/* Deep TLS / HTTP Inspection */}
            <label className="inline-flex cursor-pointer items-center gap-2 font-medium text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={deepInspect}
                onChange={(e) => onDeepInspectChange(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-sky-600 focus:ring-sky-500"
              />
              <span>TLS &amp; HTTP Header Inspection</span>
            </label>
          </div>

          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 whitespace-nowrap shrink-0 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            <span>{theme === 'dark' ? 'Light' : 'Dark'}</span>
          </button>
        </div>

        {/* Quick Targets */}
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          <span className="font-medium text-slate-600 dark:text-slate-300">Public targets:</span>
          {QUICK_TARGETS.map((preset) => (
            <button
              key={preset}
              type="button"
              onClick={() => onTargetChange(preset)}
              className={`rounded-md border px-2.5 py-1 font-mono text-xs transition-colors whitespace-nowrap shrink-0 ${
                target.trim().toLowerCase() === preset
                  ? 'border-sky-500 bg-sky-50 text-sky-800 dark:border-sky-500 dark:bg-sky-950/60 dark:text-sky-300'
                  : 'border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300'
              }`}
            >
              {preset}
            </button>
          ))}
        </div>
      </form>
    </section>
  );
};
