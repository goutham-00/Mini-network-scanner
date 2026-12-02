import React from 'react';

interface HeaderProps {
  onRunScanClick: () => void;
  isScanning: boolean;
}

export const Header: React.FC<HeaderProps> = ({ onRunScanClick, isScanning }) => {
  return (
    <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur-sm dark:border-slate-800 dark:bg-slate-950/95">
      <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-8 px-6 py-4">
        <a
          href="#scanner"
          className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 dark:text-slate-50"
        >
          Mini Network Scanner
        </a>

        <nav
          aria-label="Primary"
          className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-600 dark:text-slate-300"
        >
          <a
            href="#scanner"
            className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 dark:hover:text-white"
          >
            Live Scanner
          </a>
          <a
            href="#port-matrix"
            className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 dark:hover:text-white"
          >
            Port Matrix
          </a>
          <a
            href="#dns-recon"
            className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 dark:hover:text-white"
          >
            DNS &amp; TLS
          </a>
          <a
            href="#security-report"
            className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 dark:hover:text-white"
          >
            Exposure Report
          </a>
        </nav>

        <div className="shrink-0">
          <button
            type="button"
            onClick={onRunScanClick}
            disabled={isScanning}
            className="inline-flex items-center justify-center rounded-lg bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-sky-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-500 disabled:cursor-not-allowed disabled:opacity-60 whitespace-nowrap shrink-0 dark:bg-sky-600 dark:hover:bg-sky-500"
          >
            {isScanning ? 'Scanning...' : 'Scan Target'}
          </button>
        </div>
      </div>
    </header>
  );
};
