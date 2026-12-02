import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import {
  AdaptiveRttEstimator,
  AimdWindowController,
  fisherYatesShuffle,
  isBlockedIp,
  sanitizeBannerText,
} from './algorithms.ts';
import { PORT_LABELS, evaluateExposure } from '../src/data/portsCatalog.ts';
import type {
  AlgorithmTelemetry,
  ConcurrencyMode,
  DnsReconResult,
  HttpDetails,
  PortScanResult,
  ProbeOrderMode,
  ScanResponse,
  TimeoutMode,
  TlsDetails,
} from '../src/types/scanner.ts';

const TLS_PORTS = new Set([443, 465, 636, 993, 995, 2376, 4443, 6443, 8443, 9443]);
const HTTP_PORTS = new Set([80, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090]);

export interface ResolvedTarget {
  target: string;
  resolvedIp: string;
  family: 4 | 6;
}

export async function resolveAndValidateTarget(target: string): Promise<ResolvedTarget> {
  if (net.isIP(target) !== 0) {
    if (isBlockedIp(target)) {
      throw new Error(
        'BLOCKED_RANGE:Scanning loopback, private RFC1918, or link-local metadata addresses is disabled for host safety.'
      );
    }
    return {
      target,
      resolvedIp: target,
      family: net.isIP(target) === 6 ? 6 : 4,
    };
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(target, { all: true });
  } catch {
    throw new Error(`DNS_ERROR:DNS lookup failed for "${target}". Check the hostname spelling and retry.`);
  }

  if (!records || records.length === 0) {
    throw new Error(`DNS_ERROR:No DNS address records found for "${target}".`);
  }

  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      throw new Error(
        `BLOCKED_RANGE:Resolved IP for "${target}" points to a restricted network range and cannot be scanned.`
      );
    }
  }

  const preferred = records.find((r) => r.family === 4) ?? records[0];
  return {
    target,
    resolvedIp: preferred.address,
    family: preferred.family === 6 ? 6 : 4,
  };
}

function parseHttpHeaders(rawText: string): HttpDetails | undefined {
  const lines = rawText.split(/\r?\n/);
  const statusLine = lines[0]?.trim() ?? '';
  if (!statusLine.startsWith('HTTP/')) return undefined;

  const headerMap = new Map<string, string>();
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    const colonIdx = line.indexOf(':');
    if (colonIdx > 0) {
      const key = line.slice(0, colonIdx).trim().toLowerCase();
      const val = line.slice(colonIdx + 1).trim();
      headerMap.set(key, val);
    }
  }

  return {
    statusLine: sanitizeBannerText(statusLine, 80),
    serverHeader: sanitizeBannerText(headerMap.get('server') ?? 'Undisclosed', 80),
    poweredBy: headerMap.has('x-powered-by')
      ? sanitizeBannerText(headerMap.get('x-powered-by') ?? '', 60)
      : '',
    securityHeaders: {
      hsts: headerMap.has('strict-transport-security'),
      csp: headerMap.has('content-security-policy'),
      xFrameOptions: headerMap.has('x-frame-options'),
      xContentTypeOptions: headerMap.has('x-content-type-options'),
    },
  };
}

function inferFingerprint(port: number, banner: string, tlsInfo?: TlsDetails, httpInfo?: HttpDetails): string {
  if (tlsInfo && httpInfo) {
    return `${httpInfo.serverHeader !== 'Undisclosed' ? httpInfo.serverHeader : 'HTTPS'} (${tlsInfo.protocol})`;
  }
  if (tlsInfo) {
    return `${tlsInfo.protocol} · ${tlsInfo.cipher}`;
  }
  if (httpInfo) {
    return httpInfo.serverHeader !== 'Undisclosed' ? `${httpInfo.serverHeader} (${httpInfo.statusLine})` : httpInfo.statusLine;
  }
  if (banner.startsWith('SSH-')) {
    return banner.split(' ')[0];
  }
  if (banner.startsWith('220')) {
    return banner.slice(0, 48);
  }
  if (banner.includes('+PONG')) {
    return 'Redis In-Memory Store';
  }
  if (banner !== 'No Banner' && banner !== '') {
    return banner.slice(0, 48);
  }
  return PORT_LABELS[port] ?? `TCP/${port}`;
}

async function inspectTlsAndHttp(
  ip: string,
  family: 4 | 6,
  hostname: string,
  port: number,
  timeoutMs: number
): Promise<{ tls?: TlsDetails; http?: HttpDetails; banner: string }> {
  return new Promise((resolve) => {
    let settled = false;
    const chunks: Buffer[] = [];
    let timer: ReturnType<typeof setTimeout> | null = null;

    const tlsSocket = tls.connect({
      host: ip,
      port,
      servername: net.isIP(hostname) === 0 ? hostname : undefined,
      rejectUnauthorized: false,
    });
    tlsSocket.setTimeout(timeoutMs);

    const finalize = (tlsData?: TlsDetails) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      tlsSocket.removeAllListeners();
      tlsSocket.destroy();

      const raw = Buffer.concat(chunks).toString('utf8');
      const http = parseHttpHeaders(raw);
      const banner = raw.trim()
        ? sanitizeBannerText(raw)
        : tlsData
          ? `${tlsData.protocol} · ${tlsData.cipher} · CN=${tlsData.subject}`
          : 'No Banner';

      resolve({ tls: tlsData, http, banner });
    };

    const extractTlsMeta = (): TlsDetails => {
      const protocol = tlsSocket.getProtocol() ?? 'TLS';
      const cipherObj = tlsSocket.getCipher();
      const cert = tlsSocket.getPeerCertificate(false);

      const subject =
        typeof cert?.subject?.CN === 'string'
          ? cert.subject.CN
          : Array.isArray(cert?.subject?.CN)
            ? cert.subject.CN[0] ?? hostname
            : hostname;
      const issuer =
        typeof cert?.issuer?.O === 'string'
          ? cert.issuer.O
          : typeof cert?.issuer?.CN === 'string'
            ? cert.issuer.CN
            : 'Unknown Issuer';

      const validFrom = cert?.valid_from ?? '';
      const validTo = cert?.valid_to ?? '';
      let daysRemaining: number | null = null;
      if (validTo) {
        const expMs = Date.parse(validTo);
        if (!Number.isNaN(expMs)) {
          daysRemaining = Math.ceil((expMs - Date.now()) / 86_400_000);
        }
      }
      const selfSigned = Boolean(
        cert?.subject &&
          cert?.issuer &&
          JSON.stringify(cert.subject) === JSON.stringify(cert.issuer)
      );

      return {
        protocol,
        cipher: cipherObj?.name ?? 'Unknown',
        cipherBits: null,
        subject: sanitizeBannerText(subject, 80),
        issuer: sanitizeBannerText(issuer, 80),
        validFrom,
        validTo,
        daysRemaining,
        selfSigned,
      };
    };

    tlsSocket.on('secureConnect', () => {
      const tlsData = extractTlsMeta();
      if (port === 443 || port === 8443 || port === 4443 || port === 9443) {
        const hostHeader = net.isIP(hostname) === 0 ? hostname : ip;
        try {
          tlsSocket.write(
            `HEAD / HTTP/1.1\r\nHost: ${hostHeader}\r\nUser-Agent: MiniNetScanner/2.0\r\nConnection: close\r\n\r\n`
          );
        } catch {
          finalize(tlsData);
          return;
        }
        timer = setTimeout(() => finalize(tlsData), Math.min(timeoutMs, 650));
      } else {
        finalize(tlsData);
      }
    });

    tlsSocket.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
      const text = Buffer.concat(chunks).toString('utf8');
      if (text.includes('\r\n\r\n') || Buffer.concat(chunks).length >= 2048) {
        finalize(extractTlsMeta());
      }
    });

    tlsSocket.on('end', () => finalize(extractTlsMeta()));
    tlsSocket.on('timeout', () => finalize());
    tlsSocket.on('error', () => finalize());
  });
}

async function probeSinglePort(
  targetHost: string,
  ip: string,
  family: 4 | 6,
  port: number,
  timeoutMs: number,
  deepInspect: boolean
): Promise<PortScanResult> {
  const service = PORT_LABELS[port] ?? `TCP Port ${port}`;
  const start = performance.now();

  const tcpOutcome = await new Promise<{
    state: 'open' | 'closed' | 'filtered';
    banner: string;
    latencyMs: number;
    reason: string;
    http?: HttpDetails;
  }>((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    let connected = false;
    const chunks: Buffer[] = [];
    let bannerTimer: ReturnType<typeof setTimeout> | null = null;
    let probeDelayTimer: ReturnType<typeof setTimeout> | null = null;

    const finish = (
      state: 'open' | 'closed' | 'filtered',
      banner: string,
      reason: string
    ) => {
      if (settled) return;
      settled = true;
      if (bannerTimer) clearTimeout(bannerTimer);
      if (probeDelayTimer) clearTimeout(probeDelayTimer);
      socket.removeAllListeners();
      socket.destroy();

      const latencyMs = Math.max(1, Math.round(performance.now() - start));
      const rawText = Buffer.concat(chunks).toString('utf8');
      const http = state === 'open' ? parseHttpHeaders(rawText) : undefined;
      resolve({ state, banner, latencyMs, reason, http });
    };

    socket.setTimeout(timeoutMs);

    socket.on('connect', () => {
      connected = true;
      const hostHeader = net.isIP(targetHost) === 0 ? targetHost : ip;

      if (deepInspect && TLS_PORTS.has(port)) {
        // Close raw TCP probe quickly; deep TLS inspect runs immediately after
        finish('open', 'TLS Handshake Pending', 'TCP handshake completed (SYN-ACK)');
        return;
      }

      if (HTTP_PORTS.has(port)) {
        try {
          socket.write(
            `HEAD / HTTP/1.1\r\nHost: ${hostHeader}\r\nUser-Agent: MiniNetScanner/2.0\r\nConnection: close\r\n\r\n`
          );
        } catch {
          // Ignore write errors
        }
      } else if (port === 6379) {
        try {
          socket.write('PING\r\n');
        } catch {
          // Ignore write errors
        }
      } else {
        // Wait briefly for server-first greeting (SSH, FTP, SMTP, MySQL), otherwise send probe
        probeDelayTimer = setTimeout(() => {
          if (!settled && chunks.length === 0) {
            try {
              socket.write('Hello\r\n');
            } catch {
              // Ignore write errors
            }
          }
        }, 160);
      }

      const bannerWait = Math.min(timeoutMs, 750);
      bannerTimer = setTimeout(() => {
        const combined = Buffer.concat(chunks);
        finish(
          'open',
          combined.length > 0 ? sanitizeBannerText(combined.toString('utf8')) : 'No Banner',
          'TCP handshake completed (SYN-ACK)'
        );
      }, bannerWait);
    });

    socket.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
      const combined = Buffer.concat(chunks);
      const asText = combined.toString('utf8');
      if (
        combined.length >= 1536 ||
        (HTTP_PORTS.has(port) && asText.includes('\r\n\r\n')) ||
        (!HTTP_PORTS.has(port) && asText.includes('\n'))
      ) {
        finish('open', sanitizeBannerText(asText), 'TCP handshake completed (SYN-ACK)');
      }
    });

    socket.on('end', () => {
      if (connected) {
        const combined = Buffer.concat(chunks);
        finish(
          'open',
          combined.length > 0 ? sanitizeBannerText(combined.toString('utf8')) : 'No Banner',
          'TCP handshake completed (SYN-ACK)'
        );
      }
    });

    socket.on('timeout', () => {
      if (connected) {
        const combined = Buffer.concat(chunks);
        finish(
          'open',
          combined.length > 0 ? sanitizeBannerText(combined.toString('utf8')) : 'No Banner',
          'TCP handshake completed (SYN-ACK)'
        );
      } else {
        finish('filtered', '', `No SYN-ACK or RST within ${timeoutMs}ms (Filtered)`);
      }
    });

    socket.on('error', (err: NodeJS.ErrnoException) => {
      if (connected) {
        const combined = Buffer.concat(chunks);
        finish(
          'open',
          combined.length > 0 ? sanitizeBannerText(combined.toString('utf8')) : 'No Banner',
          'TCP handshake completed (SYN-ACK)'
        );
        return;
      }
      if (err.code === 'ECONNREFUSED') {
        finish('closed', '', 'Connection refused (TCP RST)');
      } else if (err.code === 'ETIMEDOUT' || err.code === 'EHOSTUNREACH') {
        finish('filtered', '', `Unreachable / Timed out (${err.code})`);
      } else {
        finish('closed', '', err.code ? `Socket closed (${err.code})` : 'Connection closed');
      }
    });

    socket.connect({ host: ip, port, family });
  });

  if (tcpOutcome.state === 'open' && deepInspect && TLS_PORTS.has(port)) {
    const tlsInspected = await inspectTlsAndHttp(ip, family, targetHost, port, Math.max(timeoutMs, 1200));
    const fingerprint = inferFingerprint(port, tlsInspected.banner, tlsInspected.tls, tlsInspected.http);
    return {
      port,
      service,
      state: 'open',
      banner: tlsInspected.banner,
      fingerprint,
      latencyMs: tcpOutcome.latencyMs,
      rtoUsedMs: timeoutMs,
      reason: tcpOutcome.reason,
      tls: tlsInspected.tls,
      http: tlsInspected.http,
    };
  }

  const fingerprint =
    tcpOutcome.state === 'open'
      ? inferFingerprint(port, tcpOutcome.banner, undefined, tcpOutcome.http)
      : service;

  return {
    port,
    service,
    state: tcpOutcome.state,
    banner: tcpOutcome.banner,
    fingerprint,
    latencyMs: tcpOutcome.latencyMs,
    rtoUsedMs: timeoutMs,
    reason: tcpOutcome.reason,
    http: tcpOutcome.http,
  };
}

export interface RunScanOptions {
  target: string;
  ports: number[];
  baseTimeoutMs: number;
  probeOrder: ProbeOrderMode;
  timeoutMode: TimeoutMode;
  concurrencyMode: ConcurrencyMode;
  deepInspect: boolean;
  signal?: AbortSignal;
  onEvent?: (event: {
    type: 'init' | 'port_result' | 'wave_metrics';
    payload: unknown;
  }) => void;
}

export async function executeAlgorithmicScan(options: RunScanOptions): Promise<ScanResponse> {
  const resolved = await resolveAndValidateTarget(options.target);
  const startedAtDate = new Date();
  const scanStartPerf = performance.now();

  const orderedPorts =
    options.probeOrder === 'randomized'
      ? fisherYatesShuffle(options.ports)
      : [...options.ports].sort((a, b) => a - b);

  const rttEstimator = new AdaptiveRttEstimator(options.baseTimeoutMs);
  const windowController = new AimdWindowController(12, 4, 32);

  const initialTelemetry: AlgorithmTelemetry = {
    srttMs: rttEstimator.getSrttMs(),
    rttvarMs: rttEstimator.getRttvarMs(),
    rtoMs: options.timeoutMode === 'adaptive' ? rttEstimator.getRtoMs() : options.baseTimeoutMs,
    cwnd: options.concurrencyMode === 'aimd' ? windowController.getWindow() : 16,
    waveIndex: 0,
    scannedCount: 0,
    totalPorts: orderedPorts.length,
    portsPerSec: 0,
    probeOrder: options.probeOrder,
    timeoutMode: options.timeoutMode,
    concurrencyMode: options.concurrencyMode,
  };

  options.onEvent?.({
    type: 'init',
    payload: {
      target: resolved.target,
      resolvedIp: resolved.resolvedIp,
      family: resolved.family,
      startedAt: startedAtDate.toISOString(),
      ports: orderedPorts,
      telemetry: initialTelemetry,
    },
  });

  const results: PortScanResult[] = [];
  let cursor = 0;
  let waveIndex = 0;

  while (cursor < orderedPorts.length) {
    if (options.signal?.aborted) {
      break;
    }

    waveIndex += 1;
    const cwnd = options.concurrencyMode === 'aimd' ? windowController.getWindow() : 16;
    const wavePorts = orderedPorts.slice(cursor, cursor + cwnd);
    cursor += wavePorts.length;

    const currentTimeout =
      options.timeoutMode === 'adaptive' && waveIndex > 1
        ? rttEstimator.getRtoMs()
        : options.baseTimeoutMs;

    let waveTimeouts = 0;

    const waveResults = await Promise.all(
      wavePorts.map(async (port) => {
        const res = await probeSinglePort(
          resolved.target,
          resolved.resolvedIp,
          resolved.family,
          port,
          currentTimeout,
          options.deepInspect
        );
        if (res.state === 'filtered') {
          waveTimeouts += 1;
        } else {
          rttEstimator.update(res.latencyMs);
        }
        options.onEvent?.({ type: 'port_result', payload: res });
        return res;
      })
    );

    results.push(...waveResults);

    const nextCwnd =
      options.concurrencyMode === 'aimd'
        ? windowController.recordWave(wavePorts.length, waveTimeouts)
        : 16;

    const elapsedSec = Math.max(0.001, (performance.now() - scanStartPerf) / 1000);
    const waveTelemetry: AlgorithmTelemetry = {
      srttMs: rttEstimator.getSrttMs(),
      rttvarMs: rttEstimator.getRttvarMs(),
      rtoMs: options.timeoutMode === 'adaptive' ? rttEstimator.getRtoMs() : options.baseTimeoutMs,
      cwnd: nextCwnd,
      waveIndex,
      scannedCount: results.length,
      totalPorts: orderedPorts.length,
      portsPerSec: Math.round((results.length / elapsedSec) * 10) / 10,
      probeOrder: options.probeOrder,
      timeoutMode: options.timeoutMode,
      concurrencyMode: options.concurrencyMode,
    };

    options.onEvent?.({ type: 'wave_metrics', payload: waveTelemetry });
  }

  results.sort((a, b) => a.port - b.port);
  const finishedAtDate = new Date();
  const durationMs = Math.max(1, Math.round(performance.now() - scanStartPerf));
  const finalTelemetry: AlgorithmTelemetry = {
    srttMs: rttEstimator.getSrttMs(),
    rttvarMs: rttEstimator.getRttvarMs(),
    rtoMs: options.timeoutMode === 'adaptive' ? rttEstimator.getRtoMs() : options.baseTimeoutMs,
    cwnd: options.concurrencyMode === 'aimd' ? windowController.getWindow() : 16,
    waveIndex,
    scannedCount: results.length,
    totalPorts: orderedPorts.length,
    portsPerSec: Math.round((results.length / (durationMs / 1000)) * 10) / 10,
    probeOrder: options.probeOrder,
    timeoutMode: options.timeoutMode,
    concurrencyMode: options.concurrencyMode,
  };

  return {
    target: resolved.target,
    resolvedIp: resolved.resolvedIp,
    family: resolved.family,
    startedAt: startedAtDate.toISOString(),
    finishedAt: finishedAtDate.toISOString(),
    durationMs,
    telemetry: finalTelemetry,
    results,
    exposure: evaluateExposure(results),
  };
}

export async function executeDnsRecon(target: string): Promise<DnsReconResult> {
  const start = performance.now();
  const resolved = await resolveAndValidateTarget(target);
  const isIp = net.isIP(target) !== 0;

  const safeCall = async <T,>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await fn();
    } catch {
      return fallback;
    }
  };

  const [ptrRecords, aRecords, aaaaRecords, mxRecords, nsRecords, cnameRecords, txtChunks, dmarcChunks] =
    await Promise.all([
      safeCall(() => dns.reverse(resolved.resolvedIp), [] as string[]),
      isIp ? Promise.resolve([resolved.resolvedIp]) : safeCall(() => dns.resolve4(target), [] as string[]),
      isIp ? Promise.resolve([] as string[]) : safeCall(() => dns.resolve6(target), [] as string[]),
      isIp ? Promise.resolve([] as Array<{ exchange: string; priority: number }>) : safeCall(() => dns.resolveMx(target), []),
      isIp ? Promise.resolve([] as string[]) : safeCall(() => dns.resolveNs(target), [] as string[]),
      isIp ? Promise.resolve([] as string[]) : safeCall(() => dns.resolveCname(target), [] as string[]),
      isIp ? Promise.resolve([] as string[][]) : safeCall(() => dns.resolveTxt(target), [] as string[][]),
      isIp ? Promise.resolve([] as string[][]) : safeCall(() => dns.resolveTxt(`_dmarc.${target}`), [] as string[][]),
    ]);

  const txtRecords = txtChunks.map((parts) => sanitizeBannerText(parts.join(''), 220));
  const dmarcTexts = dmarcChunks.map((parts) => sanitizeBannerText(parts.join(''), 220));

  const spfRecord = txtRecords.find((t) => t.toLowerCase().startsWith('v=spf1')) ?? null;
  const dmarcRecord = dmarcTexts.find((t) => t.toLowerCase().startsWith('v=dmarc1')) ?? null;

  return {
    hostname: resolved.target,
    resolvedIp: resolved.resolvedIp,
    ptrRecords: ptrRecords.map((p) => sanitizeBannerText(p, 120)),
    aRecords,
    aaaaRecords,
    mxRecords: mxRecords.sort((a, b) => a.priority - b.priority),
    nsRecords,
    cnameRecords,
    txtRecords: txtRecords.slice(0, 10),
    spfRecord,
    dmarcRecord,
    lookupMs: Math.max(1, Math.round(performance.now() - start)),
  };
}
