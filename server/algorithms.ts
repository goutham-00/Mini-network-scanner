import net from 'node:net';

/**
 * Fisher-Yates (Knuth) unbiased shuffle to randomize port probe order,
 * avoiding sequential port-sweep signatures and burst load on consecutive daemon ports.
 */
export function fisherYatesShuffle(items: number[]): number[] {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

/**
 * RFC 6298 Adaptive RTT Timeout Estimator (SRTT + 4 * RTTVAR).
 * Dynamically calibrates TCP socket timeouts from observed SYN-ACK / RST latencies.
 */
export class AdaptiveRttEstimator {
  private srtt: number;
  private rttvar: number;
  private initialized = false;
  private readonly minRto: number;
  private readonly maxRto: number;

  constructor(initialTimeoutMs: number, minRto = 350, maxRto = 3500) {
    this.minRto = minRto;
    this.maxRto = maxRto;
    this.srtt = Math.round(initialTimeoutMs * 0.5);
    this.rttvar = Math.round(initialTimeoutMs * 0.25);
  }

  update(sampleRttMs: number): void {
    const r = Math.max(1, sampleRttMs);
    if (!this.initialized) {
      this.srtt = r;
      this.rttvar = r / 2;
      this.initialized = true;
      return;
    }
    const beta = 0.25;
    const alpha = 0.125;
    this.rttvar = (1 - beta) * this.rttvar + beta * Math.abs(this.srtt - r);
    this.srtt = (1 - alpha) * this.srtt + alpha * r;
  }

  getSrttMs(): number {
    return Math.round(this.srtt);
  }

  getRttvarMs(): number {
    return Math.round(this.rttvar);
  }

  getRtoMs(): number {
    const raw = this.srtt + 4 * this.rttvar + 150;
    return Math.min(this.maxRto, Math.max(this.minRto, Math.round(raw)));
  }
}

/**
 * AIMD (Additive Increase, Multiplicative Decrease) Sliding-Window Concurrency Controller.
 * Expands socket concurrency on clean waves and backs off immediately if packet drops/timeouts occur.
 */
export class AimdWindowController {
  private cwnd: number;
  private readonly minCwnd: number;
  private readonly maxCwnd: number;

  constructor(initialCwnd = 12, minCwnd = 4, maxCwnd = 32) {
    this.cwnd = initialCwnd;
    this.minCwnd = minCwnd;
    this.maxCwnd = maxCwnd;
  }

  getWindow(): number {
    return this.cwnd;
  }

  recordWave(waveSize: number, timeoutCount: number): number {
    if (waveSize <= 0) return this.cwnd;
    const lossRate = timeoutCount / waveSize;
    if (lossRate === 0) {
      this.cwnd = Math.min(this.maxCwnd, this.cwnd + 4);
    } else if (lossRate > 0.2) {
      this.cwnd = Math.max(this.minCwnd, Math.floor(this.cwnd * 0.6));
    }
    return this.cwnd;
  }
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    value = (value << 8) | octet;
  }
  return value >>> 0;
}

export function isBlockedIpv4(ip: string): boolean {
  const num = ipv4ToInt(ip);
  if (num === null) return true;

  const first = (num >>> 24) & 0xff;
  const second = (num >>> 16) & 0xff;
  const third = (num >>> 8) & 0xff;

  if (first === 0) return true; // 0.0.0.0/8
  if (first === 10) return true; // 10.0.0.0/8 RFC1918
  if (first === 100 && second >= 64 && second <= 127) return true; // CGNAT
  if (first === 127) return true; // Loopback
  if (first === 169 && second === 254) return true; // Link-local & Cloud Metadata
  if (first === 172 && second >= 16 && second <= 31) return true; // 172.16.0.0/12 RFC1918
  if (first === 192 && second === 0 && (third === 0 || third === 2)) return true;
  if (first === 192 && second === 168) return true; // 192.168.0.0/16 RFC1918
  if (first === 198 && (second === 18 || second === 19)) return true; // Benchmarking
  if (first >= 224) return true; // Multicast & Reserved

  return false;
}

export function isBlockedIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) {
    return isBlockedIpv4(ip);
  }
  if (version === 6) {
    const normalized = ip.toLowerCase();
    if (normalized === '::' || normalized === '::1') return true;
    if (normalized.startsWith('::ffff:')) {
      const mapped = normalized.slice('::ffff:'.length);
      if (net.isIP(mapped) === 4) {
        return isBlockedIpv4(mapped);
      }
      return true;
    }
    if (
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') ||
      normalized.startsWith('fe8') ||
      normalized.startsWith('fe9') ||
      normalized.startsWith('fea') ||
      normalized.startsWith('feb') ||
      normalized.startsWith('ff')
    ) {
      return true;
    }
    return false;
  }
  return true;
}

export function sanitizeTargetInput(rawTarget: unknown): string | null {
  if (typeof rawTarget !== 'string') return null;
  let cleaned = rawTarget.trim().toLowerCase();
  if (!cleaned || cleaned.length > 253) return null;

  if (/[:/?#@\s\\]/.test(cleaned) && net.isIP(cleaned) !== 6) {
    return null;
  }

  if (cleaned.endsWith('.')) {
    cleaned = cleaned.slice(0, -1);
  }
  if (!cleaned) return null;

  if (net.isIP(cleaned) !== 0) {
    return cleaned;
  }

  const hostnameRegex = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  if (!hostnameRegex.test(cleaned)) {
    return null;
  }

  if (
    cleaned === 'localhost' ||
    cleaned.endsWith('.localhost') ||
    cleaned.endsWith('.local') ||
    cleaned.endsWith('.internal')
  ) {
    return null;
  }

  return cleaned;
}

export function sanitizeBannerText(raw: string, maxLen = 220): string {
  const cleaned = raw
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return 'No Banner';
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 3)}...` : cleaned;
}
