export type PortState = 'open' | 'closed' | 'filtered';

export type ProbeOrderMode = 'randomized' | 'sequential';
export type TimeoutMode = 'adaptive' | 'fixed';
export type ConcurrencyMode = 'aimd' | 'fixed';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'info' | 'safe';

export interface TlsDetails {
  protocol: string;
  cipher: string;
  cipherBits: number | null;
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number | null;
  selfSigned: boolean;
}

export interface HttpDetails {
  statusLine: string;
  serverHeader: string;
  poweredBy: string;
  securityHeaders: {
    hsts: boolean;
    csp: boolean;
    xFrameOptions: boolean;
    xContentTypeOptions: boolean;
  };
}

export interface PortScanResult {
  port: number;
  service: string;
  state: PortState;
  banner: string;
  fingerprint: string;
  latencyMs: number;
  rtoUsedMs: number;
  reason: string;
  tls?: TlsDetails;
  http?: HttpDetails;
}

export interface AlgorithmTelemetry {
  srttMs: number;
  rttvarMs: number;
  rtoMs: number;
  cwnd: number;
  waveIndex: number;
  scannedCount: number;
  totalPorts: number;
  portsPerSec: number;
  probeOrder: ProbeOrderMode;
  timeoutMode: TimeoutMode;
  concurrencyMode: ConcurrencyMode;
}

export interface SecurityFinding {
  port: number | null;
  severity: FindingSeverity;
  points: number;
  code: string;
  title: string;
  detail: string;
  remediation: string;
}

export interface ExposureSummary {
  score: number;
  rating: 'Minimal' | 'Low' | 'Moderate' | 'Elevated' | 'Critical';
  findings: SecurityFinding[];
}

export interface ScanResponse {
  target: string;
  resolvedIp: string;
  family: 4 | 6;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  telemetry: AlgorithmTelemetry;
  results: PortScanResult[];
  exposure: ExposureSummary;
}

export interface DnsReconResult {
  hostname: string;
  resolvedIp: string;
  ptrRecords: string[];
  aRecords: string[];
  aaaaRecords: string[];
  mxRecords: Array<{ exchange: string; priority: number }>;
  nsRecords: string[];
  cnameRecords: string[];
  txtRecords: string[];
  spfRecord: string | null;
  dmarcRecord: string | null;
  lookupMs: number;
}

export type ScanStreamEvent =
  | {
      type: 'init';
      target: string;
      resolvedIp: string;
      family: 4 | 6;
      startedAt: string;
      ports: number[];
      telemetry: AlgorithmTelemetry;
    }
  | {
      type: 'port_result';
      result: PortScanResult;
    }
  | {
      type: 'wave_metrics';
      telemetry: AlgorithmTelemetry;
    }
  | {
      type: 'complete';
      scan: ScanResponse;
    }
  | {
      type: 'error';
      error: string;
    };

export interface PortProfilePreset {
  id: 'top20' | 'top50' | 'web' | 'infra' | 'custom';
  label: string;
  description: string;
  ports: number[];
}
