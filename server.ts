import express from 'express';
import type { Request, Response } from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import { sanitizeTargetInput } from './server/algorithms.ts';
import { executeAlgorithmicScan, executeDnsRecon } from './server/scanner.ts';
import { PORT_PROFILES, parsePortExpression } from './src/data/portsCatalog.ts';
import type { ConcurrencyMode, ProbeOrderMode, TimeoutMode } from './src/types/scanner.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = 3000;
const MAX_PORTS_PER_SCAN = 150;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_SCANS = 25;

const scanRateTracker = new Map<string, number[]>();

function isRateLimited(clientKey: string): boolean {
  const now = Date.now();
  const recent = (scanRateTracker.get(clientKey) ?? []).filter(
    (ts) => now - ts < RATE_LIMIT_WINDOW_MS
  );
  if (recent.length >= RATE_LIMIT_MAX_SCANS) {
    scanRateTracker.set(clientKey, recent);
    return true;
  }
  recent.push(now);
  scanRateTracker.set(clientKey, recent);
  return false;
}

function parseScanParams(body: Record<string, unknown>) {
  const target = sanitizeTargetInput(body?.target);
  if (!target) {
    return {
      error:
        'Enter a valid public domain or public IPv4/IPv6 address (e.g., scanme.nmap.org, example.com, 1.1.1.1). Localhost and URL paths are not permitted.',
    };
  }

  let ports: number[] = [...PORT_PROFILES[0].ports];
  if (typeof body?.portExpression === 'string' && body.portExpression.trim()) {
    ports = parsePortExpression(body.portExpression, MAX_PORTS_PER_SCAN);
  } else if (Array.isArray(body?.ports) && body.ports.length > 0) {
    const valid = body.ports
      .map((p) => (typeof p === 'number' ? Math.trunc(p) : Number.parseInt(String(p), 10)))
      .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
    ports = Array.from(new Set(valid)).slice(0, MAX_PORTS_PER_SCAN);
  }

  if (ports.length === 0) {
    return { error: 'Provide at least one valid TCP port between 1 and 65535.' };
  }

  const rawTimeout = typeof body?.timeoutMs === 'number' ? body.timeoutMs : 1200;
  const baseTimeoutMs = Math.min(3500, Math.max(400, Math.trunc(rawTimeout)));

  const probeOrder: ProbeOrderMode = body?.probeOrder === 'sequential' ? 'sequential' : 'randomized';
  const timeoutMode: TimeoutMode = body?.timeoutMode === 'fixed' ? 'fixed' : 'adaptive';
  const concurrencyMode: ConcurrencyMode = body?.concurrencyMode === 'fixed' ? 'fixed' : 'aimd';
  const deepInspect = body?.deepInspect !== false;

  return {
    target,
    ports,
    baseTimeoutMs,
    probeOrder,
    timeoutMode,
    concurrencyMode,
    deepInspect,
  };
}

function formatRouteError(err: unknown): { status: number; message: string } {
  const msg = err instanceof Error ? err.message : 'Scan error';
  if (msg.startsWith('BLOCKED_RANGE:')) {
    return { status: 403, message: msg.slice('BLOCKED_RANGE:'.length) };
  }
  if (msg.startsWith('DNS_ERROR:')) {
    return { status: 400, message: msg.slice('DNS_ERROR:'.length) };
  }
  return { status: 500, message: 'Unexpected error while probing target host.' };
}

async function startServer() {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '32kb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true });
  });

  app.post('/api/scan/stream', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (isRateLimited(clientIp)) {
      res.status(429).json({
        error: 'Rate limit reached. Wait a moment before running another live scan.',
      });
      return;
    }

    const parsed = parseScanParams((req.body ?? {}) as Record<string, unknown>);
    if ('error' in parsed) {
      res.status(400).json({ error: parsed.error });
      return;
    }

    res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const abortController = new AbortController();
    res.on('close', () => {
      if (!res.writableEnded) {
        abortController.abort();
      }
    });

    const writeEvent = (obj: unknown) => {
      if (!res.writableEnded) {
        res.write(`${JSON.stringify(obj)}\n`);
      }
    };

    try {
      const scan = await executeAlgorithmicScan({
        ...parsed,
        signal: abortController.signal,
        onEvent: ({ type, payload }) => {
          if (type === 'init') {
            writeEvent({ type: 'init', ...(payload as Record<string, unknown>) });
          } else if (type === 'port_result') {
            writeEvent({ type: 'port_result', result: payload });
          } else if (type === 'wave_metrics') {
            writeEvent({ type: 'wave_metrics', telemetry: payload });
          }
        },
      });

      if (!abortController.signal.aborted) {
        writeEvent({ type: 'complete', scan });
      }
      res.end();
    } catch (err) {
      const formatted = formatRouteError(err);
      writeEvent({ type: 'error', error: formatted.message });
      res.end();
    }
  });

  app.post('/api/scan', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (isRateLimited(clientIp)) {
      res.status(429).json({ error: 'Rate limit reached. Wait a moment before running another scan.' });
      return;
    }

    const parsed = parseScanParams((req.body ?? {}) as Record<string, unknown>);
    if ('error' in parsed) {
      res.status(400).json({ error: parsed.error });
      return;
    }

    try {
      const scan = await executeAlgorithmicScan(parsed);
      res.json(scan);
    } catch (err) {
      const formatted = formatRouteError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.post('/api/recon', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (isRateLimited(clientIp)) {
      res.status(429).json({ error: 'Rate limit reached. Wait a moment before running DNS lookup.' });
      return;
    }

    const target = sanitizeTargetInput((req.body as { target?: unknown })?.target);
    if (!target) {
      res.status(400).json({ error: 'Enter a valid public domain or public IP address.' });
      return;
    }

    try {
      const recon = await executeDnsRecon(target);
      res.json(recon);
    } catch (err) {
      const formatted = formatRouteError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Mini Network Scanner server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
