# Mini Network Scanner

An adaptive, real-time TCP network scanner, service fingerprinter, and DNS reconnaissance console built with React, TypeScript, Tailwind CSS, and Node.js/Express.

## Overview

Mini Network Scanner probes public hosts using live Node.js TCP and TLS sockets, streaming per-port results and adaptive algorithm telemetry to the browser over NDJSON. It is designed for studying network security posture, service exposure, and transport-layer scanning behavior on authorized targets.

## Key Features & Algorithms

- **Fisher–Yates Port Randomization**: Shuffles target port order prior to probing to avoid sequential sweep signatures.
- **RFC 6298 Adaptive RTT Timeout Estimator (`SRTT` / `RTTVAR` / `RTO`)**: Continuously calibrates socket timeouts from observed `SYN-ACK` and `RST` latencies so fast hosts finish quickly without dropping packets on higher-latency targets.
- **AIMD Dynamic Concurrency Window (`cwnd`)**: Adjusts concurrent socket waves via Additive Increase / Multiplicative Decrease based on observed timeout rates.
- **Multi-Protocol Fingerprinting**:
  - **TCP Banner Grabbing**: Reads server greetings and sends protocol-aware probes (`HEAD` for HTTP, `PING` for Redis, `Hello\r\n` for general TCP).
  - **TLS Handshake & Certificate Inspection**: Extracts negotiated TLS protocol version, cipher suite, subject CN, issuer, and certificate expiration countdown.
  - **HTTP Security Header Audit**: Checks for `Strict-Transport-Security` (HSTS), `Content-Security-Policy`, `X-Frame-Options`, and `X-Content-Type-Options`.
- **Live DNS & Domain Reconnaissance**: Resolves `A`, `AAAA`, `PTR` (Reverse DNS), `NS`, `MX`, `CNAME`, `TXT`, `SPF`, and `DMARC` records.
- **Weighted Exposure Scoring & Multi-Format Export**: Computes an itemized exposure score (`0–100`) with remediation guidance and exports scan results as `.txt`, `.csv`, or `.json`.

## Tech Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS v4, Lucide Icons
- **Backend**: Node.js 22+, Express 4, `node:net`, `node:tls`, `node:dns/promises`
- **Build / Tooling**: Vite 8, `tsx`

## Security Safeguards

- Strict hostname and IP input validation (rejects URLs, shell characters, and malformed hosts).
- Post-DNS IP validation blocking loopback (`127.0.0.0/8`, `::1`), RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT, link-local / cloud metadata (`169.254.0.0/16`), and multicast ranges.
- Bounded port count (max 150 ports per scan), clamped socket timeouts, per-IP rate limiting, and server-side banner sanitization.

## Getting Started

### Prerequisites

- Node.js `v22+`
- `npm`

### Run Locally

```bash
npm install
npm run dev
```

The app runs on `http://localhost:3000`.

### Production Build

```bash
npm run build
npm start
```

## API Endpoints

- `GET /api/health` — Health check
- `POST /api/scan/stream` — Streaming NDJSON adaptive TCP scan
- `POST /api/scan` — JSON adaptive TCP scan
- `POST /api/recon` — Live DNS & mail policy (`SPF` / `DMARC` / `PTR`) reconnaissance

## Disclaimer

Use this tool strictly against public hosts and infrastructure you own or have explicit authorization to test.

## Author

Goutham
