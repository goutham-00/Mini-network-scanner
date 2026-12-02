import type {
  ExposureSummary,
  PortProfilePreset,
  PortScanResult,
  SecurityFinding,
} from '../types/scanner.ts';

export const PORT_LABELS: Record<number, string> = {
  20: 'FTP Data',
  21: 'FTP - File Transfer',
  22: 'SSH - Secure Shell',
  23: 'Telnet - Cleartext Shell',
  25: 'SMTP - Mail Transfer',
  53: 'DNS - Domain Name System',
  67: 'DHCP Server',
  69: 'TFTP - Trivial FTP',
  80: 'HTTP - Web Server',
  88: 'Kerberos Auth',
  110: 'POP3 - Mail Retrieval',
  111: 'RPCbind / Portmapper',
  119: 'NNTP - Network News',
  123: 'NTP - Network Time',
  135: 'MS-RPC Endpoint Mapper',
  137: 'NetBIOS Name Service',
  139: 'NetBIOS Session Service',
  143: 'IMAP - Mail Access',
  161: 'SNMP Agent',
  179: 'BGP Routing',
  389: 'LDAP Directory',
  443: 'HTTPS - TLS Web',
  445: 'SMB / CIFS File Share',
  465: 'SMTPS - Secure Mail',
  500: 'IKE / IPsec VPN',
  514: 'Syslog / RSH',
  515: 'LPD Printer Service',
  587: 'SMTP Submission',
  631: 'IPP Printing',
  636: 'LDAPS - Secure LDAP',
  873: 'Rsync File Sync',
  993: 'IMAPS - Secure Mail',
  995: 'POP3S - Secure Mail',
  1080: 'SOCKS Proxy',
  1194: 'OpenVPN',
  1433: 'MS SQL Server',
  1521: 'Oracle Database',
  1723: 'PPTP VPN',
  1883: 'MQTT IoT Broker',
  2049: 'NFS Network File System',
  2181: 'Apache ZooKeeper',
  2375: 'Docker Engine (Unencrypted)',
  2376: 'Docker Engine (TLS)',
  3000: 'Dev HTTP / Grafana / Node',
  3128: 'Squid HTTP Proxy',
  3306: 'MySQL / MariaDB',
  3389: 'RDP - Remote Desktop',
  4443: 'Alternate HTTPS',
  5000: 'HTTP App / Flask / Registry',
  5432: 'PostgreSQL Database',
  5672: 'RabbitMQ AMQP',
  5900: 'VNC Remote Display',
  5985: 'WinRM HTTP',
  6379: 'Redis In-Memory Store',
  6443: 'Kubernetes API Server',
  8000: 'HTTP Alternate / Dev',
  8008: 'HTTP Alternate',
  8080: 'HTTP Proxy / App Server',
  8081: 'HTTP Management / Nexus',
  8443: 'HTTPS Alternate',
  8888: 'HTTP Jupyter / Proxy',
  9000: 'SonarQube / PHP-FPM / MinIO',
  9042: 'Apache Cassandra',
  9090: 'Prometheus / Cockpit',
  9200: 'Elasticsearch HTTP',
  9443: 'HTTPS Alternate',
  11211: 'Memcached',
  27017: 'MongoDB Database',
};

export const PORT_PROFILES: PortProfilePreset[] = [
  {
    id: 'top20',
    label: 'Top 20 Common',
    description: 'High-signal core TCP services',
    ports: [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080],
  },
  {
    id: 'top50',
    label: 'Top 50 Ports',
    description: 'Extended enterprise & cloud ports',
    ports: [
      20, 21, 22, 23, 25, 53, 80, 88, 110, 111, 119, 135, 139, 143, 179, 389, 443, 445, 465,
      514, 587, 631, 636, 873, 993, 995, 1080, 1433, 1521, 1723, 1883, 2049, 2375, 3000, 3128,
      3306, 3389, 5000, 5432, 5672, 5900, 6379, 6443, 8000, 8080, 8443, 8888, 9200, 11211, 27017,
    ],
  },
  {
    id: 'web',
    label: 'Web & TLS Stack',
    description: 'HTTP, proxies, and TLS endpoints',
    ports: [80, 443, 3000, 4443, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9443],
  },
  {
    id: 'infra',
    label: 'Database & Infra',
    description: 'Databases, caches, containers, remote admin',
    ports: [22, 23, 2375, 2376, 3306, 3389, 5432, 5672, 5900, 6379, 6443, 9042, 9200, 11211, 27017],
  },
  {
    id: 'custom',
    label: 'Custom Range',
    description: 'Specify single ports or ranges (e.g. 20-25, 80, 443)',
    ports: [21, 22, 23, 80, 443, 3306, 8080],
  },
];

export function parsePortExpression(input: string, maxPorts = 150): number[] {
  const ports = new Set<number>();
  const tokens = input.split(/[\s,;]+/).filter(Boolean);

  for (const token of tokens) {
    if (/^\d+$/.test(token)) {
      const p = Number.parseInt(token, 10);
      if (p >= 1 && p <= 65535) {
        ports.add(p);
      }
    } else if (/^\d+-\d+$/.test(token)) {
      const [startStr, endStr] = token.split('-');
      const start = Number.parseInt(startStr, 10);
      const end = Number.parseInt(endStr, 10);
      if (start >= 1 && end <= 65535 && start <= end) {
        const span = Math.min(end, start + maxPorts);
        for (let p = start; p <= span; p++) {
          ports.add(p);
          if (ports.size >= maxPorts) break;
        }
      }
    }
    if (ports.size >= maxPorts) break;
  }

  return Array.from(ports).slice(0, maxPorts);
}

const HIGH_RISK_EXPOSED_PORTS: Record<number, { points: number; title: string; detail: string; remediation: string }> = {
  23: {
    points: 30,
    title: 'Port 23 (Telnet) OPEN — Unencrypted Remote Shell',
    detail: 'Telnet transmits credentials and terminal commands in cleartext across the network.',
    remediation: 'Disable the Telnet daemon, block TCP/23 at the firewall, and migrate exclusively to SSH.',
  },
  2375: {
    points: 35,
    title: 'Port 2375 (Docker API) OPEN — Unauthenticated Container Control',
    detail: 'An exposed unencrypted Docker socket API commonly permits remote root-equivalent container execution.',
    remediation: 'Bind Docker to a local Unix socket or enforce mutual TLS on TCP/2376 behind a private network.',
  },
  3306: {
    points: 25,
    title: 'Port 3306 (MySQL) OPEN — Relational Database Exposed',
    detail: 'Publicly reachable MySQL ports attract automated credential brute-forcing and CVE exploitation.',
    remediation: 'Bind MySQL to 127.0.0.1 or a private VPC interface and block TCP/3306 on public firewalls.',
  },
  5432: {
    points: 25,
    title: 'Port 5432 (PostgreSQL) OPEN — Database Listener Exposed',
    detail: 'Direct internet exposure increases risk of unauthorized query access or credential spraying.',
    remediation: 'Restrict pg_hba.conf and security groups to private application subnets only.',
  },
  6379: {
    points: 30,
    title: 'Port 6379 (Redis) OPEN — In-Memory Store Exposed',
    detail: 'Exposed Redis instances often allow unauthenticated reads, key overwrites, or command abuse.',
    remediation: 'Bind Redis to localhost/private VLAN, enable ACLs/requirepass, and block TCP/6379 externally.',
  },
  27017: {
    points: 30,
    title: 'Port 27017 (MongoDB) OPEN — NoSQL Database Exposed',
    detail: 'Public MongoDB listeners without strict auth and IP allowlisting are prime targets for data ransom.',
    remediation: 'Enable SCRAM authentication, bind to private interfaces, and block external access on TCP/27017.',
  },
  9200: {
    points: 25,
    title: 'Port 9200 (Elasticsearch) OPEN — Search Cluster API Exposed',
    detail: 'Public HTTP access to Elasticsearch can expose indexed logs and records if security features are disabled.',
    remediation: 'Place Elasticsearch inside a private subnet and enforce TLS + role-based authentication.',
  },
  445: {
    points: 25,
    title: 'Port 445 (SMB) OPEN — File Sharing Exposed to Internet',
    detail: 'Internet-exposed SMB is heavily targeted for lateral movement, credential relay, and wormable exploits.',
    remediation: 'Block TCP/445 at the network perimeter and restrict SMB traffic to internal VPNs.',
  },
  3389: {
    points: 20,
    title: 'Port 3389 (RDP) OPEN — Remote Desktop Exposed',
    detail: 'Publicly accessible RDP servers face continuous password spraying and credential stuffing.',
    remediation: 'Place RDP behind a VPN or Zero-Trust gateway and enforce Network Level Authentication + MFA.',
  },
  5900: {
    points: 20,
    title: 'Port 5900 (VNC) OPEN — Remote Framebuffer Exposed',
    detail: 'VNC often relies on weak passwords or unencrypted RFB transport.',
    remediation: 'Tunnel VNC over SSH or VPN and disable direct public exposure on TCP/5900.',
  },
};

export function evaluateExposure(results: PortScanResult[]): ExposureSummary {
  const findings: SecurityFinding[] = [];
  let totalPoints = 0;

  const openResults = results.filter((r) => r.state === 'open');
  const openPortSet = new Set(openResults.map((r) => r.port));

  for (const res of openResults) {
    const highRiskRule = HIGH_RISK_EXPOSED_PORTS[res.port];
    if (highRiskRule) {
      totalPoints += highRiskRule.points;
      findings.push({
        port: res.port,
        severity: highRiskRule.points >= 30 ? 'critical' : 'high',
        points: highRiskRule.points,
        code: `EXPOSED_${res.port}`,
        title: highRiskRule.title,
        detail: highRiskRule.detail,
        remediation: highRiskRule.remediation,
      });
    } else if (res.port === 21) {
      totalPoints += 15;
      findings.push({
        port: 21,
        severity: 'medium',
        points: 15,
        code: 'FTP_CLEARTEXT',
        title: 'Port 21 (FTP) OPEN — Cleartext Transfer Risk',
        detail: 'Traditional FTP transmits usernames, passwords, and data without transport encryption.',
        remediation: 'Migrate to SFTP (over SSH) or enforce explicit FTPS with anonymous logins disabled.',
      });
    } else if (res.port === 22) {
      totalPoints += 5;
      findings.push({
        port: 22,
        severity: 'info',
        points: 5,
        code: 'SSH_EXPOSED',
        title: 'Port 22 (SSH) OPEN — Verify Key-Only Authentication',
        detail: 'SSH is encrypted, though publicly reachable port 22 receives automated brute-force traffic.',
        remediation: 'Enforce SSH key pairs, disable root password auth, and apply IP allowlisting or fail2ban.',
      });
    } else if (res.port === 8080 || res.port === 8000 || res.port === 8888) {
      totalPoints += 10;
      findings.push({
        port: res.port,
        severity: 'medium',
        points: 10,
        code: `ALT_HTTP_${res.port}`,
        title: `Port ${res.port} OPEN — Alternate HTTP / Proxy Listener`,
        detail: 'Alternate HTTP ports often host management consoles, proxies, or unencrypted staging services.',
        remediation: 'Verify authentication is required and restrict internal dashboards to trusted IP ranges.',
      });
    }

    if (res.port === 80 && !openPortSet.has(443)) {
      totalPoints += 15;
      findings.push({
        port: 80,
        severity: 'medium',
        points: 15,
        code: 'HTTP_WITHOUT_HTTPS',
        title: 'Port 80 (HTTP) OPEN Without Port 443 (HTTPS)',
        detail: 'Traffic served solely over HTTP lacks transport encryption and server authenticity.',
        remediation: 'Provision TLS on TCP/443 and configure HTTP/80 to 301-redirect all clients to HTTPS.',
      });
    }

    if (res.tls) {
      if (res.tls.daysRemaining !== null && res.tls.daysRemaining <= 0) {
        totalPoints += 25;
        findings.push({
          port: res.port,
          severity: 'high',
          points: 25,
          code: `TLS_EXPIRED_${res.port}`,
          title: `Port ${res.port} TLS Certificate Expired`,
          detail: `Certificate for ${res.tls.subject} expired on ${res.tls.validTo}.`,
          remediation: 'Renew and deploy a valid X.509 certificate immediately (e.g., automated ACME renewal).',
        });
      } else if (res.tls.daysRemaining !== null && res.tls.daysRemaining <= 14) {
        totalPoints += 10;
        findings.push({
          port: res.port,
          severity: 'medium',
          points: 10,
          code: `TLS_EXPIRING_${res.port}`,
          title: `Port ${res.port} TLS Certificate Expiring Soon (${res.tls.daysRemaining}d)`,
          detail: `Certificate expires in ${res.tls.daysRemaining} days (${res.tls.validTo}).`,
          remediation: 'Verify automated certificate renewal before expiry.',
        });
      }

      if (res.tls.protocol === 'TLSv1' || res.tls.protocol === 'TLSv1.1') {
        totalPoints += 15;
        findings.push({
          port: res.port,
          severity: 'high',
          points: 15,
          code: `TLS_LEGACY_${res.port}`,
          title: `Port ${res.port} Negotiated Legacy ${res.tls.protocol}`,
          detail: 'Deprecated TLS 1.0/1.1 protocols have known cryptographic weaknesses.',
          remediation: 'Disable TLS 1.0 and 1.1 and enforce TLS 1.2+ / TLS 1.3.',
        });
      }
    }

    if (res.http && res.port === 443 && !res.http.securityHeaders.hsts) {
      totalPoints += 5;
      findings.push({
        port: 443,
        severity: 'info',
        points: 5,
        code: 'MISSING_HSTS',
        title: 'HTTPS (443) Missing Strict-Transport-Security Header',
        detail: 'HSTS instructs browsers to always enforce HTTPS connections and resist downgrade attacks.',
        remediation: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.',
      });
    }
  }

  if (openResults.length === 0) {
    findings.push({
      port: null,
      severity: 'safe',
      points: 0,
      code: 'MINIMAL_SURFACE',
      title: 'All Scanned TCP Ports Are Closed or Filtered',
      detail: 'No reachable TCP listeners were discovered in the selected port set.',
      remediation: 'Continue regular perimeter audits to confirm unintended services remain blocked.',
    });
  } else if (findings.length === 0) {
    findings.push({
      port: null,
      severity: 'safe',
      points: 0,
      code: 'STANDARD_POSTURE',
      title: `${openResults.length} Open Port${openResults.length === 1 ? '' : 's'} With Clean TLS & Service Posture`,
      detail: 'No high-risk cleartext services, exposed databases, or TLS misconfigurations were flagged.',
      remediation: 'Inspect captured service versions to confirm all exposed software stays patched.',
    });
  }

  const score = Math.min(100, totalPoints);
  let rating: ExposureSummary['rating'] = 'Minimal';
  if (score >= 70) rating = 'Critical';
  else if (score >= 45) rating = 'Elevated';
  else if (score >= 20) rating = 'Moderate';
  else if (score > 0) rating = 'Low';

  findings.sort((a, b) => b.points - a.points);

  return { score, rating, findings };
}
