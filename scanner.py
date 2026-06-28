"""
Network Recon & Port Scanner
=============================
Python-based network reconnaissance tool for pentest engagements.
Performs host discovery, port scanning, service fingerprinting,
banner grabbing, and outputs structured recon reports.
No external dependencies beyond the standard library.
"""

import socket
import json
import struct
import time
import concurrent.futures
import ipaddress
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional


# ---------------------------------------------------------------------------
# Common ports & service signatures
# ---------------------------------------------------------------------------

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 587: "SMTP Submission", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1433: "MSSQL",
    1521: "Oracle DB", 2049: "NFS", 2375: "Docker", 2376: "Docker TLS",
    3306: "MySQL", 3389: "RDP", 4444: "Metasploit default", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM HTTP", 5986: "WinRM HTTPS", 6379: "Redis",
    8080: "HTTP Alt", 8443: "HTTPS Alt", 8888: "HTTP Alt", 9200: "Elasticsearch",
    27017: "MongoDB", 5601: "Kibana", 4848: "GlassFish Admin",
}

HIGH_VALUE_PORTS = {21, 22, 23, 25, 80, 135, 139, 443, 445, 3306, 3389, 5432, 6379, 27017, 9200}

BANNER_PROBES = {
    21:  b"",
    22:  b"",
    23:  b"",
    25:  b"EHLO recon\r\n",
    80:  b"HEAD / HTTP/1.0\r\n\r\n",
    110: b"",
    143: b"",
    443: None,  # skip — needs TLS
    3306: b"",
    5432: b"",
}

SERVICE_SIGNATURES = {
    b"SSH":          "SSH",
    b"220":          "FTP/SMTP/POP3",
    b"HTTP":         "HTTP",
    b"MySQL":        "MySQL",
    b"PostgreSQL":   "PostgreSQL",
    b"Redis":        "Redis",
    b"MongoDB":      "MongoDB",
    b"+OK":          "POP3",
    b"* OK":         "IMAP",
    b"RFB":          "VNC",
}


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class PortResult:
    port: int
    protocol: str = "tcp"
    state: str = "closed"          # open / closed / filtered
    service: str = "unknown"
    banner: str = ""
    response_ms: float = 0.0
    high_value: bool = False
    notes: str = ""


@dataclass
class HostReport:
    target: str
    ip: str
    hostname: str
    scan_started: str
    scan_completed: str
    ports_scanned: int
    open_ports: list[PortResult]
    os_hints: list[str]
    risk_findings: list[str]
    summary: str


# ---------------------------------------------------------------------------
# Core scanning functions
# ---------------------------------------------------------------------------

def resolve_target(target: str) -> tuple[str, str]:
    """Resolve hostname to IP and vice versa."""
    try:
        ip = socket.gethostbyname(target)
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = target if target != ip else "unknown"
        return ip, hostname
    except socket.gaierror as e:
        raise ValueError(f"Cannot resolve target '{target}': {e}")


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """Attempt to grab service banner."""
    if port not in BANNER_PROBES or BANNER_PROBES[port] is None:
        return ""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            probe = BANNER_PROBES.get(port, b"")
            if probe:
                s.sendall(probe)
            time.sleep(0.3)
            banner = s.recv(1024)
            return banner.decode("utf-8", errors="replace").strip()[:200]
    except Exception:
        return ""


def identify_service(port: int, banner: str) -> str:
    """Identify service from port number and banner content."""
    if banner:
        banner_bytes = banner.encode("utf-8", errors="replace")
        for sig, svc in SERVICE_SIGNATURES.items():
            if sig in banner_bytes:
                return svc
    return COMMON_PORTS.get(port, "unknown")


def scan_port(ip: str, port: int, timeout: float = 1.5) -> PortResult:
    """Scan a single TCP port."""
    result = PortResult(port=port, high_value=port in HIGH_VALUE_PORTS)
    start = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            result.response_ms = round((time.monotonic() - start) * 1000, 1)
            result.state = "open"
            result.banner = grab_banner(ip, port, timeout)
            result.service = identify_service(port, result.banner)

            # Flag noteworthy findings
            if port == 23:
                result.notes = "Telnet — plaintext protocol, high risk"
            elif port == 21 and "anonymous" in result.banner.lower():
                result.notes = "Anonymous FTP login may be enabled"
            elif port in (6379, 27017, 9200) and result.state == "open":
                result.notes = "Database exposed — check authentication"
            elif port == 445:
                result.notes = "SMB — check for EternalBlue / authentication bypass"
            elif port == 3389:
                result.notes = "RDP exposed — check for BlueKeep, enforce NLA"
            elif port == 4444:
                result.notes = "Default Metasploit port — investigate immediately"
            elif port == 2375:
                result.notes = "Docker daemon exposed without TLS — critical"

    except socket.timeout:
        result.state = "filtered"
    except (ConnectionRefusedError, OSError):
        result.state = "closed"

    return result


def scan_host(target: str, ports: Optional[list[int]] = None,
              max_workers: int = 100, timeout: float = 1.5) -> HostReport:
    """Full host scan with concurrent port scanning."""

    if ports is None:
        ports = list(COMMON_PORTS.keys())

    started = datetime.now(timezone.utc).isoformat()
    ip, hostname = resolve_target(target)

    print(f"[*] Scanning {target} ({ip}) — {len(ports)} ports")

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_port, ip, port, timeout): port for port in ports}
        results = []
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())

    open_ports = sorted(
        [r for r in results if r.state == "open"],
        key=lambda x: x.port
    )

    # OS hinting from open ports
    os_hints = []
    open_set = {r.port for r in open_ports}
    if 135 in open_set or 139 in open_set or 445 in open_set:
        os_hints.append("Windows (NetBIOS/SMB ports open)")
    if 22 in open_set and 111 in open_set:
        os_hints.append("Linux/Unix (SSH + RPC)")
    if 3389 in open_set:
        os_hints.append("Windows (RDP)")
    if 5985 in open_set or 5986 in open_set:
        os_hints.append("Windows (WinRM)")

    # Risk findings
    risk = []
    for r in open_ports:
        if r.notes:
            risk.append(f"Port {r.port}/{r.service}: {r.notes}")
    if not any(r.port in (22, 443, 5986) for r in open_ports) and open_ports:
        risk.append("No encrypted management channel detected")
    high_value_open = [r for r in open_ports if r.high_value]
    if len(high_value_open) > 5:
        risk.append(f"Large attack surface: {len(high_value_open)} high-value ports open")

    summary = (
        f"Scanned {len(ports)} ports on {ip}. "
        f"Found {len(open_ports)} open. "
        f"{len(risk)} risk finding(s)."
    )

    return HostReport(
        target         = target,
        ip             = ip,
        hostname       = hostname,
        scan_started   = started,
        scan_completed = datetime.now(timezone.utc).isoformat(),
        ports_scanned  = len(ports),
        open_ports     = open_ports,
        os_hints       = os_hints,
        risk_findings  = risk,
        summary        = summary,
    )


def print_report(report: HostReport):
    print(f"\n{'='*65}")
    print(f"  TARGET   : {report.target} ({report.ip})")
    print(f"  HOSTNAME : {report.hostname}")
    print(f"  SCANNED  : {report.ports_scanned} ports")
    print(f"  OPEN     : {len(report.open_ports)}")
    if report.os_hints:
        print(f"  OS HINTS : {', '.join(report.os_hints)}")
    print(f"{'='*65}")
    print(f"  {'PORT':<8} {'STATE':<10} {'SERVICE':<20} {'BANNER'}")
    print(f"  {'-'*60}")
    for p in report.open_ports:
        banner_short = p.banner[:35].replace("\n", " ") + ("…" if len(p.banner) > 35 else "")
        marker = " ⚠" if p.high_value else ""
        print(f"  {p.port:<8} {p.state:<10} {p.service:<20} {banner_short}{marker}")
    if report.risk_findings:
        print(f"\n  RISK FINDINGS:")
        for r in report.risk_findings:
            print(f"    [!] {r}")
    print(f"\n  {report.summary}")
    print(f"{'='*65}\n")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python scanner.py <target> [port1,port2,...] [output.json]")
        print("Example: python scanner.py scanme.nmap.org")
        print("Example: python scanner.py 192.168.1.1 22,80,443,3306 report.json")
        sys.exit(1)

    target = sys.argv[1]
    ports  = [int(p) for p in sys.argv[2].split(",")] if len(sys.argv) > 2 else None
    output = sys.argv[3] if len(sys.argv) > 3 else None

    report = scan_host(target, ports)
    print_report(report)

    if output:
        data = asdict(report)
        with open(output, "w") as f:
            json.dump(data, f, indent=2)
        print(f"[+] Report saved to {output}")
