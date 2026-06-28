# Network Recon & Port Scanner

Python-based network reconnaissance tool for pentest engagements. Performs concurrent TCP port scanning, service fingerprinting via banner grabbing, OS hinting, and risk finding generation — structured output for pentest reporting.

---

## Features

- Concurrent port scanning (configurable thread pool)
- Banner grabbing for 15+ common services
- Service identification from port + banner signatures
- OS hinting from open port patterns (Windows/Linux)
- Automatic risk flagging: Telnet, unauthenticated databases, exposed Docker daemon, default Metasploit port, RDP/SMB attack surface
- JSON report output for integration with pentest reporting pipelines
- No external dependencies — pure Python standard library

---

## Quick start

```bash
git clone https://github.com/AhsenSiddique/network-recon
cd network-recon

# Scan common ports on a target (use only on systems you own or have permission to test)
python scanner.py scanme.nmap.org

# Scan specific ports
python scanner.py 192.168.1.1 22,80,443,3306,3389,5432

# Save JSON report
python scanner.py 192.168.1.1 report.json
```

---

## Example output

```
=================================================================
  TARGET   : scanme.nmap.org (45.33.32.156)
  HOSTNAME : scanme.nmap.org
  SCANNED  : 43 ports
  OPEN     : 4
  OS HINTS : Linux/Unix (SSH + RPC)
=================================================================
  PORT     STATE      SERVICE              BANNER
  -------- ---------- -------------------- ---------
  22       open       SSH                  SSH-2.0-OpenSSH_6.6.1p1 … ⚠
  80       open       HTTP                 HTTP/1.1 200 OK … ⚠
  9929     open       unknown
  31337    open       unknown

  RISK FINDINGS:
    [!] Large attack surface: 2 high-value ports open

  Scanned 43 ports on 45.33.32.156. Found 4 open. 1 risk finding(s).
=================================================================
```

---

## Legal notice

Only use against systems you own or have explicit written permission to test. Unauthorized port scanning may be illegal in your jurisdiction.

---

## Extending

Plug in Shodan or Censys for passive recon before active scanning:
```python
import requests
r = requests.get(f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_KEY}")
data = r.json()
```

---

*Built by Ahsen Siddique — [github.com/AhsenSiddique](https://github.com/AhsenSiddique)*
