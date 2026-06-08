# PortMapper

> Fast async port scanner with service fingerprinting and JSON report output

## What it does
Scans a host or CIDR range for open TCP ports using Python's `asyncio` for high-speed concurrent probing. For open ports, sends protocol-specific banners to fingerprint the running service (HTTP, SSH, FTP, SMTP, MySQL, etc.) and outputs a structured JSON report.

## Quick Start
```bash
git clone https://github.com/yourusername/PortMapper
pip install -r requirements.txt

python -m portmapper 192.168.1.1               # scan common ports
python -m portmapper 192.168.1.0/24 -p 1-1000  # CIDR range, port range
python -m portmapper 10.0.0.1 --top 100        # top 100 well-known ports
python -m portmapper 10.0.0.1 -o report.json   # save JSON report
```

## Features
- Async TCP connect scan using `asyncio` (thousands of concurrent probes)
- CIDR range support: `192.168.1.0/24`
- Port range: `1-65535`, or `--top 100/1000`
- Service fingerprinting: sends crafted banners, reads responses
- Detects: HTTP, HTTPS, SSH, FTP, SMTP, POP3, IMAP, MySQL, Redis, MongoDB
- Version detection from banner strings
- JSON + human-readable report output
- Rate limiting (`--rate`) to avoid flooding

## Tech Stack
| Tool | Why |
|------|-----|
| Python 3.11+ | `asyncio` for concurrent TCP connects |
| `ipaddress` | CIDR range expansion |
| `click` | CLI |
| `rich` | Live progress + results table |

## Example Output
```json
{
  "host": "192.168.1.1",
  "scanned_at": "2026-06-08T12:00:00Z",
  "open_ports": [
    { "port": 22,  "service": "SSH",   "version": "OpenSSH 8.9" },
    { "port": 80,  "service": "HTTP",  "server": "nginx/1.24.0" },
    { "port": 3306,"service": "MySQL", "version": "8.0.36"      }
  ]
}
```

> **Use only on networks you own or have explicit permission to scan.**
