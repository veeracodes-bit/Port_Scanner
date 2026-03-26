# PortRecon — Advanced Web-Based Port Scanner

A full-featured ethical hacking tool with a hacker-terminal web UI built using Python + Flask.

## Features
- **TCP Connect Scan** — Multi-threaded, blazing fast
- **Service Detection** — Detects HTTP, SSH, FTP, SMTP, MySQL, Redis, MongoDB, and more via banner grabbing
- **OS Fingerprinting** — Uses ICMP ping TTL analysis to guess OS (Linux, Windows, Cisco)
- **Export** — Download results as CSV or JSON
- **Live filter & sort** on results table
- **Matrix rain terminal UI** — Looks legit in your portfolio

## Project Structure
```
port_scanner/
├── app.py              # Flask backend (all scan logic)
├── requirements.txt
├── templates/
│   └── index.html      # Full frontend UI
└── exports/            # (optional) local export folder
```

## Setup

```bash
# 1. Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py
```

Then open: **http://localhost:5000**

## Usage

| Field         | Options                                      |
|---------------|----------------------------------------------|
| Host          | IP address or hostname (e.g. scanme.nmap.org)|
| Port Range    | Common / 1-1024 / 1-10000 / All / Custom     |
| Threads       | 50 (stealth) → 500 (aggressive)              |
| Timeout       | 0.5s – 3.0s                                  |
| Service Det.  | Toggle ON/OFF                                |
| OS Fingerprint| Toggle ON/OFF                                |

## Legal Notice
> Only scan systems you OWN or have EXPLICIT written permission to scan.
> Unauthorized port scanning is illegal in many jurisdictions.
> This tool is for educational and ethical security testing purposes only.

## How OS Fingerprinting Works

Ping TTL values reveal OS type:
| TTL Range | OS                        |
|-----------|---------------------------|
| 0 – 64    | Linux / macOS / Android   |
| 65 – 128  | Windows                   |
| 129 – 255 | Cisco / Network Devices   |

## Service Detection Method
1. TCP connect to port
2. Send appropriate probe (HTTP GET, raw newline, etc.)
3. Read banner (first 1024 bytes)
4. Match patterns: SSH version strings, HTTP Server headers, MySQL handshake, Redis PONG, etc.

## Extending the Tool
- Add UDP scanning (use `socket.SOCK_DGRAM`)
- Integrate Nmap via `python-nmap` for SYN scan (requires root)
- Add CVE lookup per service version using NVD API
- Add email alerts when critical ports found open
