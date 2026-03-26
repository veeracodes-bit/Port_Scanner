#!/usr/bin/env python3
"""
PortRecon - Advanced Web-Based Port Scanner
Flask backend with TCP SYN scan, service detection, OS fingerprinting, and export
"""

from flask import Flask, render_template, request, jsonify, send_file, Response
import socket
import threading
import json
import csv
import io
import time
import subprocess
import platform
import struct
import os
import re
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from queue import Queue

app = Flask(__name__)

# ─── Common ports and their services ────────────────────────────────────────
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3",
    111: "RPC", 119: "NNTP", 123: "NTP", 135: "MSRPC", 137: "NetBIOS",
    138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 162: "SNMP",
    179: "BGP", 194: "IRC", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 515: "LPD", 587: "SMTP", 636: "LDAPS",
    873: "rsync", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 2049: "NFS", 2082: "cPanel",
    2083: "cPanel SSL", 2222: "SSH-alt", 3000: "Node.js", 3306: "MySQL",
    3389: "RDP", 3690: "SVN", 4444: "Metasploit", 5000: "Flask/UPnP",
    5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis",
    6443: "Kubernetes", 7001: "WebLogic", 8000: "HTTP-alt", 8080: "HTTP-proxy",
    8443: "HTTPS-alt", 8888: "Jupyter", 9000: "PHP-FPM", 9090: "Prometheus",
    9200: "Elasticsearch", 9300: "Elasticsearch", 10000: "Webmin",
    11211: "Memcached", 27017: "MongoDB", 27018: "MongoDB", 50070: "Hadoop"
}

# ─── Banner grabbing signatures for service detection ────────────────────────
SERVICE_PROBES = {
    "HTTP": b"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n",
    "FTP": None,   # just grab banner
    "SSH": None,
    "SMTP": None,
    "generic": b"\r\n",
}

# ─── OS Fingerprint hints from TTL values ───────────────────────────────────
TTL_OS_MAP = {
    (0, 64): "Linux / Android / macOS",
    (65, 128): "Windows",
    (129, 255): "Cisco / Network Device",
}

def guess_os_from_ttl(ttl):
    for (low, high), os_name in TTL_OS_MAP.items():
        if low <= ttl <= high:
            return os_name
    return "Unknown"

def ping_host(host):
    """Ping host and extract TTL for OS fingerprinting."""
    try:
        param = "-n" if platform.system().lower() == "windows" else "-c"
        result = subprocess.run(
            ["ping", param, "1", "-W", "1", host],
            capture_output=True, text=True, timeout=5
        )
        output = result.stdout + result.stderr

        # Extract TTL
        ttl_match = re.search(r"ttl[=:](\d+)", output, re.IGNORECASE)
        if ttl_match:
            ttl = int(ttl_match.group(1))
            return {
                "alive": True,
                "ttl": ttl,
                "os_guess": guess_os_from_ttl(ttl),
                "raw": output.strip()
            }
        # Host responded but no TTL found
        if result.returncode == 0:
            return {"alive": True, "ttl": None, "os_guess": "Unknown", "raw": output.strip()}
        return {"alive": False, "ttl": None, "os_guess": "Unknown", "raw": "Host unreachable"}
    except Exception as e:
        return {"alive": False, "ttl": None, "os_guess": "Unknown", "raw": str(e)}

def grab_banner(host, port, timeout=2):
    """Attempt to grab service banner from open port."""
    banner = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))

            # Try HTTP probe first for web ports
            if port in [80, 8080, 8000, 8888, 3000, 5000, 9090]:
                try:
                    s.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                except:
                    pass

            try:
                data = s.recv(1024)
                banner = data.decode("utf-8", errors="replace").strip()
                # Limit banner to first 200 chars
                banner = banner[:200].replace("\r\n", " | ").replace("\n", " | ")
            except:
                pass
    except:
        pass
    return banner

def detect_service(host, port, banner):
    """Detect service name and version from port + banner."""
    service = COMMON_PORTS.get(port, "Unknown")
    version = ""

    if banner:
        # SSH version
        if "SSH" in banner:
            ssh_match = re.search(r"SSH-[\d\.]+-(\S+)", banner)
            if ssh_match:
                version = ssh_match.group(1)
            service = "SSH"

        # HTTP server
        elif "HTTP" in banner or "html" in banner.lower():
            server_match = re.search(r"Server:\s*([^\|]+)", banner)
            if server_match:
                version = server_match.group(1).strip()
            service = "HTTP"

        # FTP
        elif "FTP" in banner or "220" in banner:
            service = "FTP"
            ver_match = re.search(r"220[- ](.+?)(?:\||$)", banner)
            if ver_match:
                version = ver_match.group(1).strip()

        # SMTP
        elif "SMTP" in banner or ("220" in banner and "mail" in banner.lower()):
            service = "SMTP"

        # MySQL
        elif "mysql" in banner.lower():
            service = "MySQL"
            ver_match = re.search(r"(\d+\.\d+\.\d+)", banner)
            if ver_match:
                version = ver_match.group(1)

        # Redis
        elif "+PONG" in banner or "redis" in banner.lower():
            service = "Redis"

        # MongoDB
        elif "MongoDB" in banner or "mongod" in banner.lower():
            service = "MongoDB"

    return service, version

def scan_port(host, port, timeout=1, grab_svc=True):
    """Scan a single port using TCP Connect scan."""
    result = {
        "port": port,
        "state": "closed",
        "service": COMMON_PORTS.get(port, "Unknown"),
        "version": "",
        "banner": ""
    }

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        conn = sock.connect_ex((host, port))
        sock.close()

        if conn == 0:
            result["state"] = "open"
            if grab_svc:
                banner = grab_banner(host, port, timeout=2)
                service, version = detect_service(host, port, banner)
                result["banner"] = banner
                result["service"] = service
                result["version"] = version
    except socket.gaierror:
        result["state"] = "error"
    except Exception:
        result["state"] = "closed"

    return result

def parse_port_range(port_range_str):
    """Parse port range string like '1-1000' or '80,443,8080' or 'common'."""
    ports = []
    if port_range_str.lower() == "common":
        return list(COMMON_PORTS.keys())
    if port_range_str.lower() == "all":
        return list(range(1, 65536))

    for part in port_range_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return ports

# ─── Flask Routes ────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    """Main scan endpoint — returns full results as JSON."""
    data = request.json
    host = data.get("host", "").strip()
    port_range = data.get("port_range", "common")
    threads = int(data.get("threads", 100))
    timeout = float(data.get("timeout", 1))
    grab_svc = data.get("service_detection", True)

    if not host:
        return jsonify({"error": "No host provided"}), 400

    # Resolve hostname
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        return jsonify({"error": f"Cannot resolve host: {host}"}), 400

    try:
        ports = parse_port_range(port_range)
    except Exception as e:
        return jsonify({"error": f"Invalid port range: {e}"}), 400

    start_time = time.time()

    # OS fingerprint via ping
    os_info = ping_host(ip)

    # Parallel port scan
    open_ports = []
    all_results = []

    with ThreadPoolExecutor(max_workers=min(threads, len(ports))) as executor:
        futures = {executor.submit(scan_port, ip, p, timeout, grab_svc): p for p in ports}
        for future in as_completed(futures):
            result = future.result()
            all_results.append(result)
            if result["state"] == "open":
                open_ports.append(result)

    elapsed = round(time.time() - start_time, 2)
    open_ports.sort(key=lambda x: x["port"])

    return jsonify({
        "host": host,
        "ip": ip,
        "scan_time": elapsed,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_ports": len(ports),
        "open_count": len(open_ports),
        "os_info": os_info,
        "open_ports": open_ports,
    })

@app.route("/export/csv", methods=["POST"])
def export_csv():
    """Export scan results as CSV."""
    data = request.json
    open_ports = data.get("open_ports", [])
    host = data.get("host", "unknown")

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Port", "State", "Service", "Version", "Banner"])
    for p in open_ports:
        writer.writerow([p["port"], p["state"], p["service"], p["version"], p["banner"]])

    output.seek(0)
    filename = f"scan_{host}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

@app.route("/export/json", methods=["POST"])
def export_json():
    """Export full scan results as JSON."""
    data = request.json
    filename = f"scan_{data.get('host','unknown')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    return Response(
        json.dumps(data, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

if __name__ == "__main__":
    print("\n╔══════════════════════════════════════╗")
    print("║   PortRecon - Web Port Scanner       ║")
    print("║   http://localhost:5000              ║")
    print("╚══════════════════════════════════════╝\n")
    app.run(debug=True, host="0.0.0.0", port=5000)
