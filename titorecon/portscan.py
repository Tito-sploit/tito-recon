"""TCP connect scanning.

Connect scans need no raw sockets and no root, which keeps the tool usable
from a normal laptop or a small VPS during an assessment.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    587: "submission",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    3000: "dev-server",
    3306: "mysql",
    3389: "rdp",
    4443: "https-alt",
    5000: "http-alt",
    5432: "postgresql",
    5601: "kibana",
    5900: "vnc",
    6379: "redis",
    7001: "weblogic",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-proxy",
    8081: "http-alt",
    8443: "https-alt",
    8888: "http-alt",
    9000: "http-alt",
    9200: "elasticsearch",
    9300: "elasticsearch-transport",
    10000: "webmin",
    27017: "mongodb",
}

DEFAULT_PORTS = tuple(sorted(COMMON_PORTS))

HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888, 9000, 5000, 3000, 5601, 9200, 7001}
HTTPS_PORTS = {443, 4443, 8443, 2376}

# Services that should never face the internet.
CRITICAL_SERVICES = {23: "telnet", 6379: "redis", 27017: "mongodb", 9200: "elasticsearch", 2375: "docker"}
HIGH_RISK_SERVICES = {21: "ftp", 445: "smb", 3389: "rdp", 3306: "mysql", 5432: "postgresql", 5900: "vnc", 1433: "mssql", 2049: "nfs"}


def parse_ports(spec: str) -> tuple:
    """Accept "22,80,443" or "1-1024" or a mix."""
    ports = set()
    for chunk in str(spec).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(chunk))
    return tuple(sorted(port for port in ports if 0 < port < 65536))


def _banner(sock, port: int) -> str:
    try:
        sock.settimeout(1.5)
        if port in HTTP_PORTS:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
        elif port in HTTPS_PORTS:
            return ""
        data = sock.recv(256)
    except (socket.timeout, OSError):
        return ""
    text = data.decode("utf-8", "replace").strip()
    return text.splitlines()[0][:120] if text else ""


def scan_port(host: str, port: int, timeout: float = 3.0) -> dict:
    result = {
        "port": port,
        "state": "closed",
        "service": COMMON_PORTS.get(port, "unknown"),
        "banner": "",
    }
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result["state"] = "open"
            result["banner"] = _banner(sock, port)
    except socket.timeout:
        result["state"] = "filtered"
    except ConnectionRefusedError:
        result["state"] = "closed"
    except OSError:
        result["state"] = "filtered"
    return result


def scan(host: str, ports=DEFAULT_PORTS, threads: int = 50, timeout: float = 3.0) -> dict:
    open_ports = []
    with ThreadPoolExecutor(max_workers=max(1, min(threads, len(ports) or 1))) as pool:
        for result in pool.map(lambda port: scan_port(host, port, timeout), ports):
            if result["state"] == "open":
                open_ports.append(result)
    return {
        "host": host,
        "ports_checked": len(ports),
        "open": sorted(open_ports, key=lambda item: item["port"]),
        "count": len(open_ports),
    }
