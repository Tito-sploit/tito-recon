"""HTTP probing: status, headers, page title and TLS certificate details."""

from __future__ import annotations

import datetime
import http.client
import re
import socket
import ssl

USER_AGENT = "tito-recon/1.0 (+https://github.com/Tito-sploit/tito-recon)"

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _tls_details(host: str, port: int, timeout: float) -> dict:
    """Open a verified TLS connection and read the certificate."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        return {"valid": False, "error": str(exc), "version": None}
    except (OSError, ssl.SSLError) as exc:
        return {"valid": False, "error": str(exc), "version": None}

    issuer = dict(part[0] for part in cert.get("issuer", ()) if part)
    subject = dict(part[0] for part in cert.get("subject", ()) if part)
    not_after = cert.get("notAfter")
    days_left = None
    if not_after:
        try:
            expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expiry - datetime.datetime.utcnow()).days
        except ValueError:
            expiry = None
    san = []
    for kind, value in cert.get("subjectAltName", ()):
        if kind == "DNS":
            san.append(value)
    return {
        "valid": True,
        "version": version,
        "issuer": issuer.get("commonName") or issuer.get("organizationName", ""),
        "subject": subject.get("commonName", ""),
        "not_after": not_after,
        "days_left": days_left,
        "san": san,
    }


def probe(host: str, port: int, scheme: str, timeout: float = 8.0) -> dict:
    """Fetch the root path and summarise what came back."""
    result = {
        "url": "%s://%s%s" % (scheme, host, "" if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) else ":%d" % port),
        "host": host,
        "port": port,
        "scheme": scheme,
        "reachable": False,
        "status": None,
        "headers": {},
        "title": "",
        "server": "",
        "tls": None,
        "error": None,
    }

    if scheme == "https":
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        result["tls"] = _tls_details(host, port, timeout)
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)

    try:
        connection.request("GET", "/", headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        response = connection.getresponse()
        body = response.read(65536).decode("utf-8", "replace")
        headers = {key.lower(): value for key, value in response.getheaders()}
        result.update(
            {
                "reachable": True,
                "status": response.status,
                "reason": response.reason,
                "headers": headers,
                "server": headers.get("server", ""),
                "title": _title(body),
                "redirect": headers.get("location", ""),
                "missing_security_headers": [name for name in SECURITY_HEADERS if name not in headers],
                "disclosed": {name: headers[name] for name in DISCLOSURE_HEADERS if name in headers},
            }
        )
    except (http.client.HTTPException, OSError, ssl.SSLError) as exc:
        result["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        connection.close()
    return result


def _title(body: str) -> str:
    match = TITLE_RE.search(body)
    if not match:
        return ""
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title[:160]
