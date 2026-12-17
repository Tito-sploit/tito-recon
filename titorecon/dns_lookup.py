"""DNS enumeration over DNS-over-HTTPS.

Record types that a plain ``socket`` cannot ask for (MX, TXT, NS, CAA, SOA)
are fetched from a public DoH JSON endpoint, so the tool needs no dnspython
and no local resolver configuration.
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_RESOLVERS = (
    ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("Google", "https://dns.google/resolve"),
)

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA")

USER_AGENT = "tito-recon/1.0 (+https://github.com/Tito-sploit/tito-recon)"


class DNSClient:
    """Small DoH client with resolver fallback."""

    def __init__(self, timeout: float = 10.0, resolvers=DEFAULT_RESOLVERS) -> None:
        self.timeout = timeout
        self.resolvers = tuple(resolvers)

    def _fetch(self, base: str, name: str, rtype: str) -> dict:
        query = urllib.parse.urlencode({"name": name, "type": rtype})
        request = urllib.request.Request(
            f"{base}?{query}",
            headers={"accept": "application/dns-json", "user-agent": USER_AGENT},
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            return json.loads(response.read().decode("utf-8", "replace"))

    def query(self, name: str, rtype: str) -> dict:
        """Ask every resolver in turn until one answers."""
        last_error = None
        for label, base in self.resolvers:
            try:
                payload = self._fetch(base, name, rtype)
            except (urllib.error.URLError, OSError, ValueError) as exc:
                last_error = "%s: %s" % (label, exc)
                continue
            status = payload.get("Status")
            answers = payload.get("Answer") or []
            return {
                "name": name,
                "type": rtype,
                "resolver": label,
                "status": status,
                "exists": status == 0,
                "answers": [
                    {"data": str(a.get("data", "")), "ttl": a.get("TTL")} for a in answers
                ],
            }
        return {
            "name": name,
            "type": rtype,
            "resolver": None,
            "status": None,
            "exists": False,
            "answers": [],
            "error": last_error or "no resolver answered",
        }

    def records(self, name: str, types=RECORD_TYPES) -> dict:
        """Fetch every record type and flatten the answers to plain strings."""
        collected = {}
        for rtype in types:
            result = self.query(name, rtype)
            values = [answer["data"] for answer in result["answers"]]
            collected[rtype] = {
                "values": values,
                "exists": result["exists"],
                "status": result["status"],
                "resolver": result["resolver"],
                "error": result.get("error"),
            }
        return collected


def txt_values(records: dict) -> list:
    """TXT records come back with surrounding quotes; strip them for reading."""
    out = []
    for value in records.get("TXT", {}).get("values", []):
        out.append(value.replace('" "', "").strip('"'))
    return out


def resolve_addresses(host: str) -> list:
    """System resolver lookup, used by the subdomain brute forcer."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    addresses = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    return addresses
