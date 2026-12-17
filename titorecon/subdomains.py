"""Subdomain discovery: passive certificate sources plus a DNS wordlist pass.

Passive sources find hosts nobody links to, because a certificate had to be
issued for them at some point. The wordlist pass catches hosts that never had
a public certificate. Three passive sources are tried in order and merged,
since any one of them can rate limit or block a given client.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .dns_lookup import resolve_addresses

USER_AGENT = "tito-recon/1.0 (+https://github.com/Tito-sploit/tito-recon)"

DEFAULT_WORDLIST = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "wordlists",
    "subdomains.txt",
)


def _get(url: str, timeout: float, accept: str = "application/json") -> str:
    request = urllib.request.Request(url, headers={"user-agent": USER_AGENT, "accept": accept})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def _clean(name: str, domain: str):
    name = name.strip().lower().lstrip("*.").rstrip(".")
    if not name or " " in name or "@" in name:
        return None
    if name == domain or name.endswith("." + domain):
        return name
    return None


def from_crtsh(domain: str, timeout: float = 40.0) -> list:
    """Certificate transparency via crt.sh."""
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": "%." + domain, "output": "json"})
    entries = json.loads(_get(url, timeout))
    hosts = []
    for entry in entries if isinstance(entries, list) else []:
        names = str(entry.get("name_value", "")).splitlines()
        names.append(str(entry.get("common_name", "")))
        for name in names:
            clean = _clean(name, domain)
            if clean:
                hosts.append(clean)
    return hosts


def from_certspotter(domain: str, timeout: float = 30.0) -> list:
    """Certificate transparency via the Cert Spotter API."""
    url = (
        "https://api.certspotter.com/v1/issuances?"
        + urllib.parse.urlencode({"domain": domain, "include_subdomains": "true", "expand": "dns_names"})
    )
    entries = json.loads(_get(url, timeout))
    hosts = []
    for entry in entries if isinstance(entries, list) else []:
        for name in entry.get("dns_names", []) or []:
            clean = _clean(name, domain)
            if clean:
                hosts.append(clean)
    return hosts


def from_hackertarget(domain: str, timeout: float = 20.0) -> list:
    """Host search API: plain CSV of host,address pairs."""
    url = "https://api.hackertarget.com/hostsearch/?" + urllib.parse.urlencode({"q": domain})
    body = _get(url, timeout, accept="text/plain")
    hosts = []
    for line in body.splitlines():
        host = line.split(",")[0]
        clean = _clean(host, domain)
        if clean:
            hosts.append(clean)
    return hosts


PASSIVE_SOURCES = (
    ("crt.sh", from_crtsh),
    ("certspotter", from_certspotter),
    ("hackertarget", from_hackertarget),
)


def passive_discovery(domain: str) -> tuple:
    """Run every passive source, merging what each one returns."""
    found = {}
    errors = []
    for label, fetch in PASSIVE_SOURCES:
        try:
            names = fetch(domain)
        except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append({"source": label, "error": str(exc)})
            continue
        if not names:
            errors.append({"source": label, "error": "no names returned"})
            continue
        for name in names:
            found.setdefault(name, set()).add(label)
    return found, errors


def load_wordlist(path: str = DEFAULT_WORDLIST) -> list:
    words = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                word = line.strip().lower()
                if word and not word.startswith("#"):
                    words.append(word)
    except OSError:
        return []
    return words


def _resolve_candidate(host: str) -> tuple:
    return host, resolve_addresses(host)


def brute_force(domain: str, words: list, threads: int = 25) -> list:
    """Resolve word.domain for every word, in parallel."""
    if not words:
        return []
    found = []
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        for host, addresses in pool.map(
            _resolve_candidate, ["%s.%s" % (word, domain) for word in words]
        ):
            if addresses:
                found.append({"host": host, "addresses": addresses, "sources": ["wordlist"]})
    return sorted(found, key=lambda item: item["host"])


def enumerate_subdomains(
    domain: str,
    wordlist_path: str = DEFAULT_WORDLIST,
    threads: int = 25,
    use_passive: bool = True,
    use_wordlist: bool = True,
) -> dict:
    """Combine every source, resolve the hosts, and flag entries that died."""
    sources = {}
    errors = []

    if use_passive:
        found, passive_errors = passive_discovery(domain)
        errors.extend(passive_errors)
        for host, labels in found.items():
            sources.setdefault(host, set()).update(labels)

    if use_wordlist:
        words = load_wordlist(wordlist_path)
        if not words:
            errors.append({"source": "wordlist", "error": "wordlist missing or empty: %s" % wordlist_path})
        else:
            for item in brute_force(domain, words, threads=threads):
                sources.setdefault(item["host"], set()).update(item["sources"])

    hosts = sorted(sources)
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        results = list(pool.map(_resolve_candidate, hosts))

    resolved = []
    unresolved = []
    for host, addresses in results:
        entry = {
            "host": host,
            "addresses": addresses,
            "sources": sorted(sources.get(host, [])),
        }
        if addresses:
            resolved.append(entry)
        else:
            # Named in a certificate but no longer resolving: retired, or a
            # dangling record worth a manual takeover check.
            unresolved.append(entry)

    return {
        "domain": domain,
        "resolved": resolved,
        "unresolved": unresolved,
        "errors": errors,
        "count": len(resolved),
    }
