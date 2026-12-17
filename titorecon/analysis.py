"""Turn raw recon output into findings a client can read.

Every finding carries a severity, a plain-language explanation and a
recommendation, because the report is what gets handed over. Repeated issues
found on several hosts are merged into one finding with a list of affected
hosts, so a large estate does not drown the report in duplicates.
"""

from __future__ import annotations

from .portscan import CRITICAL_SERVICES, HIGH_RISK_SERVICES

SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

HEADER_LABELS = {
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}

HEADER_RECOMMENDATIONS = {
    "x-frame-options": "Send X-Frame-Options: DENY or SAMEORIGIN on every response, or use frame-ancestors in the Content-Security-Policy.",
    "x-content-type-options": "Send X-Content-Type-Options: nosniff on every response so browsers stop guessing content types.",
    "referrer-policy": "Send Referrer-Policy: strict-origin-when-cross-origin, or no-referrer if the site needs nothing passed on.",
}


class Findings:
    """Collector that merges the same issue across hosts."""

    def __init__(self) -> None:
        self._items = {}

    def add(self, title, severity, area, detail, recommendation, affected=None):
        key = (title, area)
        item = self._items.get(key)
        if item is None:
            self._items[key] = {
                "title": title,
                "severity": severity,
                "area": area,
                "detail": detail,
                "recommendation": recommendation,
                "affected": [affected] if affected else [],
            }
            return
        if affected and affected not in item["affected"]:
            item["affected"].append(affected)

    def items(self) -> list:
        out = []
        for item in self._items.values():
            if len(item["affected"]) > 1:
                item["detail"] = "%s Also seen on: %s." % (
                    item["detail"].rstrip(),
                    ", ".join(item["affected"][1:]),
                )
            out.append(item)
        return out


def analyse(dns_records, subdomains, port_results, web_results) -> dict:
    findings = Findings()
    txt = " ".join(value.lower() for value in dns_records.get("TXT", {}).get("values", []))

    # --- email and domain authentication -------------------------------
    if "v=spf1" not in txt:
        findings.add(
            "No SPF record",
            "medium",
            "DNS / email",
            "No SPF policy is published for the domain, so anyone can send mail claiming to be from it.",
            "Publish a TXT record starting with v=spf1 that lists your sending servers and ends in -all.",
        )
    elif "-all" not in txt:
        findings.add(
            "SPF policy is not strict",
            "low",
            "DNS / email",
            "An SPF record exists but does not end in -all, so receivers may still accept forged mail.",
            "Tighten the SPF record to end in -all once every legitimate sender is listed.",
        )
    if not dns_records.get("DMARC", {}).get("exists"):
        findings.add(
            "No DMARC record",
            "medium",
            "DNS / email",
            "The _dmarc record is missing, so receivers get no instruction for handling mail that fails SPF or DKIM.",
            "Publish a _dmarc TXT record starting with p=none for monitoring, then move to p=quarantine or p=reject.",
        )
    if not dns_records.get("CAA", {}).get("exists"):
        findings.add(
            "No CAA record",
            "low",
            "DNS",
            "Without CAA, any certificate authority may issue a certificate for the domain.",
            "Add CAA records naming only the certificate authorities you actually use.",
        )

    # --- exposed services ----------------------------------------------
    for host_result in port_results:
        host = host_result["host"]
        for entry in host_result["open"]:
            port = entry["port"]
            if port in CRITICAL_SERVICES:
                findings.add(
                    "%s exposed on port %d" % (CRITICAL_SERVICES[port].title(), port),
                    "critical",
                    "Exposed service",
                    "%s answers on port %d. This service should not be reachable from the internet and is routinely abused for data theft or remote code execution." % (host, port),
                    "Firewall the port to trusted networks only, and require authentication plus encryption if it must stay reachable.",
                    affected=host,
                )
            elif port in HIGH_RISK_SERVICES:
                findings.add(
                    "%s exposed on port %d" % (HIGH_RISK_SERVICES[port].title(), port),
                    "high",
                    "Exposed service",
                    "%s answers on port %d. Administrative and database services on the public internet are brute-forced continuously." % (host, port),
                    "Restrict access by IP allowlist or VPN, and enforce strong authentication and rate limiting.",
                    affected=host,
                )
            elif entry["banner"] and "server" in entry["banner"].lower():
                findings.add(
                    "Version disclosure on port %d" % port,
                    "low",
                    "Information disclosure",
                    "%s reveals software in its banner: %s" % (host, entry["banner"]),
                    "Suppress version strings in service banners so attackers cannot target known CVEs directly.",
                    affected=host,
                )

    # --- web layer ------------------------------------------------------
    https_hosts = [item for item in web_results if item["scheme"] == "https" and item["reachable"]]
    for item in web_results:
        if not item["reachable"]:
            continue
        label = item["url"]
        tls = item.get("tls") or {}
        if item["scheme"] == "https":
            if tls.get("valid") is False:
                findings.add(
                    "Invalid or untrusted certificate",
                    "high",
                    "TLS",
                    "%s presents a certificate that fails validation: %s" % (label, tls.get("error", "unknown error")),
                    "Install a certificate from a trusted authority covering the exact hostname, and renew it automatically.",
                    affected=label,
                )
            elif tls.get("days_left") is not None and tls["days_left"] < 30:
                findings.add(
                    "Certificate expires in %d days" % tls["days_left"],
                    "medium",
                    "TLS",
                    "The certificate for %s expires on %s." % (label, tls.get("not_after", "")),
                    "Renew now and automate renewal so expiry cannot take the site down.",
                    affected=label,
                )
            if "strict-transport-security" in item["missing_security_headers"]:
                findings.add(
                    "Missing HSTS header",
                    "medium",
                    "Web headers",
                    "%s does not send Strict-Transport-Security, so a first request can be downgraded to plain HTTP." % label,
                    "Send Strict-Transport-Security with a max-age of at least one year, and add preload once confident.",
                    affected=label,
                )
            if "content-security-policy" in item["missing_security_headers"]:
                findings.add(
                    "Missing Content-Security-Policy",
                    "medium",
                    "Web headers",
                    "%s has no CSP, so the browser gets no instruction limiting where scripts may load from." % label,
                    "Add a Content-Security-Policy that allows only the sources the site actually uses.",
                    affected=label,
                )
        for header in ("x-frame-options", "x-content-type-options", "referrer-policy"):
            if header in item["missing_security_headers"]:
                findings.add(
                    "Missing %s header" % HEADER_LABELS[header],
                    "low",
                    "Web headers",
                    "%s does not send %s." % (label, HEADER_LABELS[header]),
                    HEADER_RECOMMENDATIONS[header],
                    affected=label,
                )
        if item.get("disclosed"):
            findings.add(
                "Technology disclosure in headers",
                "low",
                "Information disclosure",
                "%s advertises: %s" % (label, ", ".join("%s=%s" % pair for pair in item["disclosed"].items())),
                "Remove or generalise headers that name product versions.",
                affected=label,
            )

    if web_results and not https_hosts:
        findings.add(
            "No HTTPS service answered",
            "high",
            "TLS",
            "No host returned a usable HTTPS response, so traffic to the site can be read or modified in transit.",
            "Serve the site over HTTPS only and redirect all HTTP requests to it.",
        )

    # --- subdomains ------------------------------------------------------
    unresolved = subdomains.get("unresolved", [])
    if unresolved:
        findings.add(
            "%d subdomain(s) named in certificates no longer resolve" % len(unresolved),
            "medium",
            "Attack surface",
            "These hosts appear in certificate transparency but return no address: %s. A record still pointing at a service you no longer control can be taken over."
            % ", ".join(item["host"] for item in unresolved[:10]),
            "Confirm each host is retired and delete its DNS records, or re-point it at a service you control.",
        )

    # --- score -----------------------------------------------------------
    collected = findings.items()
    penalty = sum(SEVERITY_WEIGHT[finding["severity"]] for finding in collected)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in collected:
        counts[finding["severity"]] += 1
    collected.sort(key=lambda item: SEVERITY_ORDER.index(item["severity"]))

    return {
        "score": score,
        "grade": grade,
        "counts": counts,
        "findings": collected,
    }
