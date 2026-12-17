"""Command line entry point."""

from __future__ import annotations

import argparse
import datetime
import sys

from . import __version__
from .analysis import analyse
from .dns_lookup import DNSClient, RECORD_TYPES
from .portscan import DEFAULT_PORTS, parse_ports, scan
from .report import write_reports
from .subdomains import DEFAULT_WORDLIST, enumerate_subdomains
from .webprobe import probe

AUTHORIZATION_BANNER = """\
Tito Recon performs active checks against a live host.
Use it only on a domain you own or have written permission to test.
Pass --authorized to confirm you hold that permission.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tito-recon",
        description="Authorized external reconnaissance: DNS, subdomains, ports, HTTP headers, client report.",
        epilog=AUTHORIZATION_BANNER,
    )
    parser.add_argument("-d", "--domain", required=True, help="target domain, for example example.com")
    parser.add_argument("--authorized", action="store_true", help="confirm you are authorised to test this target")
    parser.add_argument("--client", default="", help="client name to print on the report")
    parser.add_argument("--out", default="reports", help="directory for the report files (default: reports)")
    parser.add_argument("--formats", default="html,json,md", help="comma separated: html,json,md")
    parser.add_argument("--ports", default="", help="ports to scan, for example 22,80,443 or 1-1024")
    parser.add_argument("--no-ports", action="store_true", help="skip port scanning")
    parser.add_argument("--no-subdomains", action="store_true", help="skip subdomain discovery")
    parser.add_argument("--wordlist", default=DEFAULT_WORDLIST, help="subdomain wordlist path")
    parser.add_argument("--threads", type=int, default=40, help="worker threads (default: 40)")
    parser.add_argument("--timeout", type=float, default=5.0, help="per-connection timeout in seconds (default: 5)")
    parser.add_argument("--quiet", action="store_true", help="print only the report paths")
    parser.add_argument("--version", action="version", version="tito-recon %s" % __version__)
    return parser


def log(message: str, quiet: bool = False) -> None:
    if not quiet:
        print(message, flush=True)


def run(args) -> int:
    domain = args.domain.strip().lower().rstrip(".")
    if not domain or "." not in domain:
        print("error: --domain must be a full domain, for example example.com", file=sys.stderr)
        return 2
    if not args.authorized:
        print(AUTHORIZATION_BANNER, file=sys.stderr)
        print("error: refusing to scan without --authorized", file=sys.stderr)
        return 3

    quiet = args.quiet
    log("[*] target: %s" % domain, quiet)

    client = DNSClient(timeout=max(args.timeout, 5.0))

    log("[*] collecting DNS records", quiet)
    dns_records = client.records(domain, RECORD_TYPES)
    dns_records["DMARC"] = client.query("_dmarc." + domain, "TXT")
    dns_records["DMARC"]["values"] = [answer["data"].strip('"') for answer in dns_records["DMARC"]["answers"]]

    if args.no_subdomains:
        subdomains = {"domain": domain, "resolved": [], "unresolved": [], "errors": [], "count": 0}
        log("[*] subdomain discovery skipped", quiet)
    else:
        log("[*] discovering subdomains (certificate transparency + wordlist)", quiet)
        subdomains = enumerate_subdomains(
            domain,
            wordlist_path=args.wordlist,
            threads=args.threads,
            use_passive=True,
            use_wordlist=True,
        )
        for error in subdomains["errors"]:
            log("    ! %s: %s" % (error["source"], error["error"]), quiet)
    log("    %d subdomain(s) resolved" % len(subdomains["resolved"]), quiet)

    hosts = [domain] + [item["host"] for item in subdomains["resolved"] if item["host"] != domain]
    hosts = list(dict.fromkeys(hosts))

    port_results = []
    if args.no_ports:
        log("[*] port scanning skipped", quiet)
    else:
        ports = parse_ports(args.ports) if args.ports else DEFAULT_PORTS
        for host in hosts[:12]:
            log("[*] scanning %s (%d ports)" % (host, len(ports)), quiet)
            port_results.append(scan(host, ports=ports, threads=args.threads, timeout=args.timeout))

    log("[*] probing HTTP/HTTPS", quiet)
    web_results = []
    for host in hosts[:12]:
        web_results.append(probe(host, 80, "http", timeout=max(args.timeout, 6.0)))
        web_results.append(probe(host, 443, "https", timeout=max(args.timeout, 6.0)))

    log("[*] analysing", quiet)
    summary = analyse(dns_records, subdomains, port_results, web_results)

    report = {
        "tool": "Tito Recon",
        "version": __version__,
        "target": domain,
        "client": args.client,
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "dns": dns_records,
        "subdomains": subdomains,
        "ports": port_results,
        "web": web_results,
        "summary": summary,
    }

    formats = tuple(item.strip() for item in args.formats.split(",") if item.strip())
    paths = write_reports(report, args.out, formats)

    if not quiet:
        print("")
        print("score: %d/100 (grade %s)" % (summary["score"], summary["grade"]))
        for severity in ("critical", "high", "medium", "low"):
            if summary["counts"][severity]:
                print("  %-8s %d" % (severity, summary["counts"][severity]))
    for label, path in paths.items():
        print("%s: %s" % (label, path))
    return 0


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
