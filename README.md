# Tito Recon

Authorized external reconnaissance for security assessments: DNS records,
subdomains, open ports, HTTP headers and TLS, collected in one pass and
written up as a client-ready report.

Built by [Titosploit](https://github.com/Tito-sploit) for website security
testing engagements. Python standard library only: no dependencies, no
install step, no root.

---

## Authorized use only

**Point this tool only at a domain you own or have written permission to test.**

Running scans against systems you do not control is illegal in most countries
and is not what this tool is for. Tito Recon refuses to start unless you pass
`--authorized`, and every report it generates carries an authorization
statement. That flag is your confirmation, not a legal shield: keep the written
permission on file before you scan.

The checks are deliberately low impact: public DNS lookups, certificate
transparency logs, TCP connect probes, and HTTP requests for the root path. No
exploitation, no brute forcing of credentials, no fuzzing of parameters.

## What it collects

| Stage | What you get |
| --- | --- |
| DNS | A, AAAA, MX, NS, TXT, CNAME, SOA, CAA plus the `_dmarc` record |
| Subdomains | Certificate transparency from three sources (crt.sh, Cert Spotter, HackerTarget) merged with a DNS wordlist pass, every host resolved, dead entries flagged |
| Ports | TCP connect scan over a curated service list (or your own range), with banner grab |
| Web | Status, server, page title, redirects, security headers, TLS issuer and expiry |
| Analysis | Findings ranked critical to low with a recommendation for each, and a 0-100 score |

## Quick start

```bash
git clone https://github.com/Tito-sploit/tito-recon.git
cd tito-recon

# full run against a domain you are authorised to test
python3 tito_recon.py -d client-domain.com --authorized

# DNS and web only, no port scan
python3 tito_recon.py -d client-domain.com --authorized --no-ports

# specific ports, custom output folder and client name for the report
python3 tito_recon.py -d client-domain.com --authorized \
  --ports 22,80,443,8080 --out reports/acme --client "Acme Ltd"
```

Python 3.8 or newer. Nothing else to install.

## Options

```
-d, --domain      target domain (required)
--authorized      confirm you are authorised to test this target (required)
--client          client name printed on the report
--out             output directory (default: reports)
--formats         html,json,md (default: all three)
--ports           port list or range, e.g. 22,80,443 or 1-1024
--no-ports        skip port scanning
--no-subdomains   skip subdomain discovery
--wordlist        path to a different subdomain wordlist
--threads         worker threads (default: 40)
--timeout         per-connection timeout in seconds (default: 5)
--quiet           print only the report paths
```

## The report

Every run writes three files into the output folder:

- `.html` - a single self-contained page you can email or attach to a ticket.
  Score, severity breakdown, findings with recommendations, then the raw data
  in appendix tables.
- `.json` - the full result set, for tracking changes between runs.
- `.md` - a compact Markdown version for notes and issue trackers.

A generated example lives in
[`examples/sample-report.html`](examples/sample-report.html) - open it in a
browser to see the layout before you run the tool.

### How the score works

Start at 100 and subtract for each finding: 25 per critical, 15 per high, 8 per
medium, 3 per low. The result maps to a grade: A (90+), B (75+), C (60+), D
(40+), F below that. It is a conversation starter for the client, not a
certification. The findings and their recommendations are the real deliverable.

Examples of what raises severity:

- **Critical**: telnet, redis, mongodb, elasticsearch or the docker API reachable from the internet.
- **High**: FTP, SMB, RDP, MySQL, PostgreSQL, VNC or NFS exposed; invalid TLS certificate; no HTTPS at all.
- **Medium**: no SPF or DMARC, missing HSTS or CSP, certificate expiring within 30 days, subdomains in certificates that no longer resolve.
- **Low**: missing X-Frame-Options, X-Content-Type-Options or Referrer-Policy, version strings in headers or banners, no CAA record.

## Project layout

```
tito_recon.py            command line entry point
titorecon/
  cli.py                 argument parsing and the scan pipeline
  dns_lookup.py          DNS over HTTPS client (no dnspython needed)
  subdomains.py          certificate transparency + wordlist discovery
  portscan.py            threaded TCP connect scan
  webprobe.py            HTTP headers, page title, TLS certificate
  analysis.py            findings, severity, score
  report.py              HTML, Markdown and JSON output
wordlists/subdomains.txt default subdomain list
```

## Limits worth knowing

- Connect scans see only TCP services that accept a connection. Filtered ports
  look closed from outside.
- Subdomain discovery only finds names that appear in public certificate logs,
  resolve publicly, or exist in the wordlist. All three certificate sources are
  queried every run and merged, so one source rate limiting you does not empty
  the results. Wildcard DNS makes the wordlist pass noisy,
  so read those results with care.
- Header and TLS checks are point-in-time. Re-run after changes.
- No authentication is attempted and nothing is exploited. Findings describe
  exposure; validating impact is a separate, explicitly agreed step.

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

Tito Recon is provided for authorised security testing and education. The
operator is responsible for having permission for every target they scan. The
author accepts no liability for misuse or for damage caused by running this
tool against systems without authorization.
