"""Report rendering: a client-ready HTML document, Markdown and JSON.

The HTML is a single self-contained file - no external CSS, fonts or images -
so it can be emailed or attached to a ticket as-is.
"""

from __future__ import annotations

import datetime
import html
import json

BRAND = {
    "blue": "#087CFF",
    "pink": "#FF2E9D",
    "black": "#050711",
}

SEVERITY_COLOUR = {
    "critical": "#FF2E9D",
    "high": "#FF6B3D",
    "medium": "#FFC53D",
    "low": "#4FA3FF",
    "info": "#8A93A6",
}

AUTHORIZATION_NOTE = (
    "This assessment was performed by Titosploit against a target the client "
    "confirmed it owns or is authorised to test. Testing was limited to passive "
    "and low-impact checks: public DNS, certificate transparency, TCP connect "
    "probing and HTTP header collection."
)


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _rows(items, columns):
    body = []
    for item in items:
        cells = "".join("<td>%s</td>" % _esc(item.get(key, "")) for key, _ in columns)
        body.append("<tr>%s</tr>" % cells)
    return "".join(body)


def render_html(report: dict) -> str:
    domain = report["target"]
    generated = report["generated_at"]
    summary = report["summary"]
    counts = summary["counts"]

    finding_rows = []
    for finding in summary["findings"]:
        colour = SEVERITY_COLOUR.get(finding["severity"], BRAND["blue"])
        finding_rows.append(
            "<tr>"
            '<td><span class="sev" style="--c:%s">%s</span></td>'
            "<td><strong>%s</strong><div class=\"muted\">%s</div></td>"
            "<td>%s</td>"
            "<td>%s</td>"
            "</tr>"
            % (
                colour,
                _esc(finding["severity"]),
                _esc(finding["title"]),
                _esc(finding["detail"]),
                _esc(finding["area"]),
                _esc(finding["recommendation"]),
            )
        )

    dns_rows = []
    for rtype, record in report["dns"].items():
        values = record.get("values") or []
        dns_rows.append(
            "<tr><td><code>%s</code></td><td>%s</td></tr>"
            % (_esc(rtype), _esc(", ".join(values)) if values else '<span class="muted">none</span>')
        )

    sub_rows = []
    for item in report["subdomains"]["resolved"]:
        sub_rows.append(
            "<tr><td><code>%s</code></td><td>%s</td><td>%s</td></tr>"
            % (_esc(item["host"]), _esc(", ".join(item["addresses"])), _esc(", ".join(item["sources"])))
        )
    for item in report["subdomains"]["unresolved"]:
        sub_rows.append(
            '<tr><td><code>%s</code></td><td><span class="muted">does not resolve</span></td><td>%s</td></tr>'
            % (_esc(item["host"]), _esc(", ".join(item["sources"])))
        )

    port_rows = []
    for host_result in report["ports"]:
        if not host_result["open"]:
            port_rows.append(
                '<tr><td><code>%s</code></td><td colspan="3" class="muted">no open ports in the checked list (%d checked)</td></tr>'
                % (_esc(host_result["host"]), host_result["ports_checked"])
            )
        for entry in host_result["open"]:
            port_rows.append(
                "<tr><td><code>%s</code></td><td>%d</td><td>%s</td><td>%s</td></tr>"
                % (
                    _esc(host_result["host"]),
                    entry["port"],
                    _esc(entry["service"]),
                    _esc(entry["banner"]) or '<span class="muted">-</span>',
                )
            )

    web_rows = []
    for item in report["web"]:
        tls = item.get("tls") or {}
        tls_text = "-"
        if item["scheme"] == "https":
            if tls.get("valid"):
                tls_text = "%s, expires in %s days" % (tls.get("issuer", "unknown issuer"), tls.get("days_left"))
            else:
                tls_text = "invalid: %s" % (tls.get("error", "unknown"))
        web_rows.append(
            "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (
                _esc(item["url"]),
                _esc(item["status"]) if item["reachable"] else '<span class="muted">unreachable</span>',
                _esc(item.get("server")) or "-",
                _esc(tls_text),
                _esc(item.get("title")) or "-",
            )
        )

    badge_cells = "".join(
        '<div class="badge"><span class="dot" style="--c:%s"></span><b>%d</b> %s</div>'
        % (SEVERITY_COLOUR[severity], counts[severity], severity)
        for severity in ("critical", "high", "medium", "low")
    )

    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tito Recon report - %(domain)s</title>
<style>
  :root {
    --blue: %(blue)s;
    --pink: %(pink)s;
    --bg: %(black)s;
    --panel: #0C1020;
    --panel-2: #11162B;
    --line: #1E2743;
    --text: #E8ECF7;
    --muted: #8A93A6;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
  }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 32px 24px 64px; }
  header {
    border: 1px solid var(--line); border-radius: 16px; padding: 24px;
    background: radial-gradient(120%% 140%% at 0%% 0%%, rgba(8,124,255,.18), transparent 60%%),
                radial-gradient(120%% 140%% at 100%% 0%%, rgba(255,46,157,.14), transparent 60%%),
                var(--panel);
  }
  h1 { margin: 0 0 6px; font-size: 24px; letter-spacing: .2px; }
  h1 span { color: var(--blue); }
  h2 { font-size: 16px; text-transform: uppercase; letter-spacing: .12em; color: var(--muted); margin: 36px 0 12px; }
  .meta { color: var(--muted); font-size: 13px; }
  .grid { display: grid; grid-template-columns: 220px 1fr; gap: 16px; margin-top: 20px; }
  .score {
    border: 1px solid var(--line); border-radius: 16px; background: var(--panel);
    padding: 20px; text-align: center;
  }
  .score .num { font-size: 46px; font-weight: 700; line-height: 1; color: var(--blue); }
  .score .grade { font-size: 13px; letter-spacing: .18em; text-transform: uppercase; color: var(--muted); margin-top: 8px; }
  .badges { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; align-content: start; }
  .badge {
    border: 1px solid var(--line); border-radius: 12px; background: var(--panel);
    padding: 14px; font-size: 12px; text-transform: uppercase; letter-spacing: .1em; color: var(--muted);
  }
  .badge b { display: block; font-size: 22px; color: var(--text); letter-spacing: 0; }
  .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%%; background: var(--c); margin-right: 6px; }
  table { width: 100%%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 12px; overflow: hidden; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--line); vertical-align: top; font-size: 14px; }
  th { background: var(--panel-2); font-size: 11px; text-transform: uppercase; letter-spacing: .1em; color: var(--muted); }
  tr:last-child td { border-bottom: none; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; color: #BBD3FF; }
  .sev {
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px;
    text-transform: uppercase; letter-spacing: .08em; color: var(--c);
    border: 1px solid var(--c); background: color-mix(in srgb, var(--c) 12%%, transparent);
  }
  .muted { color: var(--muted); }
  .note { margin-top: 10px; font-size: 13px; color: var(--muted); }
  footer { margin-top: 40px; border-top: 1px solid var(--line); padding-top: 16px; font-size: 12px; color: var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1><span>Tito</span> Recon - external security assessment</h1>
    <div class="meta">Target: <b>%(domain)s</b> &nbsp;|&nbsp; Generated: %(generated)s &nbsp;|&nbsp; Titosploit</div>
    <div class="grid">
      <div class="score">
        <div class="num">%(score)d</div>
        <div class="grade">Grade %(grade)s / 100</div>
      </div>
      <div class="badges">%(badges)s</div>
    </div>
  </header>

  <h2>Findings</h2>
  %(findings_table)s

  <h2>DNS records</h2>
  <table><thead><tr><th>Type</th><th>Value</th></tr></thead><tbody>%(dns_rows)s</tbody></table>

  <h2>Subdomains (%(sub_count)d resolved)</h2>
  <table><thead><tr><th>Host</th><th>Address</th><th>Source</th></tr></thead><tbody>%(sub_rows)s</tbody></table>

  <h2>Open ports</h2>
  <table><thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Banner</th></tr></thead><tbody>%(port_rows)s</tbody></table>

  <h2>Web endpoints</h2>
  <table><thead><tr><th>URL</th><th>Status</th><th>Server</th><th>TLS</th><th>Title</th></tr></thead><tbody>%(web_rows)s</tbody></table>

  <footer>
    %(authorization)s<br>
    Prepared by Titosploit - generated by Tito Recon v%(version)s.
  </footer>
</div>
</body>
</html>
""" % {
        "domain": _esc(domain),
        "generated": _esc(generated),
        "blue": BRAND["blue"],
        "pink": BRAND["pink"],
        "black": BRAND["black"],
        "score": summary["score"],
        "grade": summary["grade"],
        "badges": badge_cells,
        "findings_table": (
            '<table><thead><tr><th>Severity</th><th>Finding</th><th>Area</th><th>Recommendation</th></tr></thead><tbody>%s</tbody></table>'
            % "".join(finding_rows)
            if finding_rows
            else '<p class="note">No findings. The checks that ran came back clean.</p>'
        ),
        "dns_rows": "".join(dns_rows),
        "sub_count": len(report["subdomains"]["resolved"]),
        "sub_rows": "".join(sub_rows) or '<tr><td colspan="3" class="muted">none discovered</td></tr>',
        "port_rows": "".join(port_rows) or '<tr><td colspan="4" class="muted">port scanning was skipped</td></tr>',
        "web_rows": "".join(web_rows) or '<tr><td colspan="5" class="muted">no web endpoints probed</td></tr>',
        "authorization": _esc(AUTHORIZATION_NOTE),
        "version": _esc(report["version"]),
    }


def render_markdown(report: dict) -> str:
    summary = report["summary"]
    lines = [
        "# Tito Recon - %s" % report["target"],
        "",
        "Generated: %s  " % report["generated_at"],
        "Score: **%d/100 (grade %s)**" % (summary["score"], summary["grade"]),
        "",
        "## Findings",
        "",
    ]
    if summary["findings"]:
        lines.append("| Severity | Finding | Area | Recommendation |")
        lines.append("| --- | --- | --- | --- |")
        for finding in summary["findings"]:
            lines.append(
                "| %s | %s | %s | %s |"
                % (finding["severity"], finding["title"], finding["area"], finding["recommendation"])
            )
    else:
        lines.append("No findings.")

    lines += ["", "## DNS", ""]
    for rtype, record in report["dns"].items():
        values = ", ".join(record.get("values") or []) or "-"
        lines.append("- **%s**: %s" % (rtype, values))

    lines += ["", "## Subdomains", ""]
    for item in report["subdomains"]["resolved"]:
        lines.append("- `%s` -> %s (%s)" % (item["host"], ", ".join(item["addresses"]), ", ".join(item["sources"])))
    for item in report["subdomains"]["unresolved"]:
        lines.append("- `%s` -> does not resolve (%s)" % (item["host"], ", ".join(item["sources"])))

    lines += ["", "## Open ports", ""]
    for host_result in report["ports"]:
        if not host_result["open"]:
            lines.append("- %s: none in the checked list" % host_result["host"])
        for entry in host_result["open"]:
            lines.append("- %s: %d/%s %s" % (host_result["host"], entry["port"], entry["service"], entry["banner"]))

    lines += ["", "## Web endpoints", ""]
    for item in report["web"]:
        status = item["status"] if item["reachable"] else "unreachable"
        lines.append("- %s -> %s, server %s" % (item["url"], status, item.get("server") or "-"))

    lines += ["", "---", "", AUTHORIZATION_NOTE, ""]
    return "\n".join(lines)


def write_reports(report: dict, out_dir: str, formats=("html", "json", "md")) -> dict:
    """Write every requested format and return the paths."""
    import os

    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M")
    base = os.path.join(out_dir, "tito-recon-%s-%s" % (report["target"].replace(".", "-"), stamp))
    paths = {}
    if "html" in formats:
        paths["html"] = base + ".html"
        with open(paths["html"], "w", encoding="utf-8") as handle:
            handle.write(render_html(report))
    if "json" in formats:
        paths["json"] = base + ".json"
        with open(paths["json"], "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
    if "md" in formats:
        paths["md"] = base + ".md"
        with open(paths["md"], "w", encoding="utf-8") as handle:
            handle.write(render_markdown(report))
    return paths
