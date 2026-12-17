# Tito Recon - example.com

Generated: 2026-12-17 14:55:04  
Score: **64/100 (grade C)**

## Findings

| Severity | Finding | Area | Recommendation |
| --- | --- | --- | --- |
| medium | Missing HSTS header | Web headers | Send Strict-Transport-Security with a max-age of at least one year, and add preload once confident. |
| medium | Missing Content-Security-Policy | Web headers | Add a Content-Security-Policy that allows only the sources the site actually uses. |
| medium | 5 subdomain(s) named in certificates no longer resolve | Attack surface | Confirm each host is retired and delete its DNS records, or re-point it at a service you control. |
| low | Missing X-Frame-Options header | Web headers | Send X-Frame-Options: DENY or SAMEORIGIN on every response, or use frame-ancestors in the Content-Security-Policy. |
| low | Missing X-Content-Type-Options header | Web headers | Send X-Content-Type-Options: nosniff on every response so browsers stop guessing content types. |
| low | Missing Referrer-Policy header | Web headers | Send Referrer-Policy: strict-origin-when-cross-origin, or no-referrer if the site needs nothing passed on. |
| low | Technology disclosure in headers | Information disclosure | Remove or generalise headers that name product versions. |

## DNS

- **A**: 172.66.147.243, 104.20.23.154
- **AAAA**: 2606:4700:10::ac42:93f3, 2606:4700:10::6814:179a
- **MX**: 0 .
- **NS**: hera.ns.cloudflare.com., elliott.ns.cloudflare.com.
- **TXT**: "v=spf1 -all", "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9"
- **CNAME**: -
- **SOA**: elliott.ns.cloudflare.com. dns.cloudflare.com. 2422151317 10000 2400 604800 1800
- **CAA**: -
- **DMARC**: v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s

## Subdomains

- `example.com` -> 172.66.147.243, 104.20.23.154, 2606:4700:10::ac42:93f3, 2606:4700:10::6814:179a (certspotter, crt.sh, hackertarget)
- `www.example.com` -> 104.20.23.154, 172.66.147.243, 2606:4700:10::ac42:93f3, 2606:4700:10::6814:179a (crt.sh, hackertarget, wordlist)
- `dev.example.com` -> does not resolve (crt.sh)
- `emudhra-lab.example.com` -> does not resolve (certspotter)
- `m.example.com` -> does not resolve (crt.sh)
- `products.example.com` -> does not resolve (crt.sh)
- `support.example.com` -> does not resolve (crt.sh)

## Open ports


## Web endpoints

- http://example.com -> 200, server cloudflare
- https://example.com -> 200, server cloudflare
- http://www.example.com -> 200, server cloudflare
- https://www.example.com -> 200, server cloudflare

---

This assessment was performed by Titosploit against a target the client confirmed it owns or is authorised to test. Testing was limited to passive and low-impact checks: public DNS, certificate transparency, TCP connect probing and HTTP header collection.
