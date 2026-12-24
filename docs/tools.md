# Integrated tools

Docker and the `full-scanner` native profile provision external scanners. The Python package alone does not.

| Purpose | Tools |
|---|---|
| Subdomains & OSINT | subfinder, amass, assetfinder, findomain, BBOT, theHarvester, dnsrecon, crt.sh |
| Network | nmap, naabu, tcptraceroute, tshark |
| HTTP & crawling | httpx, WhatWeb, katana, Playwright (Chromium) |
| Content & parameters | ffuf, feroxbuster, dirsearch, gau, waybackurls, arjun |
| Vulnerability scanning | Nuclei (+ templates), nikto, wpscan, OWASP ZAP (baseline / active), sqlmap, Metasploit (non-destructive validation) |
| TLS | testssl.sh, openssl |
| Credentials (approval required) | hydra, john, hashcat, jwt_tool |
| Source & supply chain | opengrep, gitleaks, trufflehog, trivy, bandit, govulncheck, SBOM |
| Mobile | JADX, Apktool |

Risk class per tool lives in `config/permissions.yaml`. Tools marked `always_approve` (hydra, john, hashcat, jwt_tool, arjun, `active_probe_*`) pause for a human decision. SQLMap runs only inside the bounded, scope-validated `sqlmap_assessment` stage.
