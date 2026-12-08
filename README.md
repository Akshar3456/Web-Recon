# WebRecon v2

Modular recon orchestrator for **authorized** security testing. Includes wrappers for:
Subfinder, Amass, Assetfinder, Findomain, crt.sh (not invoked directly; certificate discovery is typically included through Subfinder/Amass), dnsx, httpx, WhatWeb, Webanalyze, GAU, Waybackurls, Katana, Gospider, Hakrawler, JSFinder, LinkFinder, Arjun, ParamSpider, FFUF, Gobuster, Feroxbuster, Naabu, Nmap, Nuclei, Nikto, wafw00f, testssl.sh, sslscan, EyeWitness.

## Requirements
- Python 3.9+
- Install the external tools separately and ensure they are on PATH. WebRecon does not install them.
- Directory brute-force tools need a wordlist.

## Usage
```bash
python3 webrecon.py example.com --passive-only
python3 webrecon.py example.com --modules subfinder,amass,assetfinder,dnsx,httpx,whatweb,katana,gau,waybackurls
python3 webrecon.py example.com --modules all --wordlist /path/to/wordlist.txt --confirm-active
python3 webrecon.py example.com --list-tools
```

`--confirm-active` is required for active modules. It is an authorization acknowledgement, not a technical permission check. Only test assets in your written scope. For lower impact, select modules explicitly and tune their rate/timeout settings.

Outputs: `subdomains.txt`, `hosts.txt`, `live_urls.txt`, `historical_urls.txt`, per-module output, `summary.json`, and `REPORT.md`.

## Caveats
- External tool CLIs change between versions; some flags may need adjustment for your installed versions.
- This is an orchestration starter, not a guaranteed all-in-one installer or a vulnerability verdict.
- Some tools require their own repositories/installation and configuration.
