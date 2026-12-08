# WebRecon v3

v2 recon (unchanged `webrecon.py`, keep it in the same folder) + a validation engine (`webrecon3.py`).

```bash
python3 webrecon3.py example.com --modules all --wordlist words.txt --confirm-active
python3 webrecon3.py example.com --validate-only --confirm-active -o webrecon-output   # re-validate existing output
python3 webrecon3.py example.com --passive-only                                        # recon only, no validation
```
Unknown flags (e.g. `--threads`, `--timeout`, `--modules`) are passed through to v2.

## Pipeline
recon output -> normalize -> dedupe -> validate -> classify (confirmed / needs_review / rejected) -> `FINDINGS.md`, `findings.html`, `findings.json`

## What is validated
| Finding | Method | Max verdict |
|---|---|---|
| Missing headers, cookie flags, version banners | fresh request | confirmed |
| CORS | random Origin + `null` | confirmed |
| Directory listing | request + index-page signature | confirmed |
| Sensitive files (.git, .env, phpinfo...) | request + content signature (contents not stored) | confirmed |
| Reflection (XSS candidates) | harmless marker; encoded = rejected | needs_review |
| Nuclei hits | independent re-run of the same template | confirmed / rejected |
| Nikto, sslscan | parsed, noise-filtered, flagged | needs_review |

## Deliberately not automated
SQLi, SSRF (needs your own callback server), auth/access-control testing and CVE exploitation. Do those
manually with scope approval. Version-based CVE matching should come from nuclei templates, not banners alone.

## Caveats
- Validation requests skip TLS certificate verification (to inspect misconfigured hosts).
- Tool output formats vary by version; parsers are best-effort (nuclei text format, nikto, sslscan).
- `--confirm-active` is an authorization acknowledgement, not a technical check.
