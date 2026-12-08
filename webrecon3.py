#!/usr/bin/env python3
"""
WebRecon v3 - recon orchestrator + finding validation engine.

Stage 1: runs WebRecon v2 (webrecon.py, same folder) for discovery/tool output.
Stage 2: normalizes tool findings, runs independent non-destructive validation
         checks, dedupes, and classifies each finding:
             confirmed | needs_review | rejected
Stage 3: writes findings.json, FINDINGS.md and findings.html.

Use only against systems you own or are explicitly authorized to test.
Validation checks are non-destructive: GET/OPTIONS-style requests, harmless
markers, no data extraction, no exploitation. SQLi/SSRF/auth testing is
deliberately NOT automated here (see README_v3.md).
"""
import argparse, concurrent.futures as cf, datetime, html, json, re, secrets, ssl
import subprocess, sys, time, urllib.error, urllib.request
from dataclasses import dataclass, field, asdict
from pathlib import Path
from urllib.parse import urlparse, urlsplit, urlunsplit, parse_qsl, urlencode

UA = "WebRecon/3.0 (authorized-security-testing)"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
ANSI = re.compile(r"\x1b\[[0-9;]*m")
CTX = ssl.create_default_context()
CTX.check_hostname = False          # we are inspecting responses, not trusting them
CTX.verify_mode = ssl.CERT_NONE
DELAY = 0.2


# ----------------------------------------------------------------- findings
@dataclass
class Finding:
    title: str
    url: str
    severity: str = "info"
    confidence: str = "low"          # low | medium | high
    status: str = "needs_review"     # confirmed | needs_review | rejected
    param: str = ""
    evidence: str = ""
    fp_notes: str = ""
    remediation: str = ""
    tools: list = field(default_factory=list)


class Store:
    def __init__(self):
        self.items = {}

    def add(self, f: Finding):
        key = (f.title.lower(), f.url.split("#")[0], f.param)
        old = self.items.get(key)
        if not old:
            self.items[key] = f
            return
        for t in f.tools:
            if t not in old.tools:
                old.tools.append(t)
        # keep the stronger verdict
        rank = {"confirmed": 0, "needs_review": 1, "rejected": 2}
        if rank[f.status] < rank[old.status]:
            old.status, old.evidence, old.confidence = f.status, f.evidence or old.evidence, f.confidence

    def all(self):
        return sorted(self.items.values(),
                      key=lambda f: ({"confirmed": 0, "needs_review": 1, "rejected": 2}[f.status],
                                     SEV_ORDER.get(f.severity, 9), f.title))


# --------------------------------------------------------------------- http
def fetch(url, method="GET", headers=None, timeout=10, max_bytes=200_000):
    time.sleep(DELAY)
    h = {"User-Agent": UA}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h, method=method)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))
    try:
        r = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        r = e
    except Exception:
        return None
    try:
        body = r.read(max_bytes)
    except Exception:
        body = b""
    code = getattr(r, "status", None) or r.code
    return {"status": code,
            "headers": {k.lower(): v for k, v in r.headers.items()},
            "cookies": r.headers.get_all("Set-Cookie") or [],
            "body": body.decode("utf-8", "replace"),
            "url": r.geturl()}


def in_scope(host, root):
    host, root = (host or "").lower().strip("."), root.lower().strip(".")
    return host == root or host.endswith("." + root)


def origin(url):
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def read_lines(path):
    try:
        return [x.strip() for x in Path(path).read_text(errors="replace").splitlines() if x.strip()]
    except Exception:
        return []


def tool_lines(out, name):
    """Tool output without the appended [stderr] block."""
    try:
        txt = (Path(out) / f"{name}.txt").read_text(errors="replace")
    except Exception:
        return []
    txt = ANSI.sub("", txt.split("\n[stderr]\n")[0])
    return [l.strip() for l in txt.splitlines() if l.strip()]


# ------------------------------------------------------------ direct checks
def check_headers(base, store):
    r = fetch(base)
    if not r or r["status"] >= 500:
        return
    h, ct = r["headers"], r["headers"].get("content-type", "")
    is_html = "html" in ct.lower()
    csp = h.get("content-security-policy", "")

    def miss(title, sev, rec, fp):
        store.add(Finding(title, base, sev, "high", "confirmed",
                          evidence=f"Fresh GET {base} -> HTTP {r['status']}; header absent from response.",
                          fp_notes=fp, remediation=rec, tools=["validator"]))

    if is_html and not csp:
        miss("Missing Content-Security-Policy", "low", "Deploy a restrictive Content-Security-Policy.",
             "Header may be set only on some routes or by a CDN for other paths.")
    if is_html and "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
        miss("Missing clickjacking protection", "low",
             "Set X-Frame-Options or CSP frame-ancestors.",
             "Not an issue for pages intentionally embeddable.")
    if "x-content-type-options" not in h:
        miss("Missing X-Content-Type-Options", "info", "Set X-Content-Type-Options: nosniff.", "")
    if base.startswith("https") and "strict-transport-security" not in h:
        miss("Missing HSTS", "low", "Set Strict-Transport-Security with a suitable max-age.",
             "HSTS is ignored over HTTP; only meaningful on HTTPS responses.")
    if "referrer-policy" not in h:
        miss("Missing Referrer-Policy", "info", "Set a Referrer-Policy such as strict-origin-when-cross-origin.", "")
    for hdr in ("server", "x-powered-by", "x-aspnet-version"):
        v = h.get(hdr, "")
        if re.search(r"\d+\.\d+", v):
            store.add(Finding(f"Version disclosure in {hdr} header", base, "info", "high", "confirmed",
                              evidence=f"{hdr}: {v}",
                              fp_notes="Banner may be spoofed; does not prove the version is vulnerable.",
                              remediation="Remove or genericize version banners.", tools=["validator"]))
    for c in r["cookies"]:
        name = c.split("=")[0].strip()
        low = c.lower()
        sess = bool(re.search(r"sess|auth|token|jwt|sid", name, re.I))
        probs = []
        if base.startswith("https") and "secure" not in low: probs.append("Secure")
        if "httponly" not in low: probs.append("HttpOnly")
        if "samesite" not in low: probs.append("SameSite")
        if probs:
            store.add(Finding(f"Cookie '{name}' missing {'/'.join(probs)}", base,
                              "low" if sess else "info", "high", "confirmed", param=name,
                              evidence=f"Set-Cookie attributes lacked: {', '.join(probs)}",
                              fp_notes="Non-sensitive cookies (e.g. preferences) often do not need HttpOnly.",
                              remediation="Add the missing cookie attributes.", tools=["validator"]))


def check_cors(base, store):
    probes = {"https://evil-" + secrets.token_hex(3) + ".example": "arbitrary origin", "null": "null origin"}
    for o, label in probes.items():
        r = fetch(base, headers={"Origin": o})
        if not r:
            continue
        acao = r["headers"].get("access-control-allow-origin", "")
        acac = r["headers"].get("access-control-allow-credentials", "").lower() == "true"
        if acao == o:
            sev = "high" if acac else "low"
            store.add(Finding("CORS reflects untrusted origin" + (" with credentials" if acac else ""),
                              base, sev, "high", "confirmed",
                              evidence=f"Origin: {o} ({label}) -> ACAO: {acao}; ACAC: {acac}",
                              fp_notes="Low impact if the endpoint returns only public data."
                                       if not acac else "Verify the endpoint returns user-specific data.",
                              remediation="Use a strict origin allowlist; never reflect arbitrary origins.",
                              tools=["validator"]))
            return


DIR_PATHS = ["/", "/uploads/", "/images/", "/img/", "/assets/", "/static/", "/backup/", "/files/", "/logs/"]


def check_dirlist(base, store, extra=()):
    for p in dict.fromkeys(list(DIR_PATHS) + list(extra)):
        url = base + p
        r = fetch(url)
        if r and r["status"] == 200 and re.search(r"<title>\s*Index of /|Directory listing for /", r["body"], re.I):
            store.add(Finding("Directory listing enabled", url, "low", "high", "confirmed",
                              evidence="HTTP 200 with auto-index markup ('Index of /' / 'Directory listing').",
                              fp_notes="Intentional for public download mirrors.",
                              remediation="Disable auto-indexing; serve an index page or 403.",
                              tools=["validator"]))


SENSITIVE = [
    ("/.git/HEAD", r"^ref: refs/", "Exposed .git repository", "high"),
    ("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}=.+", "Exposed .env file", "high"),
    ("/server-status", r"Apache Server Status", "Exposed Apache server-status", "medium"),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "Exposed phpinfo()", "medium"),
    ("/actuator/env", r'"propertySources"', "Exposed Spring Actuator env", "high"),
    ("/wp-config.php.bak", r"DB_PASSWORD|DB_NAME", "Exposed WordPress config backup", "high"),
    ("/.DS_Store", r"^\x00\x00\x00\x01Bud1", "Exposed .DS_Store", "low"),
]


def check_sensitive(base, store):
    for path, sig, title, sev in SENSITIVE:
        r = fetch(base + path)
        if r and r["status"] == 200 and re.search(sig, r["body"].replace("\x00", "\\x00") if "Bud1" in sig else r["body"]):
            store.add(Finding(title, base + path, sev, "high", "confirmed",
                              evidence=f"HTTP 200, {len(r['body'])} bytes, content matched signature for this file type "
                                       f"(contents intentionally not stored).",
                              fp_notes="Signature match required, so soft-404 pages are not counted.",
                              remediation="Remove the file from the web root and block access; rotate any exposed secrets.",
                              tools=["validator"]))


def check_reflection(url, store):
    """Harmless marker reflection only. Never marks XSS as confirmed."""
    sp = urlsplit(url)
    params = parse_qsl(sp.query, keep_blank_values=True)
    for i, (k, _) in enumerate(params):
        tag = "wr" + secrets.token_hex(4)
        probe = tag + "\"'<x>"

        def build(val):
            q = params.copy(); q[i] = (k, val)
            return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(q), ""))

        r = fetch(build(probe))
        if not r or tag not in r["body"] or "html" not in r["headers"].get("content-type", "").lower():
            continue
        body = r["body"]
        raw = probe in body
        ctx = "HTML body/attribute"
        idx = body.find(tag)
        if re.search(r"<script[^>]*>[^<]*$", body[max(0, idx - 200):idx], re.I):
            ctx = "inside <script>"
        if raw:
            store.add(Finding("Reflected input with special characters unencoded", url, "medium", "medium",
                              "needs_review", param=k,
                              evidence=f"Marker '{tag}' reflected with quotes and <> unescaped; context: {ctx}.",
                              fp_notes="Reflection is not exploitability. Check context, CSP and browser behavior manually.",
                              remediation="Context-aware output encoding; validate input.", tools=["validator"]))
        else:
            store.add(Finding("Input reflected (encoded)", url, "info", "high", "rejected", param=k,
                              evidence=f"Marker '{tag}' reflected but special characters were encoded.",
                              fp_notes="Encoding present; likely not exploitable here.", tools=["validator"]))


# --------------------------------------------------------- tool-output parsers
NUCLEI = re.compile(r"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)(.*)$")


def parse_nuclei(out, scope, store, rate, revalidate_cap=25):
    seen, used = set(), 0
    for line in tool_lines(out, "nuclei"):
        m = NUCLEI.match(line)
        if not m:
            continue
        tid, _, sev, url, extra = m.groups()
        sev = sev.lower()
        if not in_scope(urlparse(url).hostname, scope) or (tid, url) in seen:
            continue
        seen.add((tid, url))
        f = Finding(f"{tid}", url, sev if sev in SEV_ORDER else "info", "medium", "needs_review",
                    evidence=f"nuclei matched template {tid}{(' ' + extra.strip()) if extra.strip() else ''}",
                    fp_notes="Raw scanner hit; not independently validated.", tools=["nuclei"])
        if sev in ("low", "medium", "high", "critical") and used < revalidate_cap:
            used += 1
            try:
                p = subprocess.run(["nuclei", "-u", url, "-id", tid, "-silent", "-rate-limit", str(max(1, rate // 5))],
                                   capture_output=True, text=True, timeout=120)
                hit = any(NUCLEI.match(ANSI.sub("", l.strip())) for l in p.stdout.splitlines())
                if hit:
                    f.status, f.confidence = "confirmed", "high"
                    f.evidence += " | Independently reproduced on fresh nuclei re-run."
                else:
                    f.status, f.confidence = "rejected", "medium"
                    f.fp_notes = "Not reproduced on re-run; possible transient/false positive."
            except FileNotFoundError:
                f.fp_notes += " (nuclei not available for re-run)"
            except subprocess.TimeoutExpired:
                f.fp_notes += " (re-run timed out)"
        store.add(f)


NIKTO_NOISE = re.compile(r"^\+ (Target|Start|End|\d+ host|Server:|No CGI|Scan terminated|\d+ requests|SSL Info|Platform)", re.I)
NIKTO_DUP = re.compile(r"anti-clickjacking|x-content-type|strict-transport|content-security|referrer-policy", re.I)


def parse_nikto(out, base, store):
    for line in tool_lines(out, "nikto"):
        if not line.startswith("+ ") or NIKTO_NOISE.match(line):
            continue
        if NIKTO_DUP.search(line):
            store.add(Finding("Nikto header note (covered by validator)", base, "info", "low", "rejected",
                              evidence=line[:200], fp_notes="Duplicates a direct header check.", tools=["nikto"]))
            continue
        if re.search(r"OSVDB|outdated|vulnerab|may be|interesting|exposed|found:", line, re.I):
            store.add(Finding("Nikto: " + line[2:90], base, "info", "low", "needs_review",
                              evidence=line[:300],
                              fp_notes="Nikto is noisy; confirm manually before reporting.", tools=["nikto"]))


def parse_tls(out, base, store):
    for line in tool_lines(out, "sslscan"):
        m = re.match(r"^(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)\s+enabled", line)
        if m:
            store.add(Finding(f"Legacy protocol enabled: {m.group(1)}", base, "medium", "medium", "needs_review",
                              evidence=f"sslscan: {line}",
                              fp_notes="Tool-reported; confirm with a second scanner (testssl.sh). "
                                       "Impact depends on client population/compliance scope.",
                              remediation="Disable protocols older than TLS 1.2.", tools=["sslscan"]))


# ------------------------------------------------------------------ reports
REM_DEFAULT = "See vendor/tool guidance for this finding."


def write_reports(out, target, findings, meta):
    (out / "findings.json").write_text(json.dumps({"meta": meta, "findings": [asdict(f) for f in findings]}, indent=2))
    groups = {s: [f for f in findings if f.status == s] for s in ("confirmed", "needs_review", "rejected")}
    md = [f"# WebRecon v3 Findings - {target}", "",
          f"Generated: {meta['generated']}  ",
          f"Confirmed: {len(groups['confirmed'])} | Needs review: {len(groups['needs_review'])} | "
          f"Rejected: {len(groups['rejected'])}", ""]
    h = ["<!doctype html><meta charset=utf-8><title>WebRecon v3 findings</title>"
         "<style>body{font:15px system-ui;max-width:960px;margin:2rem auto;padding:0 1rem}"
         ".f{border:1px solid #8884;border-radius:8px;padding:.7rem 1rem;margin:.6rem 0}"
         ".s{font-weight:600;text-transform:uppercase;font-size:.75rem}pre{white-space:pre-wrap}</style>"
         f"<h1>WebRecon v3 Findings - {html.escape(target)}</h1>"
         f"<p>Confirmed {len(groups['confirmed'])} / Needs review {len(groups['needs_review'])} / "
         f"Rejected {len(groups['rejected'])}</p>"]
    titles = {"confirmed": "Confirmed", "needs_review": "Needs manual review",
              "rejected": "Rejected / likely false positives"}
    for s, items in groups.items():
        md += [f"## {titles[s]} ({len(items)})", ""]
        h.append(f"<h2>{titles[s]} ({len(items)})</h2>")
        for f in items:
            md += [f"### {f.title}", f"- **Target:** {f.url}", f"- **Parameter/endpoint:** {f.param or '-'}",
                   f"- **Severity:** {f.severity}", f"- **Confidence:** {f.confidence}",
                   f"- **Validation status:** {f.status}", f"- **Detected by:** {', '.join(f.tools)}",
                   f"- **Evidence:** {f.evidence}", f"- **False-positive notes:** {f.fp_notes or '-'}",
                   f"- **Remediation:** {f.remediation or REM_DEFAULT}", ""]
            h.append(f"<div class=f><div class=s>{f.severity} &middot; {f.confidence} confidence &middot; {f.status}</div>"
                     f"<b>{html.escape(f.title)}</b><br>{html.escape(f.url)}"
                     f"{' (param: ' + html.escape(f.param) + ')' if f.param else ''}"
                     f"<pre>Evidence: {html.escape(f.evidence)}\nFP notes: {html.escape(f.fp_notes or '-')}\n"
                     f"Remediation: {html.escape(f.remediation or REM_DEFAULT)}\nTools: {html.escape(', '.join(f.tools))}</pre></div>")
    (out / "FINDINGS.md").write_text("\n".join(md), encoding="utf-8")
    (out / "findings.html").write_text("\n".join(h), encoding="utf-8")


# --------------------------------------------------------------------- main
def validate(out, target, rate, workers, max_reflect):
    store = Store()
    live = [u for u in read_lines(out / "live_urls.txt") if in_scope(urlparse(u).hostname, target)]
    bases = sorted({origin(u) for u in live}) or ["https://" + target]
    print(f"[validate] {len(bases)} origin(s)")

    # directories discovered by content-discovery tools (best effort)
    disc = {}
    for m in ("ffuf", "feroxbuster", "gobuster"):
        for l in tool_lines(out, m):
            mm = re.search(r"(https?://\S+/)\s", l + " ") or None
            if mm and in_scope(urlparse(mm.group(1)).hostname, target):
                disc.setdefault(origin(mm.group(1)), []).append(urlparse(mm.group(1)).path)

    def per_base(b):
        check_headers(b, store); check_cors(b, store); check_sensitive(b, store)
        check_dirlist(b, store, disc.get(b, [])[:15])

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(per_base, bases))

    # candidate URLs with parameters for reflection checks
    cands = []
    for src in ("historical_urls.txt", "live_urls.txt"):
        cands += read_lines(out / src)
    for m in ("katana", "gospider", "hakrawler", "paramspider"):
        cands += [l for l in tool_lines(out, m) if l.startswith("http")]
    cands = [u for u in dict.fromkeys(cands)
             if "?" in u and in_scope(urlparse(u).hostname, target)
             and not re.search(r"\.(js|css|png|jpe?g|gif|svg|woff2?|ico|pdf)(\?|$)", u, re.I)]
    # one URL per (host, path, param-names) shape
    shapes, picked = set(), []
    for u in cands:
        p = urlsplit(u)
        key = (p.netloc, p.path, tuple(sorted(k for k, _ in parse_qsl(p.query))))
        if key not in shapes:
            shapes.add(key); picked.append(u)
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(lambda u: check_reflection(u, store), picked[:max_reflect]))

    parse_nuclei(out, target, store, rate)
    parse_nikto(out, bases[0], store)
    parse_tls(out, bases[0], store)
    return store.all(), bases


def main():
    global DELAY
    ap = argparse.ArgumentParser(description="WebRecon v3: recon + finding validation (authorized testing only)")
    ap.add_argument("target")
    ap.add_argument("-o", "--output", default="webrecon-output")
    ap.add_argument("--validate-only", action="store_true", help="Skip recon; validate an existing output dir")
    ap.add_argument("--passive-only", action="store_true", help="Recon passive only; validation is skipped")
    ap.add_argument("--confirm-active", action="store_true", help="Confirm written authorization for active checks")
    ap.add_argument("--rate", type=int, default=50, help="Nuclei rate limit (passed to v2; scaled down for re-runs)")
    ap.add_argument("--delay", type=float, default=0.2, help="Seconds between validation requests")
    ap.add_argument("--workers", type=int, default=4, help="Validation worker threads")
    ap.add_argument("--max-reflect", type=int, default=30, help="Max parameterised URLs for reflection checks")
    args, passthrough = ap.parse_known_args()
    DELAY = max(0.0, args.delay)
    out = Path(args.output).resolve()
    target = args.target.lower().strip().replace("https://", "").replace("http://", "").split("/")[0]

    if not args.validate_only:
        v2 = Path(__file__).with_name("webrecon.py")
        cmd = [sys.executable, str(v2), args.target, "-o", str(out), "--rate", str(args.rate)] + passthrough
        if args.passive_only: cmd.append("--passive-only")
        if args.confirm_active: cmd.append("--confirm-active")
        print("[recon] " + " ".join(cmd))
        rc = subprocess.call(cmd)
        if rc != 0:
            sys.exit(rc)
    if args.passive_only:
        print("Passive-only: validation skipped (it sends requests to the target)."); return
    if not args.confirm_active:
        print("Validation sends requests to the target. Re-run with --confirm-active only if authorized.", file=sys.stderr)
        sys.exit(2)
    out.mkdir(parents=True, exist_ok=True)
    findings, bases = validate(out, target, args.rate, max(1, args.workers), args.max_reflect)
    meta = {"target": target, "generated": datetime.datetime.now().astimezone().isoformat(), "origins": bases}
    write_reports(out, target, findings, meta)
    c = lambda s: sum(f.status == s for f in findings)
    print(f"\nDone. confirmed={c('confirmed')} needs_review={c('needs_review')} rejected={c('rejected')}")
    print(f"Reports: {out/'FINDINGS.md'}, {out/'findings.html'}, {out/'findings.json'}")


if __name__ == "__main__":
    main()
