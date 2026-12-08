#!/usr/bin/env python3
"""
WebRecon v2 — modular web reconnaissance orchestrator.
Use only against domains and systems you own or are explicitly authorized to test.
"""
import argparse, concurrent.futures, datetime, json, os, shutil, subprocess, sys, time
from pathlib import Path
from urllib.parse import urlparse

TOOLS = {
 "subfinder": ["subfinder", "-d", "{target}", "-silent"],
 "amass": ["amass", "enum", "-passive", "-d", "{target}"],
 "assetfinder": ["assetfinder", "--subs-only", "{target}"],
 "findomain": ["findomain", "-t", "{target}", "-q"],
 "dnsx": ["dnsx", "-l", "{input}", "-silent", "-a", "-aaaa", "-cname"],
 "httpx": ["httpx", "-l", "{input}", "-silent", "-status-code", "-title", "-tech-detect", "-follow-redirects"],
 "whatweb": ["whatweb", "--color=never", "-a", "3", "{target_url}"],
 "webanalyze": ["webanalyze", "-host", "{target_url}", "-crawl", "2"],
 "gau": ["gau", "{target}"],
 "waybackurls": ["waybackurls", "{target}"],
 "katana": ["katana", "-list", "{input}", "-silent", "-jc", "-d", "2"],
 "gospider": ["gospider", "-S", "{input}", "-q", "-d", "2"],
 "hakrawler": ["hakrawler", "-plain", "-depth", "2"],
 "jsfinder": ["python3", "JSFinder.py", "-u", "{target_url}", "-d"],
 "linkfinder": ["python3", "linkfinder.py", "-i", "{target_url}", "-o", "cli"],
 "arjun": ["arjun", "-u", "{target_url}", "-oJ", "{output}"],
 "paramspider": ["paramspider", "-d", "{target}"],
 "ffuf": ["ffuf", "-w", "{wordlist}", "-u", "{target_url}/FUZZ", "-mc", "200,204,301,302,307,401,403"],
 "gobuster": ["gobuster", "dir", "-u", "{target_url}", "-w", "{wordlist}", "-q"],
 "feroxbuster": ["feroxbuster", "-u", "{target_url}", "-w", "{wordlist}", "--quiet"],
 "naabu": ["naabu", "-list", "{input}", "-silent"],
 "nmap": ["nmap", "-sV", "--top-ports", "1000", "-iL", "{input}", "-oN", "{output}"],
 "nuclei": ["nuclei", "-l", "{input}", "-severity", "info,low,medium,high,critical", "-silent"],
 "nikto": ["nikto", "-host", "{target_url}", "-output", "{output}"],
 "wafw00f": ["wafw00f", "{target_url}"],
 "testssl": ["testssl.sh", "--quiet", "{target_url}"],
 "sslscan": ["sslscan", "{target_host}"],
 "eyewitness": ["eyewitness", "--web", "-f", "{input}", "--no-prompt", "-d", "{output_dir}"],
}

PASSIVE = {"subfinder","amass","assetfinder","findomain","gau","waybackurls"}
ACTIVE = set(TOOLS) - PASSIVE

def run_cmd(cmd, outfile=None, timeout=900, cwd=None):
    if outfile:
        Path(outfile).parent.mkdir(parents=True, exist_ok=True)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        data = (p.stdout or "") + (("\n[stderr]\n"+p.stderr) if p.stderr else "")
        if outfile:
            Path(outfile).write_text(data, encoding="utf-8", errors="replace")
        return {"command": cmd, "returncode": p.returncode, "output": data}
    except FileNotFoundError:
        return {"command": cmd, "returncode": 127, "output": f"Tool not installed: {cmd[0]}"}
    except subprocess.TimeoutExpired:
        return {"command": cmd, "returncode": 124, "output": f"Timed out after {timeout}s"}

def clean_domain(value):
    value=value.strip()
    if "://" in value: value=urlparse(value).hostname or value
    value=value.split("/")[0].split(":")[0].lower().strip(".")
    if not value or "." not in value or any(c.isspace() for c in value):
        raise ValueError("Provide a valid domain, e.g. example.com")
    return value

def in_scope(host, root):
    host=(host or "").lower().strip(".")
    root=root.lower().strip(".")
    return host == root or host.endswith("." + root)

def write_lines(path, lines):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    vals=sorted(set(x.strip() for x in lines if x.strip()))
    Path(path).write_text("\n".join(vals)+("\n" if vals else ""), encoding="utf-8")
    return vals

def read_lines(path):
    try: return [x.strip() for x in Path(path).read_text(errors="replace").splitlines() if x.strip()]
    except: return []

def main():
    ap=argparse.ArgumentParser(description="WebRecon v2: modular authorized web recon")
    ap.add_argument("target", help="Root domain, e.g. example.com")
    ap.add_argument("-o","--output", default="webrecon-output", help="Output directory")
    ap.add_argument("--modules", default="all", help="Comma-separated modules or all; passive-only supported")
    ap.add_argument("--passive-only", action="store_true", help="Run passive discovery only")
    ap.add_argument("--wordlist", help="Wordlist path for FFUF/Gobuster/Feroxbuster")
    ap.add_argument("--threads", type=int, default=4, help="Parallel tool workers")
    ap.add_argument("--rate", type=int, default=50, help="Nuclei rate limit (requests/sec)")
    ap.add_argument("--timeout", type=int, default=900, help="Per-command timeout seconds")
    ap.add_argument("--confirm-active", action="store_true", help="Confirm authorization for active checks")
    ap.add_argument("--http-url", help="Explicit base URL (default https://root-domain)")
    ap.add_argument("--skip-missing", action="store_true", help="Skip unavailable tools rather than report")
    ap.add_argument("--list-tools", action="store_true", help="List supported tool names and exit")
    args=ap.parse_args()

    if args.list_tools:
        print("\n".join(sorted(TOOLS))); return
    target=clean_domain(args.target)
    out=Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    baseurl=args.http_url or "https://"+target
    parsed=urlparse(baseurl)
    if parsed.hostname and not in_scope(parsed.hostname,target):
        print("ERROR: --http-url hostname must be target or a subdomain of target.", file=sys.stderr); sys.exit(2)
    if args.threads < 1: args.threads=1

    selected=set(TOOLS) if args.modules.strip().lower()=="all" else set(x.strip().lower() for x in args.modules.split(",") if x.strip())
    if args.passive_only: selected &= PASSIVE
    unknown=selected-set(TOOLS)
    if unknown:
        print("Unknown modules: "+", ".join(sorted(unknown)), file=sys.stderr); sys.exit(2)
    active_selected=selected & ACTIVE
    if active_selected and not args.confirm_active:
        print("Active modules selected. Add --confirm-active only if you have authorization.", file=sys.stderr)
        print("Modules: "+", ".join(sorted(active_selected)), file=sys.stderr); sys.exit(2)

    # Wordlist-dependent directory brute force modules only run if a wordlist was specified.
    wordlist=args.wordlist
    if not wordlist or not Path(wordlist).is_file():
        for m in ("ffuf","gobuster","feroxbuster"):
            if m in selected:
                selected.remove(m)
                print(f"[skip] {m}: provide --wordlist with an existing file")
    stamp=datetime.datetime.now().astimezone().isoformat()
    manifest={"target":target,"base_url":baseurl,"started":stamp,"selected_modules":sorted(selected),
              "authorized_active_confirmation":bool(args.confirm_active),"results":{}}
    subfile=str(out/"subdomains.txt")
    urlsfile=str(out/"live_urls.txt")
    historic=str(out/"historical_urls.txt")
    hostfile=str(out/"hosts.txt")

    def task(module, input_file=None):
        tool=TOOLS[module]
        replacements={"target":target,"target_url":baseurl,"target_host":parsed.hostname or target,
                     "input":input_file or subfile,"wordlist":wordlist or "",
                     "output":str(out/f"{module}.txt"),"output_dir":str(out/module)}
        cmd=[replacements.get(part[1:-1],part) if part.startswith("{") and part.endswith("}") else part for part in tool]
        if module=="nuclei":
            cmd[cmd.index("-silent"):cmd.index("-silent")] = ["-rate-limit",str(max(1,args.rate))]
        outfile=out/f"{module}.txt"
        print(f"[run] {module}")
        res=run_cmd(cmd, outfile=str(outfile), timeout=args.timeout)
        manifest["results"][module]={"returncode":res["returncode"],"file":str(outfile.relative_to(out)),
                                      "message":res["output"][:500] if res["returncode"] in (127,124) else ""}
        if res["returncode"]==127 and args.skip_missing:
            outfile.unlink(missing_ok=True)
        return module,res

    # Subdomain providers first, combined.
    discovery=[m for m in ("subfinder","amass","assetfinder","findomain","gau","waybackurls") if m in selected]
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as ex:
        futures=[ex.submit(task,m,subfile) for m in discovery]
        for f in concurrent.futures.as_completed(futures): f.result()

    subs=[target]
    for m in ("subfinder","amass","assetfinder","findomain"):
        subs += [x for x in read_lines(out/f"{m}.txt") if in_scope(x,target)]
    subs=write_lines(subfile,subs)
    # DNS resolve subdomains when dnsx selected
    if "dnsx" in selected and subs:
        task("dnsx",subfile)
        dnsout=read_lines(out/"dnsx.txt")
        # dnsx may output records; extract first token and retain scoped hosts
        hosts=[]
        for line in dnsout:
            first=line.split()[0].strip()
            if in_scope(first,target): hosts.append(first)
        subs=write_lines(hostfile,hosts or subs)
    else: write_lines(hostfile,subs)

    # httpx runs over discovered host list
    if "httpx" in selected:
        task("httpx",hostfile)
        live=[]
        for line in read_lines(out/"httpx.txt"):
            if line.startswith("http://") or line.startswith("https://"):
                if in_scope(urlparse(line).hostname,target): live.append(line)
        write_lines(urlsfile,live)
    else: write_lines(urlsfile,[baseurl])

    live_urls=read_lines(urlsfile) or [baseurl]
    # historical URL sources combined
    hist=[]
    for m in ("gau","waybackurls"):
        hist += read_lines(out/f"{m}.txt")
    hist=[u for u in hist if (urlparse(u).hostname and in_scope(urlparse(u).hostname,target))]
    write_lines(historic,hist)

    # Remaining modules, run in parallel using live URLs or host list.
    downstream=[m for m in selected if m not in discovery and m not in {"dnsx","httpx"}]
    def run_one(module):
        # Some tools accept URL per host; launch one per URL and save merged output.
        inputs={"katana":urlsfile,"gospider":urlsfile,"naabu":hostfile,"nuclei":urlsfile,"eyewitness":urlsfile}
        if module in inputs: return task(module,inputs[module])
        if module in {"hakrawler"}:
            combined=[]
            for u in live_urls:
                r=run_cmd(TOOLS[module]+[u],timeout=args.timeout)
                combined.append(r["output"])
            (out/f"{module}.txt").write_text("\n".join(combined),encoding="utf-8",errors="replace")
            manifest["results"][module]={"returncode":0,"file":f"{module}.txt"}
            return module,{}
        if module in {"whatweb","webanalyze","wafw00f","testssl","sslscan","nikto","arjun","paramspider","ffuf","gobuster","feroxbuster","jsfinder","linkfinder"}:
            merged=[]
            for u in live_urls:
                repl={"target":target,"target_url":u,"target_host":urlparse(u).hostname or target,
                      "input":urlsfile,"wordlist":wordlist or "","output":str(out/f"{module}.json"),
                      "output_dir":str(out/module)}
                cmd=[repl.get(p[1:-1],p) if p.startswith("{") and p.endswith("}") else p for p in TOOLS[module]]
                r=run_cmd(cmd,timeout=args.timeout)
                merged.append(r["output"])
            file=out/f"{module}.txt"
            file.write_text("\n\n".join(merged),encoding="utf-8",errors="replace")
            manifest["results"][module]={"returncode":0,"file":str(file.relative_to(out))}
            return module,{}
        if module=="nmap":
            return task(module,hostfile)
        return task(module,urlsfile)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as ex:
        futures=[ex.submit(run_one,m) for m in downstream]
        for f in concurrent.futures.as_completed(futures):
            try: f.result()
            except Exception as e: print(f"[error] {e}")

    manifest["finished"]=datetime.datetime.now().astimezone().isoformat()
    manifest["counts"]={"subdomains":len(subs),"live_urls":len(live_urls),"historical_urls":len(hist)}
    (out/"summary.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
    report=["# WebRecon v2 Report","",f"- Target: `{target}`",f"- Base URL: `{baseurl}`",
            f"- Started: {manifest['started']}",f"- Finished: {manifest['finished']}",
            f"- Subdomains: {len(subs)}",f"- Live URLs: {len(live_urls)}",f"- Historical URLs: {len(hist)}","",
            "## Discovered assets","### Subdomains",""]
    report += [f"- `{x}`" for x in subs]
    report += ["","### Live URLs",""]+[f"- {x}" for x in live_urls]
    report += ["","### Historical URLs",""]+[f"- {x}" for x in hist]
    report += ["","## Module status",""]
    report += [f"- **{m}** — `{v.get('returncode','?')}` — `{v.get('file','')}`" for m,v in sorted(manifest["results"].items())]
    report += ["","## Notes","- Tool outputs are raw/merged and may require manual validation.",
               "- Active checks should only be run within written authorization and agreed scope."]
    (out/"REPORT.md").write_text("\n".join(report),encoding="utf-8")
    print(f"\nDone. Results: {out}\nReport: {out/'REPORT.md'}")

if __name__=="__main__": main()
