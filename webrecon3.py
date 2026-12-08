#!/usr/bin/env python3
"""
WebRecon v3 - single-file recon orchestrator + finding validation engine.

Includes everything from WebRecon v2 (all tool wrappers, passive/active modes,
scope filtering, module status) plus:
  * SecretFinder wrapper (JS secret-pattern discovery)
  * a validation engine that normalizes/dedupes findings, re-checks them with
    non-destructive requests, and classifies each as
        confirmed | needs_review | rejected
  * ONE consolidated report file (md/html/json); per-tool files are deleted unless --keep-raw

Use only against systems you own or are explicitly authorized to test.
Validation is non-destructive: no exploitation, no data extraction.
SQLi/SSRF/auth testing is deliberately not automated.
"""
import argparse, concurrent.futures as cf, datetime, html, json, os, re, secrets, shutil, ssl
import subprocess, sys, threading, time, urllib.error, urllib.request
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


# ------------------------------------------------------------------ progress
class Progress:
    """Thread-safe progress bar. Redraws in place on a terminal; prints one line per step otherwise."""
    def __init__(self, total):
        self.total, self.done, self.active = max(1, total), 0, []
        self.lock, self.t0 = threading.Lock(), time.time()
        self.tty = sys.stdout.isatty()

    def _line(self):
        pct = min(1.0, self.done / self.total)
        w = 28
        bar = "#" * int(w * pct) + "-" * (w - int(w * pct))
        el = int(time.time() - self.t0)
        act = ",".join(self.active[:3]) + ("..." if len(self.active) > 3 else "")
        cols = shutil.get_terminal_size((100, 20)).columns
        return f"[{bar}] {pct * 100:3.0f}% ({self.done}/{self.total}) {el // 60:02d}:{el % 60:02d} {act}"[:cols - 1]

    def _draw(self):
        if self.tty:
            sys.stdout.write("\r\033[K" + self._line()); sys.stdout.flush()

    def log(self, msg):
        with self.lock:
            if self.tty: sys.stdout.write("\r\033[K")
            print(msg); self._draw()

    def begin(self, name):
        with self.lock:
            self.active.append(name)
            if not self.tty: print(f"[run] {name}")
            self._draw()

    def end(self, name):
        with self.lock:
            if name in self.active: self.active.remove(name)
            self.done += 1
            if not self.tty: print(f"[{min(100, self.done * 100 // self.total):3d}%] ({self.done}/{self.total}) {name} done")
            self._draw()

    def finish(self):
        with self.lock:
            self.done, self.active = self.total, []
            if self.tty:
                sys.stdout.write("\r\033[K" + self._line() + "\n"); sys.stdout.flush()


PROG = Progress(1)


# ================================================================ v2 core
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
 "secretfinder": ["python3", "SecretFinder.py", "-i", "{target_url}", "-o", "cli"],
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
PASSIVE = {"subfinder", "amass", "assetfinder", "findomain", "gau", "waybackurls"}
ACTIVE = set(TOOLS) - PASSIVE
PER_URL = {"whatweb", "webanalyze", "wafw00f", "testssl", "sslscan", "nikto", "arjun", "paramspider",
           "ffuf", "gobuster", "feroxbuster", "jsfinder", "linkfinder", "secretfinder"}


def run_cmd(cmd, outfile=None, timeout=900, cwd=None, stdin=None):
    if outfile:
        Path(outfile).parent.mkdir(parents=True, exist_ok=True)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd, input=stdin)
        data = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
        if outfile:
            Path(outfile).write_text(data, encoding="utf-8", errors="replace")
        return {"command": cmd, "returncode": p.returncode, "output": data}
    except FileNotFoundError:
        return {"command": cmd, "returncode": 127, "output": f"Tool not installed: {cmd[0]}"}
    except subprocess.TimeoutExpired:
        return {"command": cmd, "returncode": 124, "output": f"Timed out after {timeout}s"}


def clean_domain(value):
    value = value.strip()
    if "://" in value:
        value = urlparse(value).hostname or value
    value = value.split("/")[0].split(":")[0].lower().strip(".")
    if not value or "." not in value or any(c.isspace() for c in value):
        raise ValueError("Provide a valid domain, e.g. example.com")
    return value


TOOLS_DIR = Path.home() / ".webrecon" / "tools"      # where git-cloned tools are installed
SCRIPT_REPOS = {"jsfinder": "JSFinder", "linkfinder": "LinkFinder", "secretfinder": "SecretFinder"}


def augment_path():
    """Add the usual install locations (go, pip --user, cargo) to PATH for this process."""
    extra = [Path.home() / "go" / "bin", Path.home() / ".local" / "bin", Path.home() / ".cargo" / "bin",
             Path("/usr/local/go/bin"), Path("/usr/local/bin")]
    if shutil.which("go"):
        try:
            gp = subprocess.run(["go", "env", "GOPATH"], capture_output=True, text=True, timeout=20).stdout.strip()
            if gp:
                extra.insert(0, Path(gp) / "bin")
        except Exception:
            pass
    cur = os.environ.get("PATH", "").split(os.pathsep)
    for d in extra:
        if d.is_dir() and str(d) not in cur:
            cur.append(str(d))
    os.environ["PATH"] = os.pathsep.join(cur)


BIN_ALIASES = {"testssl": ["testssl.sh", "testssl"], "eyewitness": ["eyewitness", "EyeWitness"]}
SCRIPT_NAMES = {"jsfinder": ["JSFinder.py", "jsfinder.py"],
                "linkfinder": ["linkfinder.py", "LinkFinder.py"],
                "secretfinder": ["SecretFinder.py", "secretfinder.py"]}


def find_tool(module):
    """Locate a tool on this host. Python-script tools are searched in the current dir,
    next to this file, and on PATH. Returns a path/command string or None."""
    if module in SCRIPT_NAMES:
        for n in SCRIPT_NAMES[module]:
            for d in (Path.cwd(), Path(__file__).resolve().parent, TOOLS_DIR / SCRIPT_REPOS[module]):
                if (d / n).is_file():
                    return str(d / n)
            w = shutil.which(n)
            if w:
                return w
        return None
    for n in BIN_ALIASES.get(module, [TOOLS[module][0]]):
        w = shutil.which(n)
        if w:
            return w
    if module == "testssl" and (TOOLS_DIR / "testssl.sh" / "testssl.sh").is_file():
        return str(TOOLS_DIR / "testssl.sh" / "testssl.sh")
    return None


def check_tools(modules, verbose=True):
    """Preflight: which of `modules` are installed on this host. Also points each
    command at the resolved path/name. Returns (found: dict, missing: list)."""
    found, missing = {}, []
    for m in sorted(modules):
        path = find_tool(m)
        if path:
            found[m] = path
            if m in SCRIPT_NAMES:
                TOOLS[m][1] = path
            else:
                TOOLS[m][0] = path
        else:
            missing.append(m)
    if verbose:
        print(f"Tool check on this host: {len(found)}/{len(modules)} installed")
        for m in sorted(modules):
            print(f"  [ok]      {m:<13} {found[m]}" if m in found else f"  [MISSING] {m:<13} not found")
    return found, missing


# ----------------------------------------------------------------- installer
INSTALL = {   # ordered by preference; first method usable on this host that works wins
 "subfinder": [("go", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"), ("apt", "subfinder")],
 "amass": [("apt", "amass"), ("go", "github.com/owasp-amass/amass/v4/...@master")],
 "assetfinder": [("go", "github.com/tomnomnom/assetfinder@latest"), ("apt", "assetfinder")],
 "findomain": [("apt", "findomain"), ("cargo", "findomain")],
 "dnsx": [("go", "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"), ("apt", "dnsx")],
 "httpx": [("go", "github.com/projectdiscovery/httpx/cmd/httpx@latest")],
 "whatweb": [("apt", "whatweb")],
 "webanalyze": [("go", "github.com/rverton/webanalyze/cmd/webanalyze@latest")],
 "gau": [("go", "github.com/lc/gau/v2/cmd/gau@latest")],
 "waybackurls": [("go", "github.com/tomnomnom/waybackurls@latest"), ("apt", "waybackurls")],
 "katana": [("go", "github.com/projectdiscovery/katana/cmd/katana@latest"), ("apt", "katana")],
 "gospider": [("go", "github.com/jaeles-project/gospider@latest"), ("apt", "gospider")],
 "hakrawler": [("go", "github.com/hakluke/hakrawler@latest"), ("apt", "hakrawler")],
 "jsfinder": [("git", "https://github.com/Threezh1/JSFinder.git")],
 "linkfinder": [("git", "https://github.com/GerbenJavado/LinkFinder.git")],
 "secretfinder": [("git", "https://github.com/m4ll0k/SecretFinder.git")],
 "arjun": [("pip", "arjun"), ("apt", "arjun")],
 "paramspider": [("pip", "git+https://github.com/devanshbatham/ParamSpider.git")],
 "ffuf": [("apt", "ffuf"), ("go", "github.com/ffuf/ffuf/v2@latest")],
 "gobuster": [("apt", "gobuster"), ("go", "github.com/OJ/gobuster/v3@latest")],
 "feroxbuster": [("apt", "feroxbuster"), ("cargo", "feroxbuster")],
 "naabu": [("go", "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"), ("apt", "naabu")],
 "nmap": [("apt", "nmap")],
 "nuclei": [("go", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"), ("apt", "nuclei")],
 "nikto": [("apt", "nikto")],
 "wafw00f": [("pip", "wafw00f"), ("apt", "wafw00f")],
 "testssl": [("apt", "testssl.sh"), ("git", "https://github.com/drwetter/testssl.sh.git")],
 "sslscan": [("apt", "sslscan")],
 "eyewitness": [("apt", "eyewitness")],
}


def _run(cmd, timeout=900):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode == 0, (p.stderr or p.stdout or "")[-400:]
    except FileNotFoundError:
        return False, f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return False, "timed out"


def _priv():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return []
    return ["sudo"] if shutil.which("sudo") else None


def _pip_attempts(args):
    if shutil.which("pipx") and args[0] != "-r":
        return [[["pipx", "install", args[0]]]]
    base = [sys.executable, "-m", "pip", "install", "--user"]
    return [[base + ["--break-system-packages"] + args], [base + args]]   # 2nd attempt for older pips


def _attempts(kind, spec, module):
    """Candidate command sequences for one install method, or None if unusable on this host."""
    if kind == "apt":
        pre = _priv()
        if pre is None or not shutil.which("apt-get"):
            return None
        inst = pre + ["apt-get", "install", "-y", spec]
        return [[inst], [pre + ["apt-get", "update"], inst]]        # 2nd attempt refreshes a stale package index
    if kind == "go":
        return [[["go", "install", "-v", spec]]] if shutil.which("go") else None
    if kind == "cargo":
        return [[["cargo", "install", spec]]] if shutil.which("cargo") else None
    if kind == "pip":
        return _pip_attempts([spec])
    if kind == "git":
        if not shutil.which("git"):
            return None
        dest = TOOLS_DIR / (SCRIPT_REPOS.get(module) or "testssl.sh")
        seq = [] if dest.exists() else [["git", "clone", "--depth", "1", spec, str(dest)]]
        return [seq]
    return None


def describe_install(module):
    for kind, spec in INSTALL.get(module, []):
        att = _attempts(kind, spec, module)
        if att is not None:
            return kind, " ".join(att[0][0]) if att[0] else f"(already cloned: {spec})"
    return None, "no usable installer on this host (need apt-get, go, pip, cargo or git)"


def install_tool(module):
    last = "no usable installer on this host (need apt-get, go, pip, cargo or git)"
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    for kind, spec in INSTALL.get(module, []):
        attempts = _attempts(kind, spec, module)
        if attempts is None:
            continue
        ok, note = False, ""
        for seq in attempts:
            ok, note = True, ""
            for c in seq:
                ok, note = _run(c)
                if not ok:
                    break
            if ok:
                break
        if ok and kind == "git" and module in SCRIPT_REPOS:           # script tools need their requirements
            req = TOOLS_DIR / SCRIPT_REPOS[module] / "requirements.txt"
            if req.is_file():
                for att in _pip_attempts(["-r", str(req)]):
                    if all(_run(c)[0] for c in att):
                        break
        augment_path()
        if ok and find_tool(module):
            return True, f"installed via {kind}"
        tail = note.strip().splitlines()[-1][:160] if note.strip() else "installed but not found on PATH"
        last = f"{kind} failed: {tail}"
    return False, last


def maybe_install(missing, args):
    """Offer to install missing tools. Returns the list still missing afterwards."""
    if not missing or args.no_install:
        return missing
    print("\nMissing tools and how they would be installed on this host:")
    for m in missing:
        kind, cmd = describe_install(m)
        print(f"  {m:<13} {('[' + kind + '] ' + cmd) if kind else cmd}")
    if not args.install_missing:
        if not sys.stdin.isatty():
            print("Not interactive: add --install-missing to install them automatically.")
            return missing
        try:
            ans = input("Install the missing tools now? [y/N] ").strip().lower()
        except EOFError:
            ans = ""
        if ans not in ("y", "yes"):
            return missing
    for m in missing:
        print(f"[install] {m} ...", flush=True)
        ok, note = install_tool(m)
        print(f"[install] {m}: {'OK' if ok else 'FAILED'} - {note}", flush=True)
    _, still = check_tools(set(missing), verbose=False)       # re-check + point commands at new paths
    return still


def write_lines(path, lines):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    vals = sorted(set(x.strip() for x in lines if x.strip()))
    Path(path).write_text("\n".join(vals) + ("\n" if vals else ""), encoding="utf-8")
    return vals


def recon(args, target, out, selected, baseurl, parsed, wordlist, missing=()):
    """All of WebRecon v2's recon stages."""
    stamp = datetime.datetime.now().astimezone().isoformat()
    manifest = {"target": target, "base_url": baseurl, "started": stamp, "selected_modules": sorted(selected),
                "authorized_active_confirmation": bool(args.confirm_active), "results": {}}
    if not args.skip_missing:
        for m in missing:
            manifest["results"][m] = {"returncode": 127, "file": "", "message": "not installed on this host"}
    subfile, urlsfile = str(out / "subdomains.txt"), str(out / "live_urls.txt")
    historic, hostfile = str(out / "historical_urls.txt"), str(out / "hosts.txt")

    def build(module, repl):
        cmd = [repl.get(p[1:-1], p) if p.startswith("{") and p.endswith("}") else p for p in TOOLS[module]]
        if module == "nuclei" and "-silent" in cmd:
            i = cmd.index("-silent")
            cmd[i:i] = ["-rate-limit", str(max(1, args.rate))]
        return cmd

    def task(module, input_file=None):
        repl = {"target": target, "target_url": baseurl, "target_host": parsed.hostname or target,
                "input": input_file or subfile, "wordlist": wordlist or "",
                "output": str(out / f"{module}.txt"), "output_dir": str(out / module)}
        outfile = out / f"{module}.txt"
        PROG.begin(module)
        res = run_cmd(build(module, repl), outfile=str(outfile), timeout=args.timeout)
        manifest["results"][module] = {"returncode": res["returncode"], "file": str(outfile.relative_to(out)),
                                       "message": res["output"][:500] if res["returncode"] in (127, 124) else ""}
        if res["returncode"] == 127 and args.skip_missing:
            outfile.unlink(missing_ok=True)
        PROG.end(module)
        return module, res

    discovery = [m for m in ("subfinder", "amass", "assetfinder", "findomain", "gau", "waybackurls") if m in selected]
    with cf.ThreadPoolExecutor(max_workers=args.threads) as ex:
        for f in cf.as_completed([ex.submit(task, m, subfile) for m in discovery]):
            f.result()

    subs = [target]
    for m in ("subfinder", "amass", "assetfinder", "findomain"):
        subs += [x for x in read_lines(out / f"{m}.txt") if in_scope(x, target)]
    subs = write_lines(subfile, subs)
    if "dnsx" in selected and subs:
        task("dnsx", subfile)
        hosts = []
        for line in read_lines(out / "dnsx.txt"):
            first = line.split()[0].strip()
            if in_scope(first, target):
                hosts.append(first)
        subs = write_lines(hostfile, hosts or subs)
    else:
        write_lines(hostfile, subs)

    if "httpx" in selected:
        task("httpx", hostfile)
        live = []
        for line in read_lines(out / "httpx.txt"):
            if line.startswith(("http://", "https://")):
                u = line.split()[0]          # httpx appends status/title/tech after the URL
                if in_scope(urlparse(u).hostname, target):
                    live.append(u)
        write_lines(urlsfile, live)
    else:
        write_lines(urlsfile, [baseurl])
    live_urls = read_lines(urlsfile) or [baseurl]

    hist = []
    for m in ("gau", "waybackurls"):
        hist += read_lines(out / f"{m}.txt")
    hist = [u for u in hist if urlparse(u).hostname and in_scope(urlparse(u).hostname, target)]
    write_lines(historic, hist)

    downstream = [m for m in selected if m not in discovery and m not in {"dnsx", "httpx"}]

    def run_one(module):
        inputs = {"katana": urlsfile, "gospider": urlsfile, "naabu": hostfile, "nuclei": urlsfile,
                  "eyewitness": urlsfile, "nmap": hostfile}
        if module in inputs:
            return task(module, inputs[module])
        if module == "hakrawler":      # hakrawler reads URLs from stdin
            PROG.begin(module)
            r = run_cmd(TOOLS[module], timeout=args.timeout, stdin="\n".join(live_urls) + "\n")
            (out / f"{module}.txt").write_text(r["output"], encoding="utf-8", errors="replace")
            manifest["results"][module] = {"returncode": r["returncode"], "file": f"{module}.txt",
                                           "message": r["output"][:500] if r["returncode"] in (127, 124) else ""}
            PROG.end(module)
            return module, r
        if module in PER_URL:
            PROG.begin(module)
            merged, rcs = [], []
            for u in live_urls:
                repl = {"target": target, "target_url": u, "target_host": urlparse(u).hostname or target,
                        "input": urlsfile, "wordlist": wordlist or "",
                        "output": str(out / f"{module}.json"), "output_dir": str(out / module)}
                r = run_cmd(build(module, repl), timeout=args.timeout)
                rcs.append(r["returncode"])
                merged.append(f"### {u}\n{r['output']}")
                if r["returncode"] == 127:
                    break
            f = out / f"{module}.txt"
            f.write_text("\n\n".join(merged), encoding="utf-8", errors="replace")
            manifest["results"][module] = {"returncode": 127 if 127 in rcs else max(rcs or [0]),
                                           "file": str(f.relative_to(out))}
            if 127 in rcs and args.skip_missing:
                f.unlink(missing_ok=True)
            PROG.end(module)
            return module, {}
        return task(module, urlsfile)

    with cf.ThreadPoolExecutor(max_workers=args.threads) as ex:
        for f in cf.as_completed([ex.submit(run_one, m) for m in downstream]):
            try:
                f.result()
            except Exception as e:
                PROG.log(f"[error] {e}")

    manifest["finished"] = datetime.datetime.now().astimezone().isoformat()
    manifest["counts"] = {"subdomains": len(subs), "live_urls": len(live_urls), "historical_urls": len(hist)}
    (out / "summary.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest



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


def parse_secretfinder(out, base, store):
    for line in tool_lines(out, "secretfinder"):
        m = re.match(r"^([A-Za-z0-9_ .-]{3,40})\s*(?:->|\t|:)\s*['\"]?(\S{8,})", line)
        if m and not line.startswith("###"):
            kind, val = m.group(1).strip(), m.group(2)
            store.add(Finding(f"Possible secret pattern in JavaScript: {kind}", base, "low", "low", "needs_review",
                              evidence=f"SecretFinder matched '{kind}' (value redacted: {val[:4]}***, {len(val)} chars)",
                              fp_notes="Regex-based; often matches public keys, IDs or placeholders. Verify manually.",
                              remediation="If real, rotate the secret and move it server-side.", tools=["secretfinder"]))


def parse_testssl(out, base, store):
    for line in tool_lines(out, "testssl"):
        m = re.match(r"^(SSLv2|SSLv3|TLS 1|TLS 1\.1)\s+offered", line)
        if m:
            store.add(Finding(f"Legacy protocol enabled: {m.group(1)}", base, "medium", "medium", "needs_review",
                              evidence=f"testssl.sh: {line[:120]}",
                              fp_notes="Tool-reported; cross-check with sslscan. Impact depends on client population.",
                              remediation="Disable protocols older than TLS 1.2.", tools=["testssl"]))


def parse_wafw00f(out, base, store):
    for line in tool_lines(out, "wafw00f"):
        m = re.search(r"is behind (.+?) WAF", line)
        if m:
            store.add(Finding(f"WAF detected: {m.group(1)[:60]}", base, "info", "medium", "needs_review",
                              evidence=line[:200], fp_notes="Informational; affects how other results should be read.",
                              tools=["wafw00f"]))
            return


def parse_ports(out, target, store):
    seen = set()
    for line in tool_lines(out, "naabu"):
        m = re.match(r"^([\w.-]+):(\d{1,5})$", line)
        if m and in_scope(m.group(1), target) and m.group(2) not in ("80", "443") and line not in seen:
            seen.add(line)
            store.add(Finding(f"Open port {m.group(2)}", f"{m.group(1)}:{m.group(2)}", "info", "medium", "needs_review",
                              evidence=f"naabu reported {line} open",
                              fp_notes="Port reachability only; service/exposure must be judged against scope.",
                              tools=["naabu"]))


# ------------------------------------------------------------------ reports
REM_DEFAULT = "See vendor/tool guidance for this finding."
RAW_SKIP = {"subdomains.txt", "hosts.txt", "live_urls.txt", "historical_urls.txt", "summary.json"}
HIST_CAP = 500


def collect(work, raw_lines):
    assets = {"subdomains": read_lines(work / "subdomains.txt"),
              "live_urls": read_lines(work / "live_urls.txt"),
              "historical": read_lines(work / "historical_urls.txt")}
    try:
        manifest = json.loads((work / "summary.json").read_text())
    except Exception:
        manifest = {}
    raw = {}
    for f in sorted(work.iterdir()):
        if not f.is_file() or f.name in RAW_SKIP or f.suffix not in (".txt", ".json"):
            continue
        if f.stem == "secretfinder":
            raw["secretfinder"] = "(omitted: raw output may contain secrets; see redacted findings)"
            continue
        if raw_lines <= 0:
            continue
        lines = [l for l in ANSI.sub("", f.read_text(errors="replace")).splitlines() if l.strip()]
        if not lines:
            continue
        txt = "\n".join(lines[:raw_lines])
        if len(lines) > raw_lines:
            txt += f"\n... [{len(lines) - raw_lines} more lines truncated; use --raw-lines to change]"
        raw[f.stem] = (raw[f.stem] + "\n\n" if f.stem in raw else "") + txt
    return assets, manifest, raw


def _groups(findings):
    return {s: [f for f in findings if f.status == s] for s in ("confirmed", "needs_review", "rejected")}


def render_md(target, meta, findings, assets, manifest, raw, validated):
    g = _groups(findings)
    sev = {k: sum(f.severity == k for f in g["confirmed"]) for k in SEV_ORDER}
    md = [f"# WebRecon v3 Report - {target}", "", f"Generated: {meta['generated']}  ",
          f"Subdomains: {len(assets['subdomains'])} | Live URLs: {len(assets['live_urls'])} | "
          f"Historical URLs: {len(assets['historical'])}", ""]
    md += ["## Summary", ""]
    if validated:
        md += [f"- Confirmed: **{len(g['confirmed'])}** (" + ", ".join(f"{k} {v}" for k, v in sev.items() if v) + ")" if g["confirmed"]
               else "- Confirmed: **0**",
               f"- Needs manual review: **{len(g['needs_review'])}**",
               f"- Rejected / likely false positives: **{len(g['rejected'])}**"]
    else:
        md += ["- Validation was not run (passive-only, --no-validate or no --confirm-active)."]
    md.append("")
    if validated:
        titles = {"confirmed": "Confirmed findings", "needs_review": "Needs manual review"}
        for st in ("confirmed", "needs_review"):
            md += [f"## {titles[st]} ({len(g[st])})", ""]
            for f in g[st]:
                md += [f"### [{f.severity.upper()}] {f.title}", f"- **Target:** {f.url}",
                       f"- **Parameter/endpoint:** {f.param or '-'}", f"- **Confidence:** {f.confidence}",
                       f"- **Validation status:** {f.status}", f"- **Detected by:** {', '.join(f.tools)}",
                       f"- **Evidence:** {f.evidence}", f"- **False-positive notes:** {f.fp_notes or '-'}",
                       f"- **Remediation:** {f.remediation or REM_DEFAULT}", ""]
        md += [f"## Rejected / likely false positives ({len(g['rejected'])})", ""]
        md += [f"- {f.title} - {f.url} - {f.fp_notes or f.evidence}" for f in g["rejected"]] + [""]
    md += ["## Assets", "", "### Subdomains", ""] + [f"- `{x}`" for x in assets["subdomains"]]
    md += ["", "### Live URLs", ""] + [f"- {x}" for x in assets["live_urls"]]
    h = assets["historical"]
    md += ["", f"### Historical URLs ({len(h)})", ""] + [f"- {x}" for x in h[:HIST_CAP]]
    if len(h) > HIST_CAP:
        md.append(f"- ... {len(h) - HIST_CAP} more omitted to keep the report small")
    md += ["", "## Module status", "", "| Module | Return code | Note |", "|---|---|---|"]
    for m, v in sorted(manifest.get("results", {}).items()):
        rc = v.get("returncode", "?")
        note = {127: "not installed", 124: "timed out", 0: "ok"}.get(rc, "see output")
        md.append(f"| {m} | {rc} | {note} |")
    if raw:
        md += ["", "## Raw tool output (truncated)", ""]
        for m, t in raw.items():
            md += [f"<details><summary>{m}</summary>", "", "````", t.replace("````", "` ` ` `"), "````", "", "</details>", ""]
    md += ["", "## Notes", "- Findings come from tool output plus independent non-destructive checks.",
           "- Only test assets within written authorization and agreed scope."]
    return "\n".join(md)


def render_html(target, meta, findings, assets, manifest, raw, validated):
    e = html.escape
    g = _groups(findings)
    h = ["<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
         f"<title>WebRecon v3 - {e(target)}</title><style>:root{{color-scheme:light dark}}"
         "body{font:15px system-ui;max-width:980px;margin:2rem auto;padding:0 1rem}"
         ".f{border:1px solid #8886;border-radius:8px;padding:.6rem 1rem;margin:.6rem 0}"
         ".s{font-weight:700;text-transform:uppercase;font-size:.72rem}pre{white-space:pre-wrap;overflow-x:auto}"
         "table{border-collapse:collapse}td,th{border:1px solid #8886;padding:.2rem .6rem}"
         f"</style><h1>WebRecon v3 Report - {e(target)}</h1><p>Generated {e(meta['generated'])}<br>"
         f"Subdomains {len(assets['subdomains'])} / Live URLs {len(assets['live_urls'])} / "
         f"Historical URLs {len(assets['historical'])}</p>"]
    if validated:
        h.append(f"<h2>Summary</h2><p>Confirmed <b>{len(g['confirmed'])}</b> / Needs review "
                 f"<b>{len(g['needs_review'])}</b> / Rejected <b>{len(g['rejected'])}</b></p>")
        for st, title in (("confirmed", "Confirmed findings"), ("needs_review", "Needs manual review"),
                          ("rejected", "Rejected / likely false positives")):
            h.append(f"<h2>{title} ({len(g[st])})</h2>")
            for f in g[st]:
                h.append(f"<div class=f><div class=s>{e(f.severity)} &middot; {e(f.confidence)} confidence</div>"
                         f"<b>{e(f.title)}</b><br>{e(f.url)}{' (param: ' + e(f.param) + ')' if f.param else ''}"
                         f"<pre>Evidence: {e(f.evidence)}\nFalse-positive notes: {e(f.fp_notes or '-')}\n"
                         f"Remediation: {e(f.remediation or REM_DEFAULT)}\nDetected by: {e(', '.join(f.tools))}</pre></div>")
    else:
        h.append("<h2>Summary</h2><p>Validation was not run.</p>")
    hist = assets["historical"]
    h.append("<h2>Assets</h2>")
    for title, items, cap in (("Subdomains", assets["subdomains"], None), ("Live URLs", assets["live_urls"], None),
                              ("Historical URLs", hist, HIST_CAP)):
        shown = items[:cap] if cap else items
        extra = f"\n... {len(items) - cap} more omitted" if cap and len(items) > cap else ""
        h.append(f"<details><summary>{title} ({len(items)})</summary><pre>{e(chr(10).join(shown))}{e(extra)}</pre></details>")
    h.append("<h2>Module status</h2><table><tr><th>Module<th>Return code")
    for m, v in sorted(manifest.get("results", {}).items()):
        h.append(f"<tr><td>{e(m)}<td>{e(str(v.get('returncode', '?')))}")
    h.append("</table>")
    if raw:
        h.append("<h2>Raw tool output (truncated)</h2>")
        h += [f"<details><summary>{e(m)}</summary><pre>{e(t)}</pre></details>" for m, t in raw.items()]
    return "\n".join(h)


def build_report(final, work, target, findings, validated, fmt, raw_lines):
    assets, manifest, raw = collect(work, raw_lines)
    meta = {"target": target, "generated": datetime.datetime.now().astimezone().isoformat()}
    if fmt == "json":
        body = json.dumps({"meta": meta, "validated": validated, "assets": assets,
                           "modules": manifest.get("results", {}),
                           "findings": [asdict(f) for f in findings], "raw_output": raw}, indent=2)
    elif fmt == "html":
        body = render_html(target, meta, findings, assets, manifest, raw, validated)
    else:
        body = render_md(target, meta, findings, assets, manifest, raw, validated)
    path = final / f"{target}-report.{fmt}"
    path.write_text(body, encoding="utf-8")
    return path


# --------------------------------------------------------------------- main
def validate(out, target, rate, workers, max_reflect):
    store = Store()
    live = [u for u in read_lines(out / "live_urls.txt") if in_scope(urlparse(u).hostname, target)]
    bases = sorted({origin(u) for u in live}) or ["https://" + target]
    PROG.log(f"[validate] {len(bases)} origin(s)")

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

    PROG.begin("origin checks")
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(per_base, bases))
    PROG.end("origin checks")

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
    PROG.begin("reflection checks")
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(lambda u: check_reflection(u, store), picked[:max_reflect]))
    PROG.end("reflection checks")

    PROG.begin("tool-output validation")
    parse_nuclei(out, target, store, rate)
    parse_nikto(out, bases[0], store)
    parse_tls(out, bases[0], store)
    parse_testssl(out, bases[0], store)
    parse_wafw00f(out, bases[0], store)
    parse_secretfinder(out, bases[0], store)
    parse_ports(out, target, store)
    PROG.end("tool-output validation")
    return store.all(), bases


def main():
    global DELAY, PROG
    ap = argparse.ArgumentParser(description="WebRecon v3: modular authorized web recon + finding validation")
    ap.add_argument("target", nargs="?", help="Root domain, e.g. example.com")
    ap.add_argument("-o", "--output", default="webrecon-output", help="Output directory")
    ap.add_argument("--modules", default="all", help="Comma-separated modules or all")
    ap.add_argument("--passive-only", action="store_true", help="Run passive discovery only (no validation)")
    ap.add_argument("--wordlist", help="Wordlist path for FFUF/Gobuster/Feroxbuster")
    ap.add_argument("--threads", type=int, default=4, help="Parallel tool workers")
    ap.add_argument("--rate", type=int, default=50, help="Nuclei rate limit (requests/sec)")
    ap.add_argument("--timeout", type=int, default=900, help="Per-command timeout seconds")
    ap.add_argument("--confirm-active", action="store_true", help="Confirm authorization for active checks")
    ap.add_argument("--http-url", help="Explicit base URL (default https://root-domain)")
    ap.add_argument("--skip-missing", action="store_true", help="Omit missing tools from the report instead of listing them as not installed")
    ap.add_argument("--check-tools", action="store_true", help="Check which tools are installed on this host and exit")
    ap.add_argument("--install-missing", action="store_true", help="Install missing tools without asking (apt/go/pip/cargo/git)")
    ap.add_argument("--no-install", action="store_true", help="Never offer to install missing tools")
    ap.add_argument("--list-tools", action="store_true", help="List supported tool names and exit")
    ap.add_argument("--validate-only", action="store_true", help="Skip recon; validate an existing output dir")
    ap.add_argument("--no-validate", action="store_true", help="Run recon only, skip the validation engine")
    ap.add_argument("--delay", type=float, default=0.2, help="Seconds between validation requests")
    ap.add_argument("--workers", type=int, default=4, help="Validation worker threads")
    ap.add_argument("--format", choices=["md", "html", "json"], default="md", help="Single report file format (default md)")
    ap.add_argument("--raw-lines", type=int, default=100, help="Max raw output lines kept per tool in the report (0 = none)")
    ap.add_argument("--keep-raw", action="store_true", help="Also keep per-tool output files in <output>/raw")
    ap.add_argument("--max-reflect", type=int, default=30, help="Max parameterised URLs for reflection checks")
    args = ap.parse_args()

    if args.list_tools:
        print("\n".join(sorted(TOOLS))); return
    augment_path()
    if args.check_tools:
        _, miss = check_tools(set(TOOLS))
        miss = maybe_install(miss, args)
        sys.exit(1 if miss else 0)
    if not args.target:
        ap.error("target is required")
    DELAY = max(0.0, args.delay)
    args.threads = max(1, args.threads)
    try:
        target = clean_domain(args.target)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr); sys.exit(2)
    final = Path(args.output).resolve()
    final.mkdir(parents=True, exist_ok=True)
    raw_dir = final / "raw"
    if args.validate_only:
        out = raw_dir if raw_dir.is_dir() else final      # needs per-tool files from an earlier --keep-raw run
    else:
        out = raw_dir
        out.mkdir(parents=True, exist_ok=True)
    will_validate = not (args.passive_only or args.no_validate) and args.confirm_active

    if not args.validate_only:
        baseurl = args.http_url or "https://" + target
        parsed = urlparse(baseurl)
        if parsed.hostname and not in_scope(parsed.hostname, target):
            print("ERROR: --http-url hostname must be target or a subdomain of target.", file=sys.stderr); sys.exit(2)
        selected = set(TOOLS) if args.modules.strip().lower() == "all" else \
            set(x.strip().lower() for x in args.modules.split(",") if x.strip())
        if args.passive_only:
            selected &= PASSIVE
        unknown = selected - set(TOOLS)
        if unknown:
            print("Unknown modules: " + ", ".join(sorted(unknown)), file=sys.stderr); sys.exit(2)
        active_selected = selected & ACTIVE
        if active_selected and not args.confirm_active:
            print("Active modules selected. Add --confirm-active only if you have authorization.", file=sys.stderr)
            print("Modules: " + ", ".join(sorted(active_selected)), file=sys.stderr); sys.exit(2)
        wordlist = args.wordlist
        if not wordlist or not Path(wordlist).is_file():
            for m in ("ffuf", "gobuster", "feroxbuster"):
                if m in selected:
                    selected.remove(m)
                    print(f"[skip] {m}: provide --wordlist with an existing file")
        _, missing = check_tools(selected)          # preflight: which tools are installed on this host?
        missing = maybe_install(missing, args)      # offer to install the ones that are not
        if missing:
            print(f"Skipping tools that are still not installed: {', '.join(sorted(missing))}")
        selected -= set(missing)
        if not selected:
            print("ERROR: none of the selected tools are installed on this host.", file=sys.stderr); sys.exit(2)
        PROG = Progress(len(selected) + (3 if will_validate else 0) + 1)
        recon(args, target, out, selected, baseurl, parsed, wordlist, missing)
    else:
        PROG = Progress(4)

    findings = []
    if will_validate:
        findings, _ = validate(out, target, args.rate, max(1, args.workers), args.max_reflect)
    elif args.validate_only:
        PROG.finish()
        print("Validation requires --confirm-active.", file=sys.stderr); sys.exit(2)

    PROG.begin("building report")
    report = build_report(final, out, target, findings, will_validate, args.format, args.raw_lines)
    shots = out / "eyewitness"
    if shots.is_dir() and any(shots.iterdir()):               # keep screenshots; they cannot live inside a text report
        dest = final / "eyewitness-screenshots"
        shutil.rmtree(dest, ignore_errors=True)
        shutil.move(str(shots), str(dest))
    if out != final and not args.keep_raw:
        shutil.rmtree(out, ignore_errors=True)
    PROG.end("building report")
    PROG.finish()
    if will_validate:
        c = lambda st: sum(f.status == st for f in findings)
        print(f"Validation: confirmed={c('confirmed')} needs_review={c('needs_review')} rejected={c('rejected')}")
    else:
        print("Validation skipped.")
    print(f"Report: {report}")
    if args.keep_raw:
        print(f"Per-tool files kept in: {raw_dir}")


if __name__ == "__main__":
    main()
