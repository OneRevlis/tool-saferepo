"""Helper for saferepo; runs inside the GuardDog container, never on the host.

  plan      read every manifest/lockfile in /scan, write GuardDog inputs to /out
  retry     write inputs for the packages GuardDog did not manage to scan
  report    summarise results; exit 2 if anything was left unscanned
  trivy     summarise /out/trivy.json

The repo is hostile: files are only parsed, never executed, and symlinks are not followed.
"""
import ast, configparser, glob, json, os, re, sys
from urllib.parse import unquote

import requests, tomli, yaml
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version

ROOT, OUT, CHUNK = "/scan", "/out", 40
CRATES = "registry+https://github.com/rust-lang/crates.io-index"
NPM_URL = re.compile(r"https?://registry\.(?:npmjs\.org|yarnpkg\.com)/((?:@[^/]+/)?[^/@]+)/-/[^/]+?\.tgz")
NAME = re.compile(r"(@[\w.~-]+/)?[\w.~/-]+")
FILES = {"npm": "package.json", "pypi": "requirements.txt", "go": "go.mod",
         "rubygems": "Gemfile.lock", "crates": "Cargo.lock"}
NO_SCANNER = {"composer.json": "PHP", "pom.xml": "Java", "build.gradle": "Java", "build.gradle.kts": "Java",
              "Package.swift": "Swift", "pubspec.yaml": "Dart", "mix.exs": "Elixir",
              "environment.yml": "Conda", "environment.yaml": "Conda"}

want = set()               # (ecosystem, name, version or range, exact?)
problems, notes = [], []   # problems fail triage; notes are only shown


def clean(s): return "".join(c if c.isprintable() else "?" for c in str(s))[:300]
def problem(src, msg): problems.append(clean(f"{src}: {msg}"))
def note(src, msg): notes.append(clean(f"{src}: {msg}"))


def add(eco, name, ver, src, exact=True):
    name, ver = str(name), str(ver)
    if not NAME.fullmatch(name) or not ver or re.search(r"[\x00-\x1f\"\\]", ver) or (exact and " " in ver):
        return problem(src, f"unreadable dependency {name!r} {ver!r}")
    want.add((eco, name, ver, exact))


# --- npm

def npm_locked(name, ver, url, src):
    """The URL is what gets installed, so scan what it names, not what the entry claims."""
    if url and not url.startswith("file:"):
        m = NPM_URL.match(url)
        if not m:
            return problem(src, f"{name} comes from {url}, not the npm registry")
        real = unquote(m[1])
        if real != name:
            problem(src, f"entry {name} really downloads {real}")
        elif not url.split("?")[0].split("#")[0].endswith(f"-{ver}.tgz"):
            problem(src, f"{name} {ver} downloads a different version: {url}")
        name = real
    elif url:
        return problem(src, f"{name} is a local archive: {url}")
    add("npm", name, ver, src)


def package_json(t, src, names):
    d = json.loads(t)
    if not isinstance(d, dict): return
    hooks = [k for k in ("preinstall", "install", "postinstall", "prepare") if k in (d.get("scripts") or {})]
    for k in hooks: note(src, f"runs on install: {k}: {d['scripts'][k]}")
    deps = [(n, str(s).strip()) for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
            for n, s in (d.get(k) or {}).items()]
    locks = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
    if deps and not has_above(src, locks, names): note(src, "no lockfile, so only direct dependencies are scanned")
    for n, s in deps:
        m = re.fullmatch(r"npm:((?:@[^/]+/)?[^@]+)(?:@(.+))?", s)
        if m: n, s = m[1], m[2] or "*"
        if s.startswith(("workspace:", "link:", "portal:")) or (s.startswith("file:") and not re.search(r"\.t(ar\.)?gz$", s)):
            continue
        if s.startswith("catalog:"):
            if not has_above(src, locks, names): problem(src, f"{n}: catalog version without a lockfile")
            continue
        if s in ("", "latest", "x"): s = "*"
        if ":" in s or "/" in s or re.fullmatch(r"(?![vx]\d|x\b)[A-Za-z][\w.-]*", s):
            problem(src, f"{n} is {s!r}, not a registry version")
        else:
            add("npm", n, s, src, exact=False)


def package_lock(t, src, names):
    d = json.loads(t)
    if "packages" in d:
        for k, p in d["packages"].items():
            if "node_modules/" not in k or p.get("link"): continue
            npm_locked(p.get("name") or k.rsplit("node_modules/", 1)[1], p.get("version"), p.get("resolved"), src)
        return
    todo = [d.get("dependencies") or {}]
    while todo:
        for n, p in todo.pop().items():
            v = str(p.get("version"))
            m = re.fullmatch(r"npm:(.+)@([^@]+)", v)
            if m: n, v = m[1], m[2]
            if ":" in v: problem(src, f"{n} is {v}, not a registry version")
            else: npm_locked(n, v, p.get("resolved"), src)
            if p.get("dependencies"): todo.append(p["dependencies"])


def yarn_lock(t, src, names):
    if "__metadata:" in t:
        for k, p in yaml.safe_load(t).items():
            if k == "__metadata": continue
            r = str(p.get("resolution"))
            m = re.fullmatch(r"(.+?)@npm:([^:]+)", r)
            if m: add("npm", m[1], m[2], src)
            elif not re.search(r"@(workspace|patch|link|portal):", r): problem(src, f"{r} is not from the npm registry")
        return
    for b in re.split(r"\n(?=\S)", t):
        v, u = re.search(r'^  version "(.+?)"', b, re.M), re.search(r'^  resolved "(.+?)"', b, re.M)
        if not v: continue
        head = b.split("\n")[0].split(",")[0].strip(' ":')
        m = re.match(r"(?:.+?@npm:)?((?:@[^/]+/)?[^@]+)", head)
        npm_locked(m[1], v[1], u and u[1], src)


def pnpm_lock(t, src, names):
    for k, p in ((yaml.safe_load(t) or {}).get("packages") or {}).items():
        res = (p or {}).get("resolution") or {}
        m = re.match(r"/?((?:@[^/]+/)?[^@/(]+)[@/](\d[^(_]*)", k)
        if res.get("type") == "directory": continue
        if not m or res.get("type") == "git" or "repo" in res: problem(src, f"{k} is not from the npm registry")
        else: npm_locked(m[1], m[2], res.get("tarball"), src)


def bun_lock(t, src, names):
    for k, p in (json.loads(re.sub(r",(\s*[}\]])", r"\1", t)).get("packages") or {}).items():
        m = re.fullmatch(r"((?:@[^/]+/)?[^@]+)@(\d.*)", p[0])
        if m: npm_locked(m[1], m[2], p[1] if len(p) > 1 and isinstance(p[1], str) else None, src)
        elif "@workspace:" not in p[0]: problem(src, f"{p[0]} is not from the npm registry")


# --- Python

def py_req(line, src):
    try: r = Requirement(line)
    except Exception: return problem(src, f"unreadable requirement {line!r}")
    if r.url: return problem(src, f"{r.name} comes from {r.url}, not PyPI")
    add("pypi", r.name, r.specifier or "*", src, exact=False)


def requirements_txt(t, src, names):
    for line in re.sub(r"\\\r?\n", " ", t).splitlines():
        line = re.split(r"(?:^|\s)#", line)[0]
        line = re.split(r"\s--(?:hash|config-settings|global-option)", line)[0].strip()
        if re.match(r"(-i|--index-url|--extra-index-url|-f|--find-links)\b", line):
            if not re.search(r"https://pypi\.org/simple/?$", line): problem(src, f"uses another package index: {line}")
        elif re.match(r"(-r|-c|--requirement|--constraint)\b", line):
            f = os.path.normpath(os.path.join(os.path.dirname(src), re.split(r"[\s=]+", line, maxsplit=1)[-1].removeprefix("-r")))
            if f not in names: problem(src, f"includes a missing file: {f}")
            elif not handler(f): read(f, requirements_txt, names)
        elif re.match(r"(-e|--editable)\b", line) or line.startswith("."):
            if "://" in line: problem(src, f"not from PyPI: {line}")
        elif line and not line.startswith("-"):
            if re.match(r"(git|hg|svn|bzr)\+|https?:", line): problem(src, f"not from PyPI: {line}")
            else: py_req(line, src)


def py_lock(t, src, names):
    d = tomli.loads(t)
    for p in d.get("package") or d.get("packages") or []:
        s = p.get("source") or {}
        if any(k in s for k in ("editable", "virtual", "directory")) or s.get("type") == "directory" or "directory" in p: continue
        reg = s.get("registry") or p.get("index")
        if any(k in s for k in ("git", "url", "path")) or s.get("type") in ("git", "url", "file", "legacy") \
                or any(k in p for k in ("git", "url", "path", "vcs", "archive")) or (reg and "pypi.org" not in reg):
            problem(src, f"{p.get('name')} is not from PyPI")
        elif "version" in p: add("pypi", p["name"], p["version"], src)


def pipfile_lock(t, src, names):
    d = json.loads(t)
    for n, p in [*d.get("default", {}).items(), *d.get("develop", {}).items()]:
        if str(p.get("version", "")).startswith("=="): add("pypi", n, p["version"].lstrip("="), src)
        elif not p.get("editable"): problem(src, f"{n} is not from PyPI")


def poetry_spec(s):
    m = re.fullmatch(r"([\^~])\s*(\d+(?:\.\d+)*)(.*)", s)
    if not m: return "" if s == "*" else s if re.match(r"[<>=!~]", s) else "==" + s
    n = [int(x) for x in m[2].split(".")]
    i = min(1, len(n) - 1) if m[1] == "~" else next((i for i, x in enumerate(n) if x), len(n) - 1)
    return f">={m[2]}{m[3]},<" + ".".join(map(str, n[:i] + [n[i] + 1]))


def pyproject(t, src, names):
    d = tomli.loads(t)
    p, tool = d.get("project") or {}, (d.get("tool") or {}).get("poetry") or {}
    reqs = [*(d.get("build-system") or {}).get("requires", []), *p.get("dependencies", [])]
    for g in [*(p.get("optional-dependencies") or {}).values(), *(d.get("dependency-groups") or {}).values()]:
        reqs += [r for r in g if isinstance(r, str)]
    local = {n.lower() for n, s in (((d.get("tool") or {}).get("uv") or {}).get("sources") or {}).items()
             if isinstance(s, dict) and ("workspace" in s or "path" in s)}
    for r in reqs:
        if re.split(r"[^\w.-]", r)[0].lower() not in local: py_req(r, src)
    for g in [tool.get("dependencies"), tool.get("dev-dependencies"),
              *[g.get("dependencies") for g in (tool.get("group") or {}).values()]]:
        for n, s in (g or {}).items():
            for s in s if isinstance(s, list) else [s]:
                if n == "python" or (isinstance(s, dict) and "path" in s): continue
                if isinstance(s, dict) and "version" not in s: problem(src, f"{n} is not from PyPI")
                else: py_req(n + poetry_spec(s["version"] if isinstance(s, dict) else s), src)


def setup_cfg(t, src, names):
    c = configparser.RawConfigParser(); c.read_string(t)
    vals = [c.get("options", k, fallback="") for k in ("install_requires", "setup_requires", "tests_require")]
    if c.has_section("options.extras_require"): vals += [v for _, v in c.items("options.extras_require")]
    for line in "\n".join(vals).splitlines():
        if line.strip() and not line.strip().startswith(("file:", "#")): py_req(line.strip(), src)


def setup_py(t, src, names):
    for n in ast.walk(ast.parse(t)):
        if isinstance(n, ast.keyword) and n.arg in ("install_requires", "setup_requires", "tests_require", "extras_require"):
            try: v = ast.literal_eval(n.value)
            except ValueError:
                problem(src, f"{n.arg} is computed by code, so it can't be read safely"); continue
            v = [v] if isinstance(v, str) else [r for g in v.values() for r in ([g] if isinstance(g, str) else g)] if isinstance(v, dict) else v
            for r in v: py_req(r, src)


# --- Go, Rust, Ruby

def go_mod(t, src, names):
    block = None
    for line in t.splitlines():
        p = line.split("//")[0].replace('"', "").split()
        if not p: continue
        if p[0] == ")": block = None; continue
        if len(p) > 1 and p[1] == "(": block = p[0]; continue
        verb, p = (block, p) if block else (p[0], p[1:])
        if verb == "require" and len(p) >= 2: add("go", p[0], p[1], src)
        if verb == "replace" and "=>" in p:
            to = p[p.index("=>") + 1:]
            if len(to) == 2: add("go", *to, src)


def cargo_lock(t, src, names):
    for p in tomli.loads(t).get("package", []):
        if p.get("source") == CRATES: add("crates", p["name"], p["version"], src)
        elif p.get("source"): problem(src, f"{p['name']} comes from {p['source']}, not crates.io")


def cargo_toml(t, src, names):
    if not has_above(src, {"Cargo.lock"}, names): problem(src, "no Cargo.lock, so its dependencies can't be scanned")


def gemfile(t, src, names):
    if not has_above(src, {"Gemfile.lock"}, names): problem(src, "no Gemfile.lock, so its dependencies can't be scanned")


def gemfile_lock(t, src, names):
    sec = None
    for line in t.splitlines():
        if line and not line[0].isspace(): sec = line.strip()
        m = re.fullmatch(r"  remote: (.+)", line)
        if m and (sec == "GIT" or (sec == "GEM" and m[1].rstrip("/") != "https://rubygems.org")):
            problem(src, f"uses gems from {m[1]}")
        m = re.fullmatch(r"    (\S+) \(([^)]+)\)", line)
        if m and sec == "GEM":
            add("rubygems", m[1], re.sub(r"-(x86|x64|arm|aarch|java|universal|mingw|mswin).*", "", m[2]), src)


# --- plan

HANDLERS = {"package.json": package_json, "package-lock.json": package_lock, "npm-shrinkwrap.json": package_lock,
            "yarn.lock": yarn_lock, "pnpm-lock.yaml": pnpm_lock, "bun.lock": bun_lock, "uv.lock": py_lock,
            "poetry.lock": py_lock, "pdm.lock": py_lock, "pylock.toml": py_lock, "Pipfile.lock": pipfile_lock,
            "pyproject.toml": pyproject, "setup.cfg": setup_cfg, "setup.py": setup_py, "go.mod": go_mod,
            "Cargo.lock": cargo_lock, "Cargo.toml": cargo_toml, "Gemfile": gemfile, "Gemfile.lock": gemfile_lock}


def handler(rel):
    d, f = os.path.split(rel)
    if f in HANDLERS: return HANDLERS[f]
    if re.search(r"requirements.*\.(txt|in)$|^constraints.*\.txt$", f) or \
            (os.path.basename(d) == "requirements" and f.endswith((".txt", ".in"))): return requirements_txt


def has_above(rel, files, names):
    d = os.path.dirname(rel)
    while True:
        if any(os.path.join(d, f) in names for f in files): return True
        if not d: return False
        d = os.path.dirname(d)


def read(rel, fn, names):
    p = os.path.join(ROOT, rel)
    if os.path.islink(p): return problem(rel, "is a symlink, not read")
    try:
        with open(p, encoding="utf-8-sig") as f: fn(f.read(), rel, names)
    except Exception as e: problem(rel, f"could not be read ({type(e).__name__}: {e})")


def resolve_pypi():
    """GuardDog can't read ranges like '>=1,<2', so pick the version pip would."""
    for e in [e for e in want if e[0] == "pypi" and not e[3]]:
        want.discard(e); spec = SpecifierSet("" if e[2] == "*" else e[2])
        pin = re.fullmatch(r"==([^*,]+)", e[2])
        if pin: want.add(("pypi", e[1], pin[1], True)); continue
        try:
            r = requests.get(f"https://pypi.org/pypi/{e[1]}/json", timeout=30); r.raise_for_status()
            vs = []
            for v, fs in r.json()["releases"].items():
                try: Version(v)
                except ValueError: continue
                if fs and not all(f["yanked"] for f in fs): vs.append(v)
            want.add(("pypi", e[1], max(spec.filter(vs), key=Version), True))
        except Exception as x: problem(e[1], f"no PyPI version found for {e[2]!r} ({type(x).__name__})")


def write_chunks(items, tag):
    for eco in FILES:
        deps = sorted(i for i in items if i[0] == eco)
        for c in range(0, len(deps), CHUNK):
            part = deps[c:c + CHUNK]; d = f"{OUT}/{tag}-{c // CHUNK:03d}.{eco}"; os.makedirs(d)
            text = {"npm": lambda: json.dumps({"dependencies": {f"p{i}": f"npm:{n}@{v}" for i, (_, n, v, _) in enumerate(part)}}),
                    "pypi": lambda: "".join(f"{n}=={v}\n" for _, n, v, _ in part),
                    "go": lambda: "module x\n" + "".join(f"require {n} {v}\n" for _, n, v, _ in part),
                    "rubygems": lambda: "GEM\n  specs:\n" + "".join(f"    {n} ({v})\n" for _, n, v, _ in part),
                    "crates": lambda: "".join(f'[[package]]\nname = "{n}"\nversion = "{v}"\nsource = "{CRATES}"\n' for _, n, v, _ in part)}
            with open(f"{d}/{FILES[eco]}", "w") as f: f.write(text[eco]())


def plan():
    names = set()
    for d, dirs, files in os.walk(ROOT):
        rel = os.path.relpath(d, ROOT)
        if "node_modules" in dirs:
            problem(os.path.normpath(os.path.join(rel, "node_modules")), "installed packages in the repo aren't scanned; delete the folder and re-run")
        dirs[:] = [x for x in dirs if x not in ("node_modules", ".git")]
        names |= {os.path.normpath(os.path.join(rel, f)) for f in files}
    for n in sorted(names):
        f = os.path.basename(n)
        if handler(n): read(n, handler(n), names)
        elif f == "bun.lockb": problem(n, "binary lockfile, can't be read")
        elif f == "Pipfile" and not has_above(n, {"Pipfile.lock"}, names): problem(n, "no Pipfile.lock, so its dependencies can't be scanned")
        lang = NO_SCANNER.get(f) or (".NET" if f.endswith((".csproj", ".fsproj")) else None)
        if lang: note(n, f"{lang} dependencies have no malware scanner")
    resolve_pypi()
    json.dump({"want": sorted(want), "problems": problems, "notes": notes}, open(f"{OUT}/plan.json", "w"))
    write_chunks(want, "a")
    print(f"  {len(want)} packages to scan" + "".join(f", {n} {e}" for e in FILES if (n := sum(w[0] == e for w in want))))


# --- results

def norm(eco, name, ver):
    if eco == "pypi":
        try: ver = str(Version(ver))
        except ValueError: pass
        return re.sub(r"[-_.]+", "-", name).lower(), ver
    return name, ver.split("+")[0] if eco == "npm" else ver


def results():
    p = json.load(open(f"{OUT}/plan.json")); done, why = {}, {}
    for f in sorted(glob.glob(f"{OUT}/*.json")):
        m = re.search(r"/[ab]-\d+\.(\w+)\.json$", f)
        if not m: continue
        try: rows = json.load(open(f))
        except ValueError: continue
        for r in rows:
            k = (m[1], *norm(m[1], r["dependency"], str(r["version"]))); res = r["result"]
            # metadata rules fail harmlessly; a package without a score or with failed source rules was not examined
            bad = [e for e in res["errors"] if e == "download-package" or re.match(r"(rules-all|threat|capability)", e)]
            if bad or not res.get("risk_score"): why[k] = "; ".join(str(res["errors"][e]) for e in bad) or "no result"
            else: done[k] = res
    names = {k[:2] for k in done}
    missing = [w for w in p["want"] if ((w[0], *norm(*w[:3])) not in done if w[3] else (w[0], norm(*w[:3])[0]) not in names)]
    return p, done, why, missing


def report():
    p, done, why, missing = results(); flagged = []
    for (eco, n, v), r in done.items():
        if r.get("risks"): flagged.append((r["risk_score"]["score"], eco, n, v, sorted({x.get("name") or x.get("threat_rule") or "?" for x in r["risks"] if isinstance(x, dict)})))
    print(f"  {len(done)} scanned: {len(done) - len(flagged)} clean, {len(flagged)} flagged")
    for s, eco, n, v, why_ in sorted(flagged, key=lambda f: -f[0]):
        print(clean(f"    {s:>4}/10  {eco} {n} {v}  ({', '.join(why_)})"))
    with open(f"{OUT}/flagged.txt", "w") as f: f.write("\n".join(sorted({clean(f"{x[1]} {x[2]}") for x in flagged})))
    for n in p["notes"]: print("  note:", n)
    bad = p["problems"] + [clean(f"{w[0]} {w[1]} {w[2]}: not scanned ({why.get((w[0], *norm(*w[:3])), 'not found in the registry, or GuardDog failed')})") for w in missing]
    if bad:
        print(f"  ⚠️  NOT fully scanned, {len(bad)} problem(s):")
        for b in bad: print("    " + b)
        sys.exit(2)


def trivy():
    rows = json.load(open(f"{OUT}/trivy.json")).get("Results") or []
    for r in rows:
        v = r.get("Vulnerabilities") or []
        if v:
            crit = sum(x["Severity"] == "CRITICAL" for x in v)
            print(clean(f"  {r['Target']}: {crit} critical, {len(v) - crit} high, in " + ", ".join(sorted({x["PkgName"] for x in v}))))
        for s in r.get("Secrets") or []: print(clean(f"  SECRET {r['Target']}:{s['StartLine']} {s['Title']}"))
    if not any(r.get("Vulnerabilities") or r.get("Secrets") for r in rows): print("  none")


if __name__ == "__main__":
    {"plan": plan, "report": report, "trivy": trivy, "retry": lambda: write_chunks([tuple(w) for w in results()[3]], "b")}[sys.argv[1]]()
