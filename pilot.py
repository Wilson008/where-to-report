#!/usr/bin/env python3
"""
Pilot study for "where-to-report": do the security-contact sources of PyPI
packages agree with each other, and do they still work?

For a stratified random sample of popular PyPI packages, this script collects
security-contact information from four sources:

  1. PyPI metadata  - Project-URL labels such as "Security" / "Security Policy"
  2. SECURITY.md    - in the repository (root, .github/, docs/) or the
                      owner's organisation-wide ".github" repository
  3. GitHub private vulnerability reporting (PVR) - enabled or not
  4. security.txt   - /.well-known/security.txt on the project's homepage host

It then checks whether the sources point to the same channel, and whether the
channels look reachable. Checks are NON-INTRUSIVE: no messages are ever sent to
maintainers; e-mail addresses are only checked by DNS lookup of their domain.

Usage
-----
    pip install requests dnspython      # dnspython is optional but recommended
    export GITHUB_TOKEN=ghp_...         # a classic token with no scopes is enough
    python pilot.py --out pilot_out

Options: --n-top / --n-mid (sample sizes per stratum), --seed, --mid-max,
--packages a b c (skip sampling, check these), --top-json FILE (use a local
copy of the top-packages list).

Outputs (in --out):
    packages.csv     one row per package, all fields
    evidence.jsonl   raw evidence per package (what was found where)
    summary.md       counts per category and stratum, flagged packages
"""

import argparse
import csv
import json
import os
import random
import re
import socket
import string
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import requests

try:
    import dns.resolver  # type: ignore
    HAVE_DNS = True
except ImportError:
    HAVE_DNS = False

TOP_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
UA = "where-to-report-pilot/0.1 (+https://github.com/Wilson008/where-to-report)"
TIMEOUT = 15
THRESHOLD = 0.10  # pre-registered: share of packages with conflict or dead channel

SESSION = requests.Session()
SESSION.headers["User-Agent"] = UA


# ---------------------------------------------------------------- helpers

def normalize_label(label: str) -> str:
    """Project-URL label normalisation as defined by the PyPA spec."""
    chars = string.punctuation + string.whitespace
    return label.translate(str.maketrans("", "", chars)).lower()


SECURITY_LABELS = {"security", "securitypolicy"}  # well-known label + alias


def is_security_label(norm: str) -> bool:
    return norm in SECURITY_LABELS or "secur" in norm or "vulnerab" in norm or "advisor" in norm


def get(url, **kw):
    try:
        r = SESSION.get(url, timeout=TIMEOUT, allow_redirects=True, **kw)
        return r
    except requests.RequestException:
        return None


def gh_api(path):
    token = os.environ.get("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        r = SESSION.get("https://api.github.com" + path, headers=headers, timeout=TIMEOUT)
    except requests.RequestException:
        return None, None
    if r.status_code == 403 and r.headers.get("X-RateLimit-Remaining") == "0":
        reset = int(r.headers.get("X-RateLimit-Reset", time.time() + 60))
        wait = max(5, reset - int(time.time()) + 2)
        print(f"  GitHub rate limit hit, sleeping {wait}s", file=sys.stderr)
        time.sleep(wait)
        return gh_api(path)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, None


GH_REPO_RE = re.compile(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")


def parse_gh_repo(url):
    m = GH_REPO_RE.search(url or "")
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    repo = re.sub(r"\.git$", "", repo)
    if owner.lower() in {"sponsors", "orgs", "apps", "marketplace"}:
        return None
    return owner, repo


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https?://[^\s<>\")\]`']+")


PLATFORMS = ("hackerone.com", "bugcrowd.com", "huntr.com", "huntr.dev", "tidelift.com",
             "intigriti.com", "yeswehack.com", "openbugbounty.org")
IGNORE_HOSTS = ("docs.github.com", "help.github.com", "docs.gitlab.com", "wikipedia.org",
                "cve.mitre.org", "cve.org", "nvd.nist.gov", "owasp.org", "securitytxt.org",
                "semver.org", "first.org", "cisa.gov", "shields.io", "img.shields.io")


def classify_url(url):
    """Classify a URL found in a security source.

    Returns (kind, id):
      ("chan", "gh-pvr:owner/repo")   GitHub private vulnerability reporting form
      ("chan", "platform:host")       a reporting platform (HackerOne, Tidelift, ...)
      ("page", "host/path")           a policy page: a pointer, not a channel itself
      (None, None)                    irrelevant (generic docs, badges, ...)
    """
    url = url.rstrip(".,;:")
    u = urlparse(url)
    host = (u.hostname or "").lower()
    path = u.path.rstrip("/")
    if not host or any(host == h or host.endswith("." + h) for h in IGNORE_HOSTS):
        return None, None
    if host == "github.com":
        m = re.match(r"/([^/]+)/([^/]+)/security/advisories(/new)?$", path)
        if m:
            return "chan", f"gh-pvr:{m.group(1).lower()}/{m.group(2).lower()}"
        if re.match(r"/[^/]+/[^/]+/security(/policy)?$", path) or path.lower().endswith(("security.md", "security.rst")):
            return "page", f"{host}{path}"
        return None, None
    for plat in PLATFORMS:
        if host == plat or host.endswith("." + plat):
            return "chan", f"platform:{plat}"
    if any(k in path.lower() for k in ("secur", "vulnerab", "disclos", "report")):
        return "page", f"{host}{path}"  # keep original case: paths are case-sensitive
    return None, None


def channels_from_text(text, owner_repo=None):
    """Return (channels, pages) found in free text such as SECURITY.md."""
    chans, pages = set(), set()
    for e in EMAIL_RE.findall(text):
        e = e.lower().rstrip(".")
        if e.endswith((".png", ".jpg", ".svg", ".gif")):
            continue
        chans.add(f"email:{e}")
    for url in URL_RE.findall(text):
        kind, cid = classify_url(url)
        if kind == "chan":
            chans.add(cid)
        elif kind == "page":
            pages.add(cid)
    low = text.lower()
    if owner_repo and ("private vulnerability reporting" in low
                       or "report a vulnerability" in low
                       or "security advisor" in low):
        chans.add(f"gh-pvr:{owner_repo[0].lower()}/{owner_repo[1].lower()}")
    return chans, pages


# ---------------------------------------------------------------- sources

def fetch_pypi(name):
    r = get(f"https://pypi.org/pypi/{name}/json")
    if r is None or r.status_code != 200:
        return None
    info = r.json().get("info", {})
    urls = dict(info.get("project_urls") or {})
    if info.get("home_page"):
        urls.setdefault("Homepage", info["home_page"])
    return {"version": info.get("version"), "urls": urls,
            "author_email": info.get("author_email"),
            "maintainer_email": info.get("maintainer_email")}


def find_repo(urls):
    prefer = ["source", "sourcecode", "repository", "github", "code", "homepage"]
    by_norm = {normalize_label(k): v for k, v in urls.items()}
    for p in prefer:
        if p in by_norm and parse_gh_repo(by_norm[p]):
            return parse_gh_repo(by_norm[p])
    for v in urls.values():
        if parse_gh_repo(v):
            return parse_gh_repo(v)
    return None


def find_homepage_host(urls):
    by_norm = {normalize_label(k): v for k, v in urls.items()}
    for key in ("homepage", "home", "website", "documentation", "docs"):
        v = by_norm.get(key)
        if v:
            host = (urlparse(v).hostname or "").lower()
            if host and not any(h in host for h in
                                ("github.com", "github.io", "gitlab.com", "pypi.org",
                                 "readthedocs.io", "readthedocs.org", "python.org")):
                return host
    return None


SEC_PATHS = ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md",
             "SECURITY.rst", ".github/SECURITY.rst", "security.md"]


def fetch_security_md(owner, repo):
    for p in SEC_PATHS:
        r = get(f"https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{p}")
        if r is not None and r.status_code == 200 and r.text.strip():
            return f"{owner}/{repo}:{p}", r.text
    # organisation-wide fallback, as GitHub shows it
    for p in ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"]:
        r = get(f"https://raw.githubusercontent.com/{owner}/.github/HEAD/{p}")
        if r is not None and r.status_code == 200 and r.text.strip():
            return f"{owner}/.github:{p} (org-wide)", r.text
    return None, None


def fetch_pvr(owner, repo):
    code, data = gh_api(f"/repos/{owner}/{repo}/private-vulnerability-reporting")
    if code == 200 and isinstance(data, dict):
        return bool(data.get("enabled"))
    return None  # unknown (no token, no access, or API error)


def fetch_repo_meta(owner, repo):
    code, data = gh_api(f"/repos/{owner}/{repo}")
    if code == 200 and isinstance(data, dict):
        full = data.get("full_name", f"{owner}/{repo}")
        return {"archived": data.get("archived"), "full_name": full}
    if code == 404:
        return {"archived": None, "full_name": None, "missing": True}
    return {}


def fetch_security_txt(host):
    for path in ("/.well-known/security.txt", "/security.txt"):
        r = get(f"https://{host}{path}")
        if r is not None and r.status_code == 200 and "contact:" in r.text.lower():
            contacts, expires = [], None
            for line in r.text.splitlines():
                if line.lower().startswith("contact:"):
                    contacts.append(line.split(":", 1)[1].strip())
                elif line.lower().startswith("expires:"):
                    expires = line.split(":", 1)[1].strip()
            return {"url": r.url, "contacts": contacts, "expires": expires}
    return None


# ---------------------------------------------------------------- validity

_dns_cache = {}
_net = {}


def _resolve(domain):
    if HAVE_DNS:
        for rtype in ("MX", "A", "AAAA"):
            try:
                dns.resolver.resolve(domain, rtype, lifetime=5)
                return True
            except Exception:
                continue
        return False
    try:
        socket.getaddrinfo(domain, None)
        return True
    except OSError:
        return False


def network_sanity():
    """Make sure DNS and outbound HTTP work at all, so that failures are not
    mistaken for dead channels (e.g. behind a proxy or offline)."""
    _net["dns"] = _resolve("python.org") and _resolve("github.com")
    r = get("https://www.python.org/")
    _net["http"] = r is not None and r.status_code < 500
    if not _net["dns"]:
        print("Warning: DNS does not work here; e-mail domains will be marked unknown.", file=sys.stderr)
    if not _net["http"]:
        print("Warning: outbound HTTP does not work here; URLs will be marked unknown.", file=sys.stderr)


def domain_ok(domain):
    if domain not in _dns_cache:
        _dns_cache[domain] = _resolve(domain)
    return _dns_cache[domain]


def check(item, pvr_state):
    """Return ("dead", reason), ("unknown", reason) or (None, None)."""
    kind, _, val = item.partition(":")
    if kind == "email":
        if "noreply" in val or "no-reply" in val or val.endswith(("example.com", "example.org")):
            return "dead", "noreply/placeholder address"
        if not _net.get("dns"):
            return "unknown", "DNS not available"
        if not domain_ok(val.split("@", 1)[1]):
            return "dead", "e-mail domain does not resolve"
    elif kind == "page":
        if not _net.get("http"):
            return "unknown", "HTTP not available"
        r = get("https://" + val)
        if r is None:
            return "unknown", "URL could not be fetched (network error)"
        if r.status_code in (404, 410):
            return "dead", f"policy page returns {r.status_code}"
    elif kind == "gh-pvr":
        if pvr_state.get(val) is False:
            return "dead", "points to GitHub PVR, but PVR is disabled"
    return None, None


# ---------------------------------------------------------------- analysis

def analyse(name, stratum):
    ev = {"package": name, "stratum": stratum, "purl": f"pkg:pypi/{name.lower()}"}
    pypi = fetch_pypi(name)
    if not pypi:
        ev["error"] = "PyPI metadata not found"
        return ev
    urls = pypi["urls"]
    ev["version"] = pypi["version"]

    src = {k: set() for k in ("pypi", "security_md", "pvr", "security_txt")}    # channels
    pages = {k: set() for k in src}                                               # policy pages

    # source 1: PyPI security labels
    label_hits = {k: v for k, v in urls.items() if is_security_label(normalize_label(k))}
    ev["pypi_security_labels"] = label_hits
    ev["uses_wellknown_security_label"] = any(normalize_label(k) in SECURITY_LABELS for k in label_hits)
    for v in label_hits.values():
        if v.lower().startswith("mailto:"):
            src["pypi"].add("email:" + v[7:].lower())
            continue
        kind, cid = classify_url(v)
        if kind == "chan":
            src["pypi"].add(cid)
        elif v:
            u = urlparse(v)
            pages["pypi"].add(f"{(u.hostname or '').lower()}{u.path.rstrip('/')}")

    repo = find_repo(urls)
    ev["repo"] = f"{repo[0]}/{repo[1]}" if repo else None
    pvr_state = {}

    if repo:
        meta = fetch_repo_meta(*repo)
        ev["repo_archived"] = meta.get("archived")
        ev["repo_missing"] = meta.get("missing", False)
        if meta.get("full_name") and meta["full_name"].lower() != f"{repo[0]}/{repo[1]}".lower():
            ev["repo_redirect"] = meta["full_name"]
            repo = tuple(meta["full_name"].split("/", 1))

        # source 2: SECURITY.md
        where, text = fetch_security_md(*repo)
        ev["security_md_location"] = where
        if text:
            chans, pgs = channels_from_text(text, repo)
            src["security_md"], pages["security_md"] = chans, pgs
            ev["security_md_has_no_channel"] = not chans

        # source 3: PVR
        pvr = fetch_pvr(*repo)
        ev["pvr_enabled"] = pvr
        key = f"{repo[0].lower()}/{repo[1].lower()}"
        pvr_state[key] = pvr
        if pvr:
            src["pvr"].add(f"gh-pvr:{key}")

    # source 4: security.txt
    host = find_homepage_host(urls)
    ev["homepage_host"] = host
    if host:
        st = fetch_security_txt(host)
        ev["security_txt"] = st
        if st:
            for c in st["contacts"]:
                if c.lower().startswith("mailto:"):
                    src["security_txt"].add("email:" + c[7:].lower())
                else:
                    kind, cid = classify_url(c)
                    if kind == "chan":
                        src["security_txt"].add(cid)
                    elif kind == "page":
                        pages["security_txt"].add(cid)

    # validity of channels and policy pages
    dead, unknown = {}, {}
    items = set().union(*src.values()) | {"page:" + p for p in set().union(*pages.values())}
    for it in sorted(items):
        status, reason = check(it, pvr_state)
        if status == "dead":
            dead[it] = reason
        elif status == "unknown":
            unknown[it] = reason
    ev["dead"] = dead
    ev["unchecked"] = unknown

    # consistency: compare sources that name at least one concrete channel
    nonempty = {k: v for k, v in src.items() if v}
    ev["channels_by_source"] = {k: sorted(v) for k, v in nonempty.items()}
    ev["pages_by_source"] = {k: sorted(v) for k, v in pages.items() if v}
    ev["sources_with_channel"] = sorted(nonempty)
    keys = list(nonempty)
    disjoint, overlap = [], []
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            (overlap if nonempty[keys[i]] & nonempty[keys[j]] else disjoint).append(f"{keys[i]}~{keys[j]}")
    ev["disjoint_pairs"] = disjoint

    # a disjoint pair that is only "SECURITY.md vs enabled PVR" means: PVR is on but
    # the policy does not mention it. Both channels work; this is not a contradiction.
    ev["pvr_undocumented"] = bool(src["pvr"]) and bool(src["security_md"]) and not (src["pvr"] & src["security_md"])
    ev["pvr_invisible"] = bool(src["pvr"]) and not ev.get("security_md_location") and not label_hits
    real_disjoint = [d for d in disjoint if d not in ("security_md~pvr", "pvr~security_md")]

    # classification (precedence: dead > conflict > partial > consistent > single > pointer-only > none)
    if dead:
        cls = "dead"
    elif len(nonempty) >= 2 and real_disjoint and not overlap:
        cls = "conflict"
    elif len(nonempty) >= 2 and real_disjoint:
        cls = "partial"
    elif len(nonempty) >= 2:
        cls = "consistent"
    elif len(nonempty) == 1:
        cls = "single"
    elif any(pages.values()):
        cls = "pointer-only"
    else:
        cls = "none"
    ev["class"] = cls
    return ev


# ---------------------------------------------------------------- sampling

def load_top(path):
    if path:
        data = json.loads(Path(path).read_text())
    else:
        r = get(TOP_URL)
        if r is None or r.status_code != 200:
            sys.exit(f"Could not download {TOP_URL}; download it manually and pass --top-json FILE")
        data = r.json()
    rows = data.get("rows", data)
    return [row["project"] for row in rows], data.get("last_update")


def sample(names, n_top, n_mid, mid_max, seed):
    rng = random.Random(seed)
    top = rng.sample(names[:100], n_top)
    mid = rng.sample(names[100:mid_max], n_mid)
    return [(n, "top100") for n in top] + [(n, f"101-{mid_max}") for n in mid]


# ---------------------------------------------------------------- report

def write_outputs(results, out, meta):
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "evidence.jsonl", "w") as f:
        for ev in results:
            f.write(json.dumps(ev, default=list) + "\n")

    fields = ["package", "stratum", "purl", "repo", "class", "sources_with_channel",
              "uses_wellknown_security_label", "security_md_location", "pvr_enabled",
              "homepage_host", "pvr_undocumented", "pvr_invisible", "disjoint_pairs", "dead", "unchecked", "channels_by_source",
              "pages_by_source", "error"]
    with open(out / "packages.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for ev in results:
            row = {k: ev.get(k) for k in fields}
            for k in ("sources_with_channel", "disjoint_pairs", "dead", "unchecked",
                      "channels_by_source", "pages_by_source"):
                row[k] = json.dumps(row[k]) if row[k] else ""
            w.writerow(row)

    classes = ["none", "pointer-only", "single", "consistent", "partial", "conflict", "dead"]
    strata = sorted({ev["stratum"] for ev in results})
    ok = [ev for ev in results if "error" not in ev]
    lines = ["# where-to-report pilot: summary", ""]
    lines += [f"- Run date: {time.strftime('%Y-%m-%d %H:%M')}",
              f"- Top-packages list: {meta.get('last_update')}",
              f"- Seed: {meta['seed']}; packages analysed: {len(ok)} of {len(results)}",
              f"- GitHub token used: {bool(os.environ.get('GITHUB_TOKEN'))}; dnspython: {HAVE_DNS}; "
              f"DNS ok: {_net.get('dns')}; HTTP ok: {_net.get('http')}",
              f"- Items that could not be checked (network): "
              f"{sum(len(ev.get('unchecked') or {}) for ev in ok)}", ""]
    lines += ["## Classes", "",
              "| class | " + " | ".join(strata) + " | total |",
              "|---|" + "---|" * (len(strata) + 1)]
    for c in classes:
        cnt = [sum(1 for ev in ok if ev["class"] == c and ev["stratum"] == s) for s in strata]
        lines.append(f"| {c} | " + " | ".join(map(str, cnt)) + f" | {sum(cnt)} |")
    flagged = [ev for ev in ok if ev["class"] in ("conflict", "dead", "partial")]
    share = sum(1 for ev in ok if ev["class"] in ("conflict", "dead")) / max(1, len(ok))
    n_unknown_pvr = sum(1 for ev in ok if ev.get("repo") and ev.get("pvr_enabled") is None)
    n_unchecked = sum(len(ev.get("unchecked") or {}) for ev in ok)
    caveat = []
    if n_unknown_pvr or n_unchecked or not (_net.get("dns") and _net.get("http")):
        caveat = ["", f"> **Results incomplete**: PVR status unknown for {n_unknown_pvr} packages, "
                      f"{n_unchecked} items not checked because of network limits. "
                      "Re-run with a GitHub token on a machine with normal internet access "
                      "before using the numbers below."]
    lines += caveat
    lines += ["", "## Pre-registered check", "",
              f"Share of packages with a conflict or a dead channel: **{share:.0%}** "
              f"(threshold {THRESHOLD:.0%}). "
              + ("Premise supported." if share >= THRESHOLD else
                 "Below threshold: rethink the focus (coverage / standard adoption instead of conflicts)."),
              "", "## Other indicators", "",
              f"- Uses well-known `security` label: {sum(1 for ev in ok if ev.get('uses_wellknown_security_label'))}",
              f"- Has SECURITY.md: {sum(1 for ev in ok if ev.get('security_md_location'))}",
              f"- SECURITY.md without any recognisable channel: {sum(1 for ev in ok if ev.get('security_md_has_no_channel'))}",
              f"- PVR enabled: {sum(1 for ev in ok if ev.get('pvr_enabled') is True)}; "
              f"unknown: {sum(1 for ev in ok if ev.get('repo') and ev.get('pvr_enabled') is None)}",
              f"- security.txt found: {sum(1 for ev in ok if ev.get('security_txt'))}",
              f"- PVR enabled but not mentioned in SECURITY.md (undocumented): {sum(1 for ev in ok if ev.get('pvr_undocumented'))}",
              f"- PVR enabled but no SECURITY.md and no PyPI label (invisible outside GitHub): {sum(1 for ev in ok if ev.get('pvr_invisible'))}",
              f"- SECURITY.md inherited from org-wide .github repo: {sum(1 for ev in ok if 'org-wide' in (ev.get('security_md_location') or ''))}",
              f"- No GitHub repo found: {sum(1 for ev in ok if not ev.get('repo'))}",
              f"- No direct channel at all (none + pointer-only): {sum(1 for ev in ok if ev['class'] in ('none', 'pointer-only'))}",
              "", "## Flagged for manual review", ""]
    for ev in flagged:
        lines.append(f"- **{ev['package']}** ({ev['class']}): "
                     f"{json.dumps(ev.get('channels_by_source'))} "
                     f"{('dead: ' + json.dumps(ev['dead'])) if ev.get('dead') else ''}")
    errs = [ev for ev in results if "error" in ev]
    if errs:
        lines += ["", "## Errors", ""] + [f"- {ev['package']}: {ev['error']}" for ev in errs]
    lines += ["", "Note: automatic extraction is heuristic. Check every flagged package by hand "
              "before quoting numbers."]
    (out / "summary.md").write_text("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="pilot_out")
    ap.add_argument("--n-top", type=int, default=25)
    ap.add_argument("--n-mid", type=int, default=25)
    ap.add_argument("--mid-max", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--top-json")
    ap.add_argument("--packages", nargs="*")
    ap.add_argument("--workers", type=int, default=8, help="parallel workers (default 8)")
    args = ap.parse_args()

    if not os.environ.get("GITHUB_TOKEN"):
        print("Warning: GITHUB_TOKEN not set; PVR status will be 'unknown' and rate limits are low.",
              file=sys.stderr)

    network_sanity()
    meta = {"seed": args.seed}
    if args.packages:
        todo = [(p, "manual") for p in args.packages]
    else:
        names, meta["last_update"] = load_top(args.top_json)
        todo = sample(names, args.n_top, args.n_mid, args.mid_max, args.seed)

    from concurrent.futures import ThreadPoolExecutor, as_completed

    def run(item):
        name, stratum = item
        try:
            return analyse(name, stratum)
        except Exception as e:  # keep going; record the failure
            return {"package": name, "stratum": stratum, "error": repr(e)}

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(run, it): it for it in todo}
        for i, f in enumerate(as_completed(futs), 1):
            results.append(f.result())
            print(f"[{i}/{len(todo)}] {futs[f][0]}", file=sys.stderr)
    order = {n: i for i, (n, _) in enumerate(todo)}
    results.sort(key=lambda ev: order.get(ev["package"], 0))
    write_outputs(results, Path(args.out), meta)
    print(f"Done. See {args.out}/summary.md", file=sys.stderr)


if __name__ == "__main__":
    main()
