#!/usr/bin/env python3
"""skill-guard gate: the zero-token front door. Scripts decide what they can; the LLM only reads what is left.
Usage:
  gate.py check <dir> [--source=<url|owner/repo>] [--osv] [--json]   scripted verdict + review packet
  gate.py approve <dir> --name=<name> [--source=<url@sha>]             pin the exact bytes (only after a human yes)
  gate.py verify <dir> [--name=<name>]                                 drift check against pins (0 tokens)
  gate.py sweep <skills-root>                                          verify every skill folder under a root
  gate.py salvage <src> --keep=<relpath>[,<relpath>...] --out=<new dir>  repair path: copy only the wanted files, re-check
Verdicts: AUTO-REJECT (script is certain) | AUTO-CLEAN (nothing to read) | REVIEW (LLM reads only the packet).
Exit: 0 clean/verified, 1 review needed or drift, 2 reject, 64 bad usage. Stdlib only. Never runs the target's code.
--osv sends dependency names+versions (never user data) to api.osv.dev; skipped silently when offline.
"""
import hashlib, json, os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.join(HERE, "..")
PINS = os.environ.get("SKILLGUARD_PINS", os.path.expanduser("~/.javali/skill-guard-approvals.json"))  # per machine, never in the repo
CONTEXT = 3          # lines of context around a flagged line in the review packet
PACKET_MAX = 60      # max flagged spots shown; the rest are counted, not printed
SKIP_DIRS = {".git", "node_modules", "__pycache__"}


def tree_hash(root):
    """sha256 over sorted (relative path, file sha256). Symlinks hash their target string, never followed."""
    h, files = hashlib.sha256(), {}
    for d, dirs, fs in os.walk(root, followlinks=False):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(fs):
            p = os.path.join(d, f); rel = os.path.relpath(p, root)
            if os.path.islink(p):
                fh = hashlib.sha256(("link:" + os.readlink(p)).encode()).hexdigest()
            else:
                with open(p, "rb") as fp: fh = hashlib.sha256(fp.read()).hexdigest()
            files[rel] = fh; h.update(f"{rel}\0{fh}\n".encode())
    return h.hexdigest(), files


def load_pins():
    try:
        with open(PINS, encoding="utf-8") as f: return json.load(f)
    except (OSError, ValueError): return {}


def run_scan(root):
    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "scan.py"), root, "--json"],
                       capture_output=True, text=True)
    if r.returncode not in (0, 1, 2): raise SystemExit(f"scan.py failed: {r.stderr[:300]}")
    return json.loads(r.stdout)


def blocked_source(src):
    if not src: return None
    try:
        with open(os.path.join(BASE, "sources.json"), encoding="utf-8") as f: sj = json.load(f)
    except (OSError, ValueError): return None
    s = src.lower()
    for row in sj.get("blocklist", []):
        if row["value"] in s: return row
    return None


def allowed_domains():
    try:
        with open(os.path.join(BASE, "sources.json"), encoding="utf-8") as f: sj = json.load(f)
    except (OSError, ValueError): return set()
    return {r["value"] for r in sj.get("allowlist", []) if "/" not in r["value"]}


def osv_check(root):
    """Pinned deps from requirements.txt / package.json -> osv.dev batch query. Returns list of 'pkg@ver: ids'."""
    import urllib.request
    q = []
    for d, dirs, fs in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for f in fs:
            p = os.path.join(d, f)
            try: txt = open(p, encoding="utf-8").read()
            except (OSError, UnicodeDecodeError): continue
            if f == "requirements.txt":
                for m in re.finditer(r"^([A-Za-z0-9_.-]+)==([\w.]+)", txt, re.M):
                    q.append({"package": {"name": m[1], "ecosystem": "PyPI"}, "version": m[2]})
            elif f == "package.json":
                try: dep = {**json.loads(txt).get("dependencies", {}), **json.loads(txt).get("devDependencies", {})}
                except ValueError: continue
                for n, v in dep.items():
                    if re.fullmatch(r"\d+\.\d+\.\d+", v): q.append({"package": {"name": n, "ecosystem": "npm"}, "version": v})
    if not q: return []
    try:
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch", json.dumps({"queries": q}).encode(),
                                     {"Content-Type": "application/json"})
        res = json.load(urllib.request.urlopen(req, timeout=15))["results"]
    except Exception:
        return None  # offline: skipped, say so
    return [f"{x['package']['name']}@{x['version']}: " + ",".join(v["id"] for v in r["vulns"][:3])
            for x, r in zip(q, res) if r.get("vulns")]


def packet(root, findings):
    """Only the flagged spots (HIGH/MEDIUM), with a few lines of context. This is all the LLM needs to read."""
    spots = {}
    for f in findings:
        if f["severity"] in ("HIGH", "MEDIUM", "CRITICAL"):
            spots.setdefault((f["file"], f["line"]), []).append(f"{f['severity'][0]} {f['category']}:{f['issue']}")
    out, cache = [], {}
    for (fp, ln), tags in sorted(spots.items()):
        if len(out) >= PACKET_MAX: break
        lines = cache.get(fp)
        if lines is None:
            try: lines = cache[fp] = open(os.path.join(root, fp), encoding="utf-8", errors="replace").read().split("\n")
            except OSError: lines = cache[fp] = []
        lo, hi = max(0, ln - 1 - CONTEXT), min(len(lines), ln + CONTEXT)
        out.append(f"## {fp}:{ln}  [{'; '.join(tags)}]\n" + "\n".join(
            f"{'>' if i + 1 == ln else ' '} {i + 1}: {lines[i][:200]}" for i in range(lo, hi)) if ln else
            f"## {fp} [{'; '.join(tags)}]")
    return out, max(0, len(spots) - len(out))


def cmd_check(root, opts):
    src = next((o.split("=", 1)[1] for o in opts if o.startswith("--source=")), None)
    scan = run_scan(root); th, _ = tree_hash(root)
    fs, counts = scan["findings"], scan["counts"]
    real = lambda sev: [f for f in fs if f["severity"] == sev and f.get("confidence") != "suspected"]
    reasons, verdict = [], "AUTO-CLEAN"
    bl = blocked_source(src)
    if bl: verdict = "AUTO-REJECT"; reasons.append(f"source on blocklist: {bl['value']} ({bl['reason']})")
    if real("CRITICAL"): verdict = "AUTO-REJECT"; reasons.append(f"{len(real('CRITICAL'))} confirmed CRITICAL finding(s)")
    pin = load_pins()
    known = next((n for n, p in pin.items() if p.get("tree") == th), None)
    bad_dom = [d for d in scan["domains"] if not any(d == a or d.endswith("." + a) for a in allowed_domains())]
    osv = osv_check(root) if "--osv" in opts else []
    if osv: verdict = "AUTO-REJECT" if verdict == "AUTO-REJECT" else "REVIEW"; reasons.append("known-vulnerable deps: " + "; ".join(osv))
    pk, left = ([], 0)
    if verdict != "AUTO-REJECT":
        pk, left = packet(root, fs)
        if known: reasons.append(f"byte-identical to pinned approval '{known}'"); verdict = "AUTO-CLEAN"
        elif pk or counts.get("HIGH") or bad_dom:
            verdict = "REVIEW"
            if pk: reasons.append(f"{len(pk) + left} flagged spot(s) for the LLM to read")
            if bad_dom: reasons.append("unlisted domains: " + ", ".join(bad_dom[:8]))
        else: reasons.append("no HIGH/MEDIUM findings, no unlisted domains")
    res = {"verdict": verdict, "reasons": reasons, "tree": th, "counts": counts, "pinned_as": known,
           "llm_tokens_estimate": 0 if verdict != "REVIEW" else 400 + sum(len(p) for p in pk) // 4,
           "osv": "skipped (offline)" if osv is None else ("not requested" if "--osv" not in opts else "clean" if not osv else osv)}
    if "--json" in opts:
        print(json.dumps({**res, "packet": pk, "packet_overflow": left}));
    else:
        print(f"{verdict}: " + "; ".join(reasons)); print(f"tree {th[:16]}  counts {counts}  LLM tokens ~{res['llm_tokens_estimate']}")
        if osv is None and "--osv" in opts: print("OSV: skipped (offline)")
        if verdict == "REVIEW":
            print("\nReview packet (read only this):\n"); print("\n\n".join(pk))
            if left: print(f"\n+{left} more spot(s) not shown (run scan.py for the full list)")
        if verdict == "AUTO-CLEAN" and not known: print("Pin it after a human yes: gate.py approve <dir> --name=<name>")
    sys.exit({"AUTO-CLEAN": 0, "REVIEW": 1, "AUTO-REJECT": 2}[verdict])


def cmd_approve(root, opts):
    name = next((o.split("=", 1)[1] for o in opts if o.startswith("--name=")), None)
    if not name: sys.exit("approve needs --name=<name>")
    src = next((o.split("=", 1)[1] for o in opts if o.startswith("--source=")), "")
    th, files = tree_hash(root); pins = load_pins()
    import datetime
    pins[name] = {"tree": th, "files": files, "source": src, "date": datetime.date.today().isoformat()}
    os.makedirs(os.path.dirname(PINS), exist_ok=True)
    with open(PINS, "w", encoding="utf-8") as f: json.dump(pins, f, indent=1, sort_keys=True)
    print(f"pinned {name} {th[:16]} ({len(files)} files)")


def verify_one(root, name, pins):
    th, files = tree_hash(root); p = pins.get(name)
    if not p: return "UNPINNED", []
    if p["tree"] == th: return "OK", []
    old = p["files"]
    diff = [f"changed {k}" for k in files if k in old and old[k] != files[k]] + \
           [f"added {k}" for k in files if k not in old] + [f"removed {k}" for k in old if k not in files]
    return "DRIFT", diff


def cmd_verify(root, opts):
    name = next((o.split("=", 1)[1] for o in opts if o.startswith("--name=")), os.path.basename(os.path.abspath(root)))
    st, diff = verify_one(root, name, load_pins())
    print(f"{st} {name}" + ("".join("\n  " + d for d in diff[:20])))
    sys.exit(0 if st == "OK" else 1)


def cmd_sweep(root):
    pins, bad = load_pins(), 0
    for n in sorted(os.listdir(root)):
        p = os.path.join(root, n)
        if os.path.isdir(p) and not n.startswith("."):
            st, diff = verify_one(p, n, pins); bad += st == "DRIFT"
            print(f"{st:9} {n}" + (f"  ({', '.join(diff[:3])})" if diff else ""))
    sys.exit(1 if bad else 0)


def cmd_salvage(root, opts):
    """Repair path, step 1: keep only the wanted element. Drops everything else (scripts, hooks, hidden files),
    then runs the same check on the copy. Judgment edits stay with fix.py; a REJECT here means rebuild from purpose."""
    import shutil
    keep = next((o.split("=", 1)[1] for o in opts if o.startswith("--keep=")), "")
    out = next((o.split("=", 1)[1] for o in opts if o.startswith("--out=")), "")
    if not keep or not out or os.path.exists(out): sys.exit("salvage needs --keep=a,b and a new --out=<dir>")
    for rel in filter(None, keep.split(",")):
        src = os.path.realpath(os.path.join(root, rel))
        if not src.startswith(os.path.realpath(root) + os.sep) or not os.path.isfile(src) or os.path.islink(os.path.join(root, rel)):
            sys.exit(f"refused: {rel} (outside folder, missing, or a symlink)")
        dst = os.path.join(out, rel); os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copyfile(src, dst)
    print(f"salvaged {len(keep.split(','))} file(s) -> {out}; re-checking the copy:")
    cmd_check(out, [o for o in opts if o.startswith("--source=")])


def main():
    a = sys.argv[1:]; pos = [x for x in a if not x.startswith("--")]; opts = [x for x in a if x.startswith("--")]
    if len(pos) < 2 or pos[0] not in ("check", "approve", "verify", "sweep", "salvage"): print(__doc__); sys.exit(64)
    if not os.path.isdir(pos[1]): sys.exit(f"not a folder: {pos[1]}")
    {"check": cmd_check, "approve": cmd_approve, "verify": cmd_verify, "salvage": cmd_salvage}.get(pos[0], lambda r, o: cmd_sweep(r))(pos[1], opts)


if __name__ == "__main__":
    main()
