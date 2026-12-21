#!/usr/bin/env python3
"""Summarise Trivy, Grype, OSV-Scanner and Syft JSON for one image.

usage: summarise.py <label> <dir-with-trivy.json,grype.json,osv.json,syft.json>
Prints one markdown block; writes <dir>/findings.tsv (every finding, every scanner).
"""
import json, os, re, sys
from collections import Counter

label, d = sys.argv[1], sys.argv[2]
SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
rows = []  # scanner, severity, fixable, id, pkg, version, fixed, type


def load(name):
    p = os.path.join(d, name)
    if not os.path.exists(p) or os.path.getsize(p) == 0:
        return None
    with open(p) as f:
        return json.load(f)


def norm(s):
    s = (s or "").upper()
    if s == "NEGLIGIBLE":
        return "LOW"
    return s if s in SEVS else "UNKNOWN"


t = load("trivy.json")
trivy_eosl = None
if t:
    trivy_eosl = (t.get("Metadata", {}).get("OS") or {}).get("EOSL")
    for r in t.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion") or ""
            rows.append(("trivy", norm(v.get("Severity")), bool(fixed), v["VulnerabilityID"],
                         v.get("PkgName"), v.get("InstalledVersion"), fixed, r.get("Type")))

g = load("grype.json")
if g:
    for m in g.get("matches") or []:
        v, a = m["vulnerability"], m["artifact"]
        fx = v.get("fix") or {}
        rows.append(("grype", norm(v.get("severity")), fx.get("state") == "fixed", v["id"],
                     a.get("name"), a.get("version"), ",".join(fx.get("versions") or []), a.get("type")))


def cvss_sev(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    return "CRITICAL" if s >= 9 else "HIGH" if s >= 7 else "MEDIUM" if s >= 4 else "LOW" if s > 0 else "UNKNOWN"


o = load("osv.json")
if o:
    for res in o.get("results") or []:
        for p in res.get("packages") or []:
            pk = p.get("package") or {}
            vulns = {v["id"]: v for v in p.get("vulnerabilities") or []}
            for grp in p.get("groups") or []:
                ids = grp.get("ids") or []
                fixable = False
                for i in ids:
                    for aff in (vulns.get(i) or {}).get("affected") or []:
                        for rg in aff.get("ranges") or []:
                            if any("fixed" in e for e in rg.get("events") or []):
                                fixable = True
                sev = cvss_sev(grp.get("max_severity"))
                if sev == "UNKNOWN":
                    for i in ids:
                        ds = ((vulns.get(i) or {}).get("database_specific") or {}).get("severity")
                        if ds:
                            sev = norm(ds)
                            break
                rid = sorted(set(ids + (grp.get("aliases") or [])), key=lambda x: (not x.startswith("CVE"), x))[0]
                rows.append(("osv", sev, fixable, rid, pk.get("name"), pk.get("version"), "", pk.get("ecosystem")))

with open(os.path.join(d, "findings.tsv"), "w") as f:
    for r in sorted(rows, key=lambda r: (r[0], SEVS.index(r[1]), r[3])):
        f.write("\t".join(str(x) for x in r) + "\n")

print(f"### {label}\n")
print("| scanner | fixable C/H/M/L | all C/H/M/L/unknown |")
print("|---|---|---|")
for sc in ("trivy", "grype", "osv"):
    rs = [r for r in rows if r[0] == sc]
    if not rs and not {"trivy": t, "grype": g, "osv": o}[sc]:
        print(f"| {sc} | not run | not run |")
        continue
    fx = Counter(r[1] for r in rs if r[2])
    al = Counter(r[1] for r in rs)
    print(f"| {sc} | {fx['CRITICAL']}/{fx['HIGH']}/{fx['MEDIUM']}/{fx['LOW']} | "
          f"{al['CRITICAL']}/{al['HIGH']}/{al['MEDIUM']}/{al['LOW']}/{al['UNKNOWN']} |")

hi = sorted({(r[0], r[1], r[3], r[4], r[5], "fix " + r[6] if r[6] else ("fixable" if r[2] else "no fix")) for r in rows if r[1] in ("CRITICAL", "HIGH")})
if hi:
    print("\nCRITICAL/HIGH findings:\n")
    for h in hi:
        print("- " + " | ".join(h))
mods = sorted({(r[0], r[1], r[3], r[4], r[5]) for r in rows if r[7] in ("gobinary", "go-module", "Go", "go") or r[4] == "stdlib"})
if mods:
    print("\nGo binary findings (any severity):\n")
    for m in mods:
        print("- " + " | ".join(m))

s = load("syft.json")
if s:
    lic = Counter()
    flagged = []
    distro = (s.get("distro") or {})
    for a in s.get("artifacts") or []:
        ls = [l.get("spdxExpression") or l.get("value") for l in a.get("licenses") or []]
        ls = [x for x in ls if x]
        if not ls:
            lic["(none)"] += 1
            flagged.append(f"{a['name']} {a.get('version')} ({a.get('type')}): no licence")
            continue
        for x in sorted(set(ls)):
            lic[x] += 1
            if re.search(r"AGPL|(?<!L)GPL|LicenseRef|UNKNOWN|NOASSERTION", x, re.I):
                flagged.append(f"{a['name']} {a.get('version')} ({a.get('type')}): {x}")
    print(f"\nSBOM: {len(s.get('artifacts') or [])} packages; distro {distro.get('prettyName') or distro.get('name')}; Trivy EOSL={trivy_eosl}\n")
    print("Licences: " + "; ".join(f"{k} x{v}" for k, v in sorted(lic.items(), key=lambda kv: -kv[1])))
    if flagged:
        print("\nLicence flags (GPL/AGPL/unknown/none):\n")
        for x in sorted(set(flagged)):
            print("- " + x)
    rpms = sorted(f"{a['name']}-{a.get('version')}" for a in s.get("artifacts") or [] if a.get("type") == "rpm")
    if rpms:
        print(f"\nRPMs ({len(rpms)}): " + ", ".join(rpms))
print()
