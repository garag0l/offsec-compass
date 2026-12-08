#!/usr/bin/env python3
"""CVSS v3.1 base score calculator.

Standard library only, offline. Implements the base-score equations from the
FIRST CVSS v3.1 specification (section 7.1), including the spec's Roundup
function, so the number in a finding is computed rather than estimated.

    python3 scripts/cvss.py CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
    python3 scripts/cvss.py AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N --explain
    python3 scripts/cvss.py <vector> --json
"""
import argparse
import json
import math
import sys

METRICS = {
    "AV": ("Attack Vector", {"N": ("Network", 0.85), "A": ("Adjacent", 0.62),
                             "L": ("Local", 0.55), "P": ("Physical", 0.2)}),
    "AC": ("Attack Complexity", {"L": ("Low", 0.77), "H": ("High", 0.44)}),
    "PR": ("Privileges Required", {"N": ("None", 0.85), "L": ("Low", 0.62),
                                   "H": ("High", 0.27)}),
    "UI": ("User Interaction", {"N": ("None", 0.85), "R": ("Required", 0.62)}),
    "S": ("Scope", {"U": ("Unchanged", None), "C": ("Changed", None)}),
    "C": ("Confidentiality", {"H": ("High", 0.56), "L": ("Low", 0.22), "N": ("None", 0.0)}),
    "I": ("Integrity", {"H": ("High", 0.56), "L": ("Low", 0.22), "N": ("None", 0.0)}),
    "A": ("Availability", {"H": ("High", 0.56), "L": ("Low", 0.22), "N": ("None", 0.0)}),
}
ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
# Privileges Required weighs more when Scope is Changed.
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}


class VectorError(ValueError):
    pass


def roundup(value):
    """Roundup as defined in CVSS v3.1 Appendix A (avoids float artefacts)."""
    i = int(round(value * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def parse(vector):
    """Return {metric: value} for a v3.1 (or v3.0) base vector string."""
    text = vector.strip()
    parts = text.split("/")
    if parts and parts[0].upper().startswith("CVSS:"):
        version = parts[0].split(":", 1)[1]
        if version not in ("3.1", "3.0"):
            raise VectorError("only CVSS 3.1/3.0 base vectors are supported, got CVSS:%s" % version)
        parts = parts[1:]
    found = {}
    for part in parts:
        if ":" not in part:
            raise VectorError("malformed metric %r (expected NAME:VALUE)" % part)
        name, value = part.split(":", 1)
        name, value = name.upper(), value.upper()
        if name not in METRICS:
            # Temporal/environmental metrics are valid CVSS but not scored here.
            raise VectorError("unsupported metric %r (base metrics only: %s)" % (name, ", ".join(ORDER)))
        if value not in METRICS[name][1]:
            allowed = ", ".join(sorted(METRICS[name][1]))
            raise VectorError("invalid value %r for %s (allowed: %s)" % (value, name, allowed))
        if name in found:
            raise VectorError("metric %s given twice" % name)
        found[name] = value
    missing = [m for m in ORDER if m not in found]
    if missing:
        raise VectorError("missing base metric(s): %s" % ", ".join(missing))
    return found


def severity(score):
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def score(vector):
    """Score a base vector. Returns a dict with score, severity and sub-scores."""
    m = parse(vector)
    changed = m["S"] == "C"
    av = METRICS["AV"][1][m["AV"]][1]
    ac = METRICS["AC"][1][m["AC"]][1]
    ui = METRICS["UI"][1][m["UI"]][1]
    pr = PR_CHANGED[m["PR"]] if changed else METRICS["PR"][1][m["PR"]][1]
    c = METRICS["C"][1][m["C"]][1]
    i = METRICS["I"][1][m["I"]][1]
    a = METRICS["A"][1][m["A"]][1]

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base = 0.0
    elif changed:
        base = roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = roundup(min(impact + exploitability, 10))

    return {
        "vector": "CVSS:3.1/" + "/".join("%s:%s" % (k, m[k]) for k in ORDER),
        "score": base,
        "severity": severity(base),
        "impact": round(impact, 1),
        "exploitability": round(exploitability, 1),
        "metrics": {k: {"name": METRICS[k][0], "value": METRICS[k][1][m[k]][0]} for k in ORDER},
    }


def main(argv=None):
    p = argparse.ArgumentParser(description="CVSS v3.1 base score calculator (offline).")
    p.add_argument("vector", help="e.g. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--explain", action="store_true", help="spell out each metric")
    args = p.parse_args(argv)
    try:
        r = score(args.vector)
    except VectorError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(r, indent=2))
        return 0
    print("%s" % r["vector"])
    print("Base score: %.1f (%s)" % (r["score"], r["severity"]))
    if args.explain:
        print("Impact sub-score: %.1f   Exploitability sub-score: %.1f" % (r["impact"], r["exploitability"]))
        for k in ORDER:
            print("  %-2s %-20s %s" % (k, r["metrics"][k]["name"], r["metrics"][k]["value"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
