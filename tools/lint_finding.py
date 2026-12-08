#!/usr/bin/env python3
"""Lint a written pentest finding (Markdown) before it goes to a client.

Standard library only, offline. Checks the things a reviewer bounces a
finding for: missing sections, a CVSS score that does not match its vector,
a severity label that does not match the score, unredacted secrets in the
evidence, steps that are not reproducible, and vague wording.

    python3 scripts/lint_finding.py finding.md
    python3 scripts/lint_finding.py finding.md --strict     # warnings fail too
    python3 scripts/lint_finding.py finding.md --json

Exit code: 0 clean (or warnings only), 1 errors found, 2 cannot read input.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss  # noqa: E402

REQUIRED = ["Summary", "Impact", "Steps to reproduce", "Evidence", "Remediation"]
ALIASES = {
    "summary": "Summary", "description": "Summary", "overview": "Summary",
    "impact": "Impact", "business impact": "Impact", "risk": "Impact",
    "steps to reproduce": "Steps to reproduce", "reproduction": "Steps to reproduce",
    "reproduction steps": "Steps to reproduce", "proof of concept": "Steps to reproduce",
    "evidence": "Evidence",
    "remediation": "Remediation", "recommendation": "Remediation",
    "recommendations": "Remediation", "fix": "Remediation",
    "references": "References",
}

SECRETS = [
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{24,}=*")),
    ("password value", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key)\b\"?\s*[:=]\s*\"?([^\s\"',;&]{4,})")),
    ("NTLM hash", re.compile(r"\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b")),
]
REDACTED = re.compile(r"(?i)redact|\*{3,}|x{4,}|<[^>]*>|\[[^\]]*\]|\.{3}|…|example|dummy|changeme|\$\{?\w+\}?")

VAGUE = [
    (re.compile(r"(?i)\bcould potentially\b|\bmay potentially\b|\bmight possibly\b"), "stacked hedge; say what you showed and what you did not"),
    (re.compile(r"(?i)\b(?:do|access|steal) anything\b|\bfull(?:y)? compromise everything\b"), "unbounded impact claim; name the data or action"),
    (re.compile(r"(?i)\bbest practices?\b"), "'best practice' is not a fix; name the control and where it goes"),
    (re.compile(r"(?i)\bhackers?\b|\bbad actors?\b"), "use 'an attacker' with the access they need (unauthenticated, low-privileged user, ...)"),
    (re.compile(r"(?i)\bsanitize (?:all )?(?:user )?inputs?\b"), "'sanitize input' is not actionable; name the specific control (parameterized query, allowlist, output encoding)"),
    (re.compile(r"(?i)\betc\.?(?:\s|$|\))"), "'etc.' hides scope; list the items or say how many"),
    (re.compile(r"(?i)\b(?:extremely|very|highly|super) (?:dangerous|critical|severe|serious)\b"), "let the severity rating carry the weight"),
]
PLACEHOLDER = re.compile(r"(?i)\bTODO\b|\bTBD\b|\bFIXME\b|lorem ipsum|\[(?:insert|placeholder|fill)[^\]]*\]")
VECTOR = re.compile(r"(?:CVSS:3\.[01]/)?AV:[A-Za-z]/AC:[A-Za-z]/PR:[A-Za-z]/UI:[A-Za-z]/S:[A-Za-z]/C:[A-Za-z]/I:[A-Za-z]/A:[A-Za-z]")
SEVERITY_LINE = re.compile(r"(?i)\bseverity\b[^\n]*?\b(critical|high|medium|low|informational|info|none)\b(?:[^\n\d]*?(\d{1,2}\.\d))?")
SCORE_NEAR_VECTOR = re.compile(r"(?<![\d.:])(\d{1,2}\.\d)(?![\d.])")


def split_sections(lines):
    """Return (title, {canonical_section: (start_line_no, [lines])})."""
    title, sections, current = None, {}, None
    in_code = False
    for no, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            in_code = not in_code
        m = None if in_code else re.match(r"^(#{1,4})\s+(.*?)\s*#*\s*$", line)
        if m:
            level, text = len(m.group(1)), m.group(2).strip()
            if level == 1 and title is None:
                title = (no, text)
                current = None
                continue
            key = ALIASES.get(re.sub(r"[:*_`]", "", text).strip().lower())
            if key:
                current = key
                sections.setdefault(key, (no, []))
                continue
            if level <= 2:
                current = None
        elif current:
            sections[current][1].append(line)
    return title, sections


def lint(text):
    lines = text.splitlines()
    issues = []

    def add(level, line, msg):
        issues.append({"level": level, "line": line, "message": msg})

    title, sections = split_sections(lines)

    # Title
    if not title:
        add("error", 1, "no title: start with a single '# ' heading that names the flaw and where it is")
    else:
        words = title[1].split()
        if len(words) <= 2:
            add("warning", title[0], "title names a vulnerability class, not this instance; add the affected feature and the effect")
        if len(title[1]) > 110:
            add("warning", title[0], "title is %d characters; aim for under 110" % len(title[1]))

    # Sections
    for name in REQUIRED:
        if name not in sections:
            add("error", 1, "missing section: %s" % name)
        elif not "".join(sections[name][1]).strip():
            add("error", sections[name][0], "section is empty: %s" % name)
    if "References" not in sections:
        add("warning", 1, "no References section (CWE entry, vendor advisory or standard)")

    # CVSS vector, score and severity agree
    vec_match, vec_line = None, None
    for no, line in enumerate(lines, 1):
        m = VECTOR.search(line)
        if m:
            vec_match, vec_line = m.group(0), no
            break
    computed = None
    if not vec_match:
        add("error", 1, "no CVSS 3.1 vector found (e.g. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N)")
    else:
        try:
            computed = cvss.score(vec_match)
        except cvss.VectorError as e:
            add("error", vec_line, "invalid CVSS vector: %s" % e)
    stated_sev, stated_score, sev_line = None, None, None
    for no, line in enumerate(lines, 1):
        m = SEVERITY_LINE.search(line)
        if m:
            stated_sev, sev_line = m.group(1).capitalize(), no
            if m.group(2):
                stated_score = float(m.group(2))
            break
    if computed:
        if stated_score is None and vec_line:
            rest = VECTOR.sub("", lines[vec_line - 1])
            m = SCORE_NEAR_VECTOR.search(rest)
            if m:
                stated_score = float(m.group(1))
        if stated_score is None:
            add("warning", vec_line, "no numeric score stated; the vector computes to %.1f (%s)" % (computed["score"], computed["severity"]))
        elif abs(stated_score - computed["score"]) > 1e-9:
            add("error", sev_line or vec_line, "stated score %.1f does not match the vector, which computes to %.1f" % (stated_score, computed["score"]))
        if stated_sev is None:
            add("error", 1, "no severity stated (Critical / High / Medium / Low)")
        else:
            norm = {"Info": "None", "Informational": "None"}.get(stated_sev, stated_sev)
            if norm != computed["severity"]:
                add("error", sev_line, "severity '%s' does not match score %.1f, which is %s; change the label or justify the override in the text" % (stated_sev, computed["score"], computed["severity"]))
    elif stated_sev is None:
        add("error", 1, "no severity stated (Critical / High / Medium / Low)")

    if not re.search(r"\bCWE-\d{1,4}\b", text):
        add("warning", 1, "no CWE id (e.g. CWE-639)")

    # Reproducibility
    if "Steps to reproduce" in sections:
        start, body = sections["Steps to reproduce"]
        steps = [l for l in body if re.match(r"^\s*\d+[.)]\s+\S", l)]
        if len(steps) < 2:
            add("error", start, "steps to reproduce need at least two numbered steps a reader can follow in order")
    if "Evidence" in sections:
        start, body = sections["Evidence"]
        joined = "\n".join(body)
        if "```" not in joined and "![" not in joined:
            add("warning", start, "evidence has no request/response block or screenshot")
    if "Remediation" in sections:
        start, body = sections["Remediation"]
        if 0 < len(" ".join(body).split()) < 25:
            add("warning", start, "remediation is under 25 words; say what to change, where, and how to verify it")

    # Line-level checks
    for no, line in enumerate(lines, 1):
        for name, rx in SECRETS:
            m = rx.search(line)
            if not m:
                continue
            value = m.group(1) if m.groups() else m.group(0)
            if REDACTED.search(value):
                continue
            shown = value[:4] + "..." if len(value) > 4 else "..."
            add("error", no, "possible unredacted %s (%s); redact before sending" % (name, shown))
        if PLACEHOLDER.search(line):
            add("error", no, "unresolved placeholder: %s" % line.strip()[:70])
        for rx, why in VAGUE:
            m = rx.search(line)
            if m:
                add("warning", no, "'%s': %s" % (m.group(0).strip(), why))

    issues.sort(key=lambda i: (0 if i["level"] == "error" else 1, i["line"]))
    return {"issues": issues, "cvss": computed,
            "errors": sum(1 for i in issues if i["level"] == "error"),
            "warnings": sum(1 for i in issues if i["level"] == "warning")}


def main(argv=None):
    p = argparse.ArgumentParser(description="Lint a pentest finding written in Markdown.")
    p.add_argument("file", help="finding.md ('-' for stdin)")
    p.add_argument("--strict", action="store_true", help="treat warnings as errors")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    args = p.parse_args(argv)
    try:
        if args.file == "-":
            text = sys.stdin.read()
        else:
            with open(args.file, encoding="utf-8") as f:
                text = f.read()
    except OSError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    r = lint(text)
    failed = r["errors"] > 0 or (args.strict and r["warnings"] > 0)
    if args.json:
        print(json.dumps(r, indent=2))
        return 1 if failed else 0
    name = "stdin" if args.file == "-" else args.file
    if r["cvss"]:
        print("CVSS    %s  ->  %.1f %s" % (r["cvss"]["vector"], r["cvss"]["score"], r["cvss"]["severity"]))
    for i in r["issues"]:
        print("%-7s %s:%d  %s" % (i["level"].upper(), name, i["line"], i["message"]))
    if not r["issues"]:
        print("OK      %s: ready to send" % name)
    else:
        print("\n%d error(s), %d warning(s)" % (r["errors"], r["warnings"]))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
