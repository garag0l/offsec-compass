#!/usr/bin/env python3
"""Turn a plain-English detection idea into a valid Sigma rule.

Offline, standard library only. The heuristics map common phrasing to a
Sigma logsource, named selections with the right field modifiers, a
condition, a severity level and MITRE ATT&CK tags. Anything the parser is
unsure about is left as an explicit, searchable marker in the rule's
description rather than guessed into a detection field.

Usage:
    python3 scripts/sigma_from_text.py "failed logins from 10.0.0.5 then a success"
    python3 scripts/sigma_from_text.py --title "Encoded PowerShell" "powershell -enc base64 command"
    echo "cloudtrail ConsoleLogin without MFA" | python3 scripts/sigma_from_text.py -
"""
import argparse
import datetime
import re
import sys
import uuid

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
EXE = re.compile(r"\b[\w.-]+\.exe\b", re.I)
EVENTID = re.compile(r"\b(?:event\s*id|eventid|event)\s*:?\s*(\d{3,5})\b", re.I)
PORT = re.compile(r"\bport\s*:?\s*(\d{1,5})\b", re.I)
QUOTED = re.compile(r"[\"']([^\"']{2,})[\"']")

# A single bare EventID number (4625) that appears without the word "event".
BARE_EVENTID = re.compile(r"\b(4624|4625|4688|4648|4672|4720|4726|1102|7045|4698)\b")

# logsource inference: (predicate on lowered text) -> logsource dict
def _logsource(t):
    if "cloudtrail" in t or ("aws" in t and ("console" in t or "iam" in t or "s3" in t)):
        return {"product": "aws", "service": "cloudtrail"}
    if "okta" in t:
        return {"product": "okta", "service": "okta"}
    if "azure" in t and ("signin" in t or "sign-in" in t or "sign in" in t):
        return {"product": "azure", "service": "signinlogs"}
    if "dns" in t or "resolved" in t or "resolves" in t or "dns query" in t:
        return {"category": "dns_query", "product": "windows"}
    if "registry" in t or "hklm" in t or "hkcu" in t or "reg key" in t or "run key" in t:
        return {"category": "registry_set", "product": "windows"}
    if ("network" in t and "connection" in t) or "connects to" in t or "outbound" in t or "beacon" in t:
        return {"category": "network_connection", "product": "windows"}
    if ("file" in t and ("written" in t or "created" in t or "dropped" in t or "write" in t)) or "dropped file" in t:
        return {"category": "file_event", "product": "windows"}
    if "scheduled task" in t or "schtasks" in t:
        return {"category": "process_creation", "product": "windows"}
    if ("web" in t or "http" in t or "url" in t or "nginx" in t or "apache" in t or "proxy" in t) and "powershell" not in t:
        return {"category": "proxy"}
    if "failed log" in t or "failed login" in t or "logon" in t or "brute force" in t or "4625" in t or "4624" in t or "authentication" in t:
        return {"product": "windows", "service": "security"}
    if "linux" in t or "/bin/" in t or "auditd" in t or "/etc/" in t or "bash" in t:
        return {"category": "process_creation", "product": "linux"}
    # default: Windows process creation covers the most common EDR use case
    return {"category": "process_creation", "product": "windows"}


def _level(t):
    if any(w in t for w in ("ransomware", "domain admin", "domain controller", "lsass", "mimikatz", "golden ticket")):
        return "critical"
    if any(w in t for w in ("powershell -enc", "encoded command", "disable", "shadow copy", "wmic", "psexec", "credential")):
        return "high"
    if any(w in t for w in ("recon", "whoami", "nslookup", "enumerat")):
        return "low"
    return "medium"


# keyword -> ATT&CK tags (technique ids are deliberately conservative)
_TAGS = [
    (("failed log", "brute force", "4625", "password spray"), ["attack.credential_access", "attack.t1110"]),
    (("powershell",), ["attack.execution", "attack.t1059.001"]),
    (("cmd.exe", "command line", "command prompt"), ["attack.execution", "attack.t1059.003"]),
    (("scheduled task", "schtasks"), ["attack.persistence", "attack.t1053.005"]),
    (("run key", "hklm", "hkcu", "registry", "autorun"), ["attack.persistence", "attack.t1547.001"]),
    (("mimikatz", "lsass", "credential dump"), ["attack.credential_access", "attack.t1003.001"]),
    (("dns", "resolved", "beacon", "c2", "outbound"), ["attack.command_and_control", "attack.t1071.004"]),
    (("mfa", "consolelogin", "without mfa"), ["attack.initial_access", "attack.t1078"]),
    (("whoami", "nslookup", "recon", "enumerat"), ["attack.discovery"]),
    (("service install", "7045"), ["attack.persistence", "attack.t1543.003"]),
]


def _tags(t):
    out = []
    for keys, tags in _TAGS:
        if any(k in t for k in keys):
            for tag in tags:
                if tag not in out:
                    out.append(tag)
    return out


def _title(text):
    s = re.sub(r"\s+", " ", text).strip().rstrip(".")
    s = s[0].upper() + s[1:] if s else "Untitled detection"
    return s[:120]


def parse(text, title=None):
    """Return a Sigma rule as an ordered dict-like structure (plain dict)."""
    t = text.lower()
    logsource = _logsource(t)
    selection = {}
    notes = []

    # EventID (explicit "event id N" or a well-known bare id)
    m = EVENTID.search(text) or BARE_EVENTID.search(text)
    if m:
        selection["EventID"] = int(m.group(1))

    # process image
    exe = EXE.search(text)
    if exe:
        selection["Image|endswith"] = "\\" + exe.group(0)

    # command-line / quoted content
    q = QUOTED.search(text)
    if q:
        field = "CommandLine|contains" if logsource.get("category") == "process_creation" else "message|contains"
        selection[field] = q.group(1)
    elif "-enc" in t or "encoded command" in t or "frombase64" in t:
        selection["CommandLine|contains"] = "-enc"

    # IP addresses, direction-aware
    ips = IPV4.findall(text)
    if ips:
        before = text[: text.find(ips[0])].lower()
        if "to " in before[-6:] or "outbound" in t or logsource.get("category") == "network_connection":
            selection["DestinationIp"] = ips[0]
        else:
            selection["SourceIp"] = ips[0]

    # domain (skip anything that is actually an exe or an ip)
    for d in DOMAIN.findall(text):
        if d.lower().endswith(".exe") or IPV4.fullmatch(d):
            continue
        if logsource.get("category") == "dns_query":
            selection["QueryName|endswith"] = d
        else:
            selection["DestinationHostname|endswith"] = d
        break

    # port
    p = PORT.search(text)
    if p:
        selection["DestinationPort"] = int(p.group(1))

    # cloud specifics
    if logsource.get("service") == "cloudtrail":
        selection.setdefault("eventName", "ConsoleLogin")
        if "without mfa" in t or "no mfa" in t:
            selection["additionalEventData.MFAUsed"] = "No"

    # a two-step "then / followed by" idea is a correlation, out of scope for v1
    sequence = bool(re.search(r"\b(then|followed by|after)\b", t))
    if sequence:
        notes.append(
            "Describes a sequence of events. This rule matches the primary event; "
            "chain it with a Sigma correlation rule for the full sequence."
        )

    if not selection:
        selection["keywords"] = [w for w in re.findall(r"[A-Za-z0-9_.-]{4,}", text)][:5] or ["CHANGE_ME"]
        notes.append(
            "No specific field could be inferred, so a keyword selection was used. "
            "Replace it with real fields for your log source."
        )

    desc = re.sub(r"\s+", " ", text).strip()
    if notes:
        desc = desc + " [" + " | ".join(notes) + "]"

    rule = {
        "title": title or _title(text),
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "description": desc,
        "author": "sigma-rule-writer",
        "date": datetime.date.today().isoformat(),
        "logsource": logsource,
        "detection": {"selection": selection, "condition": "selection"},
        "level": _level(t),
    }
    tags = _tags(t)
    if tags:
        rule["tags"] = tags
    return rule


def _yaml_scalar(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    s = str(v)
    if s == "" or re.search(r"[:#\[\]{}&*!|>'\"%@`]", s) or s.strip() != s or s.lower() in ("null", "yes", "no", "true", "false"):
        return "'" + s.replace("'", "''") + "'"
    return s


def to_yaml(rule):
    """Deterministic Sigma YAML for the dict from parse(). Standard library only."""
    lines = []
    order = ["title", "id", "status", "description", "author", "date", "logsource", "detection", "level", "tags"]
    for key in order:
        if key not in rule:
            continue
        val = rule[key]
        if key == "logsource":
            lines.append("logsource:")
            for k in ("category", "product", "service"):
                if k in val:
                    lines.append(f"    {k}: {_yaml_scalar(val[k])}")
        elif key == "detection":
            lines.append("detection:")
            for selname, fields in val.items():
                if selname == "condition":
                    continue
                lines.append(f"    {selname}:")
                if isinstance(fields, dict):
                    for fk, fv in fields.items():
                        if isinstance(fv, list):
                            lines.append(f"        {fk}:")
                            for item in fv:
                                lines.append(f"            - {_yaml_scalar(item)}")
                        else:
                            lines.append(f"        {fk}: {_yaml_scalar(fv)}")
                elif isinstance(fields, list):
                    for item in fields:
                        lines.append(f"        - {_yaml_scalar(item)}")
            lines.append(f"    condition: {val['condition']}")
        elif key == "tags":
            lines.append("tags:")
            for tag in val:
                lines.append(f"    - {tag}")
        else:
            lines.append(f"{key}: {_yaml_scalar(val)}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate a Sigma rule from a plain-English description.")
    ap.add_argument("text", help="the detection idea, or - to read from stdin")
    ap.add_argument("--title", help="override the rule title")
    args = ap.parse_args(argv)
    text = sys.stdin.read().strip() if args.text == "-" else args.text
    if not text:
        ap.error("empty input")
    sys.stdout.write(to_yaml(parse(text, title=args.title)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
