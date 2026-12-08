#!/usr/bin/env python3
"""Turn Nmap XML (-oX) into a ranked recon plan. Standard library only, offline.

Usage:
  python3 nmap_triage.py scan.xml [more.xml ...]
  python3 nmap_triage.py scan.xml --json
  python3 nmap_triage.py scan.xml --host 10.0.0.5

Two parts in the output:
  Findings      weaknesses the scan itself already shows (NSE script output): anonymous
                FTP, SMB signing off, SMBv1, VULNERABLE verdicts, unauthenticated Redis,
                SNMP with a default community, SSLv2, expired certificates and so on.
  Attack surface every open service, ranked by how often it pays off on internal tests,
                with the next enumeration commands filled in for that host and port.

It never sends a packet. Run the commands only against hosts you're authorized to test.
"""
import argparse, json, re, sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

# name/port -> (rank 1 best .. 5, label, commands). {ip} {port} {scheme} are filled in.
SURFACE = [
    (("microsoft-ds", "netbios-ssn", "smb"), (139, 445), 1, "SMB", [
        "netexec smb {ip} -u '' -p '' --shares",
        "netexec smb {ip} -u guest -p '' --shares",
        "smbclient -N -L //{ip}",
        "enum4linux-ng -A {ip}",
        "nmap -p{port} --script smb-protocols,smb2-security-mode,smb-vuln-ms17-010 {ip}"]),
    (("ldap", "ldapssl"), (389, 636, 3268, 3269), 1, "LDAP (likely a domain controller)", [
        "ldapsearch -x -H ldap://{ip} -s base namingcontexts",
        "netexec ldap {ip} -u '' -p ''",
        "nmap -p{port} --script ldap-rootdse {ip}"]),
    (("kerberos-sec", "kerberos"), (88,), 1, "Kerberos (likely a domain controller)", [
        "nmap -p{port} --script krb5-enum-users --script-args krb5-enum-users.realm=<DOMAIN> {ip}",
        "kerbrute userenum -d <DOMAIN> --dc {ip} users.txt"]),
    (("ms-sql-s", "ms-sql"), (1433,), 2, "Microsoft SQL Server", [
        "nmap -p{port} --script ms-sql-info,ms-sql-ntlm-info,ms-sql-empty-password {ip}",
        "netexec mssql {ip} -u sa -p ''"]),
    (("mysql",), (3306,), 2, "MySQL / MariaDB", [
        "nmap -p{port} --script mysql-info,mysql-empty-password {ip}",
        "mysql -h {ip} -P {port} -u root"]),
    (("postgresql",), (5432,), 2, "PostgreSQL", [
        "psql -h {ip} -p {port} -U postgres"]),
    (("mongodb", "mongod"), (27017,), 2, "MongoDB", [
        "nmap -p{port} --script mongodb-info,mongodb-databases {ip}"]),
    (("redis",), (6379,), 2, "Redis", [
        "redis-cli -h {ip} -p {port} info",
        "nmap -p{port} --script redis-info {ip}"]),
    (("memcached",), (11211,), 2, "Memcached", [
        "nmap -p{port} --script memcached-info {ip}"]),
    (("elasticsearch", "wap-wsp"), (9200,), 2, "Elasticsearch", [
        "curl -s {scheme}://{ip}:{port}/_cat/indices?v"]),
    (("docker",), (2375, 2376), 1, "Docker API", [
        "curl -s {scheme}://{ip}:{port}/version",
        "docker -H tcp://{ip}:{port} ps"]),
    (("ms-wbt-server", "rdp"), (3389,), 2, "RDP", [
        "nmap -p{port} --script rdp-enum-encryption,rdp-ntlm-info {ip}"]),
    (("vnc",), (5900, 5901), 2, "VNC", [
        "nmap -p{port} --script vnc-info,realvnc-auth-bypass {ip}"]),
    (("wsman", "winrm"), (5985, 5986), 2, "WinRM (shell once you have credentials)", [
        "netexec winrm {ip} -u <user> -p <password>"]),
    (("telnet",), (23, 992), 1, "Telnet (cleartext)", [
        "nmap -p{port} --script telnet-ntlm-info,telnet-encryption {ip}",
        "nc -nv {ip} {port}"]),
    (("ftp",), (21,), 2, "FTP", [
        "nmap -p{port} --script ftp-anon,ftp-syst,ftp-bounce {ip}",
        "wget -m --no-passive-ftp ftp://anonymous:anonymous@{ip}:{port}/"]),
    (("snmp",), (161,), 2, "SNMP", [
        "onesixtyone -c community.txt {ip}",
        "snmpwalk -v2c -c public {ip}",
        "nmap -sU -p{port} --script snmp-info,snmp-sysdescr,snmp-processes {ip}"]),
    (("nfs", "rpcbind", "mountd"), (111, 2049), 2, "NFS / RPC", [
        "rpcinfo -p {ip}",
        "showmount -e {ip}",
        "nmap -p{port} --script nfs-showmount,nfs-ls {ip}"]),
    (("http", "https", "http-proxy", "https-alt", "http-alt", "ssl/http"), (80, 443, 8000, 8080, 8443, 8888), 2, "Web", [
        "curl -skI {scheme}://{ip}:{port}/",
        "whatweb {scheme}://{ip}:{port}/",
        "feroxbuster -k -u {scheme}://{ip}:{port}/",
        "nikto -h {scheme}://{ip}:{port}/",
        "nmap -p{port} --script http-title,http-methods,http-headers,http-enum {ip}"]),
    (("ajp13",), (8009,), 2, "AJP (Tomcat)", [
        "nmap -p{port} --script ajp-methods,ajp-request {ip}"]),
    (("smtp", "submission", "smtps"), (25, 465, 587), 3, "SMTP", [
        "nmap -p{port} --script smtp-commands,smtp-open-relay,smtp-enum-users {ip}"]),
    (("domain",), (53,), 3, "DNS", [
        "dig axfr @{ip} <domain>",
        "nmap -p{port} --script dns-nsid {ip}"]),
    (("msrpc", "epmap"), (135,), 3, "MSRPC", [
        "rpcclient -U '' -N {ip}",
        "impacket-rpcdump {ip}"]),
    (("mqtt",), (1883, 8883), 3, "MQTT", [
        "nmap -p{port} --script mqtt-subscribe {ip}"]),
    (("ssh",), (22,), 4, "SSH", [
        "nmap -p{port} --script ssh2-enum-algos,ssh-auth-methods {ip}"]),
    (("jetdirect",), (9100,), 4, "Printer (JetDirect)", [
        "nc -nv {ip} {port}"]),
]

# (script id regex, output regex, severity, title). First match per (script, title) wins.
FINDINGS = [
    (r".*", r"State: VULNERABLE", "high", "NSE reports VULNERABLE"),
    (r".*", r"State: LIKELY VULNERABLE", "medium", "NSE reports LIKELY VULNERABLE"),
    (r"ftp-anon", r"Anonymous FTP login allowed", "high", "Anonymous FTP login allowed"),
    (r"ftp-anon", r"NSE: writeable|drwxrwxrwx", "high", "Anonymous FTP has a writable directory"),
    (r"redis-info", r"Version:", "high", "Redis answers without authentication"),
    (r"mongodb-databases", r"\bdatabases\b", "high", "MongoDB lists databases without authentication"),
    (r"memcached-info", r"(?i)version|uptime", "medium", "Memcached answers without authentication"),
    (r"smb2-security-mode", r"not required", "medium", "SMB signing not required (relay target)"),
    (r"smb-security-mode", r"message_signing: disabled", "medium", "SMB signing disabled (relay target)"),
    (r"smb-security-mode", r"account_used: guest", "medium", "SMB accepts the guest account"),
    (r"smb-protocols", r"SMBv1", "medium", "SMBv1 enabled"),
    (r"smb-enum-shares", r"Anonymous access: READ", "high", "SMB share readable anonymously"),
    (r"snmp-(sysdescr|interfaces|netstat|processes|win32-.*)", r".", "high",
     "SNMP readable with community 'public' (or the one given to nmap)"),
    (r"sslv2", r"SSLv2 supported", "medium", "SSLv2 enabled"),
    (r"ssl-(enum-ciphers)", r"SSLv3|TLSv1\.0", "low", "Old SSL/TLS protocol versions offered"),
    (r"ssl-cert", None, "low", "TLS certificate expired"),
    (r"ssl-known-key", r"(?i)found in", "medium", "TLS key is a known/shared default key"),
    (r"http-methods", r"\b(PUT|DELETE)\b", "medium", "HTTP PUT or DELETE allowed"),
    (r"http-title", r"(?i)index of /|directory listing", "low", "Directory listing enabled"),
    (r"http-git", r".", "high", "Exposed .git directory"),
    (r"(mysql|ms-sql)-empty-password", r"(?i)empty password|has empty password|login success", "high", "Database account with an empty password"),
    (r"vnc-info", r"(?i)None\b|no authentication", "high", "VNC without authentication"),
    (r"ms-sql-ntlm-info|rdp-ntlm-info|smb-os-discovery", r"(?i)DNS_Domain_Name|Domain name", "info", "Domain name disclosed"),
    (r"vulners", r"CVE-\d{4}-\d+", "info", "vulners lists published CVEs for this version (verify before reporting)"),
]

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def text(el):
    return el.get("output", "") if el is not None else ""


def cert_expired(output, now):
    m = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})", output)
    return bool(m) and datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc) < now


def surface_for(name, port):
    name = (name or "").lower()
    for names, ports, rank, label, cmds in SURFACE:
        if name in names:
            return rank, label, cmds
    for names, ports, rank, label, cmds in SURFACE:
        if port in ports and name in ("", "unknown", "tcpwrapped"):
            return rank, label, cmds
    return 5, (name or "unknown") + " (no playbook; check the banner and searchsploit)", [
        "nc -nv {ip} {port}"]


def check_scripts(scripts, now, where):
    out, seen = [], set()
    for sid, output in scripts:
        for sid_re, out_re, sev, title in FINDINGS:
            if not re.fullmatch(sid_re, sid) or (sid, title) in seen:
                continue
            hit = cert_expired(output, now) if out_re is None else re.search(out_re, output)
            if not hit:
                continue
            seen.add((sid, title))
            detail = ""
            if "VULNERABLE" in title:
                first = next((l.strip() for l in output.splitlines() if l.strip() and "VULNERABLE" not in l), "")
                ids = re.search(r"IDs?:\s*(.+)", output)
                detail = first + (f" ({ids.group(1).strip()})" if ids else "")
                title = f"{title}: {sid}"
            if out_re is None:
                detail = next((l.strip() for l in output.splitlines() if "Not valid after" in l), "")
            if not detail and hit is not True:
                detail = next((l.strip() for l in output.splitlines() if hit.group(0) in l), "")
            if not detail and output.strip():
                detail = output.strip().splitlines()[0].strip()
            out.append({"severity": sev, "title": title, "where": where, "script": sid, "evidence": detail[:160]})
    return out


def parse(files, only_host=None):
    now = datetime.now(timezone.utc)
    hosts = {}
    for f in files:
        try:
            root = ET.parse(f).getroot()
        except (ET.ParseError, OSError) as e:
            sys.exit(f"error: {f} is not readable Nmap XML ({e})")
        if root.tag != "nmaprun":
            sys.exit(f"error: {f} is not Nmap XML (run nmap with -oX)")
        for h in root.iter("host"):
            st = h.find("status")
            if st is not None and st.get("state") != "up":
                continue
            addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
            if not addr or (only_host and addr != only_host):
                continue
            names = [n.get("name") for n in h.iter("hostname") if n.get("name")]
            host = hosts.setdefault(addr, {"ip": addr, "hostnames": [], "os": "", "ports": {}, "findings": []})
            host["hostnames"] = sorted(set(host["hostnames"] + names))
            osm = h.find("os/osmatch")
            if osm is not None and not host["os"]:
                host["os"] = osm.get("name", "")
            for p in h.iter("port"):
                state = p.find("state")
                if state is None or state.get("state") not in ("open", "open|filtered"):
                    continue
                if state.get("state") == "open|filtered" and p.get("protocol") == "tcp":
                    continue
                num, proto = int(p.get("portid")), p.get("protocol")
                svc = p.find("service")
                s = svc.attrib if svc is not None else {}
                name = s.get("name", "")
                tunnel = s.get("tunnel", "")
                if tunnel == "ssl" and name == "http":
                    name = "https"
                version = " ".join(x for x in (s.get("product"), s.get("version"), s.get("extrainfo")) if x)
                scripts = [(sc.get("id"), text(sc)) for sc in p.findall("script")]
                key = f"{num}/{proto}"
                prev = host["ports"].get(key)
                if prev and len(prev["scripts"]) >= len(scripts) and prev["version"]:
                    continue  # keep the richer result when files overlap
                rank, label, cmds = surface_for(name, num)
                if proto == "udp" and name == "snmp":
                    rank = 2
                scheme = "https" if (tunnel == "ssl" or name in ("https", "https-alt") or num in (443, 8443)) else "http"
                host["ports"][key] = {
                    "port": num, "proto": proto, "service": name, "version": version, "tunnel": tunnel,
                    "rank": rank, "label": label, "scripts": scripts,
                    "commands": [c.format(ip=addr, port=num, scheme=scheme) for c in cmds],
                    "searchsploit": f"searchsploit {s.get('product')} {(s.get('version', '').split(';')[0].split() or [''])[0]}".strip()
                    if s.get("product") and s.get("version") else ""}
            host["_hostscripts"] = host.get("_hostscripts", []) + [
                (sc.get("id"), text(sc)) for hs in h.findall("hostscript") for sc in hs.findall("script")]

    for host in hosts.values():
        found = []
        for key, p in sorted(host["ports"].items(), key=lambda kv: (kv[1]["proto"], kv[1]["port"])):
            found += check_scripts(p["scripts"], now, key)
            if p["service"] == "telnet" and p["tunnel"] != "ssl":
                found.append({"severity": "medium", "title": "Telnet in cleartext", "where": key, "script": "",
                              "evidence": p["version"] or "telnet"})
        found += check_scripts(host.pop("_hostscripts", []), now, "host")
        uniq = {}
        for f in found:
            uniq.setdefault((f["title"], f["where"]), f)
        host["findings"] = sorted(uniq.values(), key=lambda f: (SEV_ORDER[f["severity"]], f["where"]))
        for p in host["ports"].values():
            del p["scripts"]
        # A port with a high finding goes first, whatever its usual rank. SMB host scripts count for 139/445.
        def worst(p):
            keys = {f"{p['port']}/{p['proto']}"} | ({"host"} if p["label"] == "SMB" else set())
            return min([SEV_ORDER[f["severity"]] for f in host["findings"] if f["where"] in keys] or [9])
        host["ports"] = sorted(host["ports"].values(), key=lambda p: (0 if worst(p) == 0 else 1, p["rank"], p["port"]))
    return sorted(hosts.values(), key=lambda h: (min([SEV_ORDER[f["severity"]] for f in h["findings"]] or [9]),
                                                 min([p["rank"] for p in h["ports"]] or [9]), h["ip"]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--host", help="only this IP")
    a = ap.parse_args()
    hosts = [h for h in parse(a.files, a.host) if h["ports"]]
    if a.json:
        json.dump({"hosts": hosts}, sys.stdout, indent=2)
        print()
        return
    nf = sum(len(h["findings"]) for h in hosts)
    print(f"# Recon plan: {len(hosts)} host(s) with open ports, {nf} finding(s) from the scan itself\n")
    for h in hosts:
        name = f" ({', '.join(h['hostnames'])})" if h["hostnames"] else ""
        print(f"## {h['ip']}{name}" + (f" - {h['os']}" if h["os"] else ""))
        if h["findings"]:
            print("\n### Findings")
            for f in h["findings"]:
                print(f"- [{f['severity'].upper()}] {f['title']} ({f['where']})" + (f": {f['evidence']}" if f["evidence"] else ""))
        print("\n### Attack surface (best first)")
        for p in h["ports"]:
            v = f" {p['version']}" if p["version"] else ""
            print(f"\n**{p['port']}/{p['proto']} {p['label']}**{v}")
            for c in p["commands"]:
                print(f"- `{c}`")
            if p["searchsploit"]:
                print(f"- `{p['searchsploit']}`")
        print()


if __name__ == "__main__":
    main()
