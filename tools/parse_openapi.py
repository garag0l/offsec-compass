#!/usr/bin/env python3
"""Inventory an OpenAPI 3 / Swagger 2 spec and flag endpoints worth testing first.

Usage:
  python3 parse_openapi.py spec.yaml            # Markdown table
  python3 parse_openapi.py spec.json --json     # JSON for further processing

Flags (each maps to an OWASP API Security Top 10 2023 category):
  OBJ   object reference: any path parameter, or an ID-like query parameter (API1 BOLA)
  AUTH  endpoint declares no security requirement (API2 / API5)
  PROP  request body has privileged-looking fields (API3 BOPLA / mass assignment)
  LIMIT pagination/size params, bulk operations, or a guessable POST like login/OTP/reset
        that needs rate limiting (API4 resource consumption, brute force)
  ADMIN admin/internal-looking route or write method on a sensitive noun (API5 BFLA)
  FLOW  business-flow verbs: checkout, transfer, coupon, vote... (API6)
  URL   parameter that takes a URL/host (API7 SSRF)
  FILE  file upload (API8 misconfig / unsafe handling)
  DEPR  marked deprecated, a beta/legacy route, or an older version of a route that also
        exists in a newer version (API9 inventory)
"""
import json, re, sys, pathlib

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

METHODS = ["get", "post", "put", "patch", "delete"]
ID_RE = re.compile(r"(^id$|_id$|Id$|^uuid$|guid|^key$|account|user|order|invoice|doc)", re.I)
PRIV_RE = re.compile(r"^(role|roles|is_?admin|admin|permissions?|scope|owner_?id|user_?id|account_?id|price|amount|balance|credit|discount|status|verified|is_?verified|plan|tier)$", re.I)
LIMIT_RE = re.compile(r"^(limit|size|page_?size|per_?page|count|max|top|batch|bulk)$", re.I)
URL_RE = re.compile(r"(url|uri|callback|webhook|redirect|return_?to|^next$|endpoint|host|image_?url|feed|_api$|^api_?(base|server)|server|target|dest(ination)?$|proxy)", re.I)
REPEAT_RE = re.compile(r"(repeat|retries|retry|times|iterations|depth|concurrency|threads)", re.I)
ADMIN_RE = re.compile(r"/_?(admin|internal|manage|management|debug|ops|staff|superuser|config|actuator|metrics|env|setup|install|init|seed|createdb|backup|console)(/|$)", re.I)
BRUTE_RE = re.compile(r"(login|signin|sign-in|otp|2fa|mfa|verify|password|forget|forgot|reset|token|pin|coupon|redeem)", re.I)
VER_RE = re.compile(r"/v(\d+(?:\.\d+)?)(?=/)", re.I)
FLOW_RE = re.compile(r"(checkout|purchase|transfer|withdraw|redeem|coupon|vote|signup|register|invite|reset|otp|refund|booking|reserve)", re.I)


def load(path: str) -> dict:
    text = pathlib.Path(path).read_text()
    if path.endswith((".yaml", ".yml")):
        if yaml is None:
            sys.exit("PyYAML is needed for YAML specs: pip install pyyaml")
        return yaml.safe_load(text)
    return json.loads(text)


def deref(spec: dict, obj):
    seen = 0
    while isinstance(obj, dict) and "$ref" in obj and seen < 20:
        ref = obj["$ref"]
        if not ref.startswith("#/"):
            return {}
        node = spec
        for part in ref[2:].split("/"):
            node = node.get(part, {}) if isinstance(node, dict) else {}
        obj, seen = node, seen + 1
    return obj or {}


def schema_props(spec, schema, depth=0):
    schema = deref(spec, schema)
    props = dict(schema.get("properties", {}))
    for key in ("allOf", "oneOf", "anyOf"):
        for sub in schema.get(key, []) if depth < 4 else []:
            props.update(schema_props(spec, sub, depth + 1))
    if schema.get("type") == "array" and depth < 4:
        props.update(schema_props(spec, schema.get("items", {}), depth + 1))
    return props


def body_fields(spec, op):
    if "requestBody" in op:  # OpenAPI 3
        rb = deref(spec, op["requestBody"])
        fields, files = set(), False
        for ctype, media in rb.get("content", {}).items():
            props = schema_props(spec, media.get("schema", {}))
            fields |= set(props)
            if "multipart" in ctype or any(deref(spec, p).get("format") == "binary" for p in props.values()):
                files = True
        return fields, files
    fields, files = set(), False  # Swagger 2
    for p in op.get("parameters", []):
        p = deref(spec, p)
        if p.get("in") == "body":
            fields |= set(schema_props(spec, p.get("schema", {})))
        if p.get("in") == "formData":
            fields.add(p.get("name", ""))
            files = files or p.get("type") == "file"
    return fields, files


def inventory(spec: dict) -> list:
    global_sec = spec.get("security")
    rows = []
    # Highest version seen for each route shape, so /v1/x is only "old" when /v2/x exists.
    newest = {}
    for path in (spec.get("paths") or {}):
        m = VER_RE.search(path)
        if m:
            key = VER_RE.sub("/vX", path)
            newest[key] = max(newest.get(key, 0), float(m.group(1)))
    for path, item in (spec.get("paths") or {}).items():
        item = deref(spec, item)
        shared = [deref(spec, p) for p in item.get("parameters", [])]
        for m in METHODS:
            if m not in item:
                continue
            op = deref(spec, item[m])
            params = shared + [deref(spec, p) for p in op.get("parameters", [])]
            names = {p.get("name", "") for p in params if p.get("in") in ("path", "query")}
            names |= set(re.findall(r"{([^}]+)}", path))
            fields, files = body_fields(spec, op)
            sec = op.get("security", global_sec)
            flags = []
            if re.search(r"{[^}]+}", path) or any(ID_RE.search(n) for n in names):
                flags.append("OBJ")
            if not sec or sec == [{}] or {} in (sec or []):
                flags.append("AUTH")
            if any(PRIV_RE.match(f) for f in fields):
                flags.append("PROP")
            if any(LIMIT_RE.match(n) for n in names) or re.search(r"(bulk|batch|export)", path, re.I) or (m == "post" and BRUTE_RE.search(path)) or any(REPEAT_RE.search(f) for f in fields):
                flags.append("LIMIT")
            if ADMIN_RE.search(path) or (m in ("put", "patch", "delete") and re.search(r"/(users|accounts)(/v[\d.]+)?/{[^}]+}/?$|/(roles?|permissions?)(/|$)", path, re.I)):
                flags.append("ADMIN")
            if FLOW_RE.search(path) or FLOW_RE.search(op.get("operationId", "") or ""):
                flags.append("FLOW")
            if any(URL_RE.search(n) for n in names | fields):
                flags.append("URL")
            if files:
                flags.append("FILE")
            vm = VER_RE.search(path)
            older = bool(vm) and float(vm.group(1)) < newest.get(VER_RE.sub("/vX", path), 0)
            if op.get("deprecated") or older or re.search(r"/v0/|/beta/|/legacy/|/old/", path, re.I):
                flags.append("DEPR")
            rows.append({
                "method": m.upper(), "path": path, "operationId": op.get("operationId", ""),
                "auth": "none declared" if "AUTH" in flags else ",".join(sorted({k for s in sec for k in s})) if sec else "",
                "params": sorted(names), "body": sorted(fields), "flags": flags,
            })
    rows.sort(key=lambda r: (-len(r["flags"]), r["path"], r["method"]))
    return rows


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: parse_openapi.py spec.(json|yaml) [--json]")
    spec = load(sys.argv[1])
    rows = inventory(spec)
    if "--json" in sys.argv:
        print(json.dumps(rows, indent=2))
        return
    title = (spec.get("info") or {}).get("title", "API")
    print(f"# {title}: {len(rows)} operations\n")
    print("| Method | Path | Auth | Flags | Params | Body fields |")
    print("|---|---|---|---|---|---|")
    for r in rows:
        print(f"| {r['method']} | `{r['path']}` | {r['auth'] or '-'} | {' '.join(r['flags']) or '-'} | {', '.join(r['params']) or '-'} | {', '.join(r['body']) or '-'} |")


if __name__ == "__main__":
    main()
