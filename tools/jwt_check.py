#!/usr/bin/env python3
"""Check a JWT for the weaknesses a pentester tests, using only the standard library.
For authorized testing of tokens you own or are permitted to assess.

Usage: python3 jwt_check.py <token> [--secret-wordlist FILE] [--json]
Reads the token from the argument, or from stdin if the argument is '-'.
"""
import argparse, base64, hashlib, hmac, json, sys, time

# A short built-in list of secrets that show up constantly in real HS256 tokens.
COMMON_SECRETS = [
    "secret", "password", "123456", "changeme", "key", "jwt", "jwtsecret", "jwt_secret",
    "your-256-bit-secret", "your_jwt_secret", "mysecret", "supersecret", "admin", "test",
    "secretkey", "s3cr3t", "token", "qwerty", "letmein", "default", "example_key",
]


def b64url_decode(part: str) -> bytes:
    pad = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(part + pad)


def crack_hs(signing_input: bytes, signature: bytes, alg: str, words):
    algo = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    for w in words:
        mac = hmac.new(w.encode(), signing_input, algo).digest()
        if hmac.compare_digest(mac, signature):
            return w
    return None


def check(token: str, extra_words=None):
    findings = []
    add = lambda sev, id_, msg: findings.append({"severity": sev, "id": id_, "detail": msg})

    parts = token.strip().split(".")
    if len(parts) < 2:
        return [{"severity": "error", "id": "not-a-jwt", "detail": "A JWT has at least a header and a payload separated by dots."}]

    try:
        header = json.loads(b64url_decode(parts[0]))
    except Exception:
        return [{"severity": "error", "id": "bad-header", "detail": "The header is not valid base64url JSON."}]
    try:
        payload = json.loads(b64url_decode(parts[1])) if parts[1] else {}
    except Exception:
        payload = {}
        add("low", "opaque-payload", "The payload is not JSON this tool can read; checks on claims are skipped.")

    alg = str(header.get("alg", ""))
    sig = b64url_decode(parts[2]) if len(parts) > 2 and parts[2] else b""

    # 1. alg:none family
    if alg.lower() == "none":
        add("critical", "alg-none", "alg is \"none\": the server may accept this token with no signature at all. Forge any claims and drop the signature.")
    # 2. empty signature with a real alg
    elif len(parts) < 3 or not parts[2]:
        add("high", "empty-signature", f"alg is {alg} but the signature is empty. If the server doesn't verify, the token is unauthenticated.")

    # 3. weak HMAC secret
    if alg in ("HS256", "HS384", "HS512") and sig:
        words = COMMON_SECRETS + (extra_words or [])
        signing_input = (parts[0] + "." + parts[1]).encode()
        hit = crack_hs(signing_input, sig, alg, words)
        if hit is not None:
            add("critical", "weak-secret", f"The {alg} secret is \"{hit}\" (recovered from a wordlist). Anyone with it can mint valid tokens for any user.")

    # 4. kid header injection surface
    if "kid" in header:
        kid = str(header["kid"])
        if any(c in kid for c in ["/", "\\", "..", "'", "\"", ";", "`", "$("]):
            add("medium", "kid-injection", f"kid contains path/quote characters ({kid!r}); test it for path traversal, SQLi and command injection in key lookup.")
    # 5. jku/x5u point to attacker-controllable key sources
    for h in ("jku", "x5u"):
        if h in header:
            add("medium", f"{h}-header", f"{h} tells the server where to fetch the key ({header[h]!r}); if the host isn't allow-listed, point it at a key you control.")

    # 6. expiry claims
    now = int(time.time())
    if "exp" not in payload:
        add("medium", "no-exp", "No exp claim: the token never expires, so a stolen one is valid forever.")
    elif isinstance(payload.get("exp"), (int, float)):
        if payload["exp"] < now:
            add("info", "expired", f"Token expired at {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(payload['exp']))}. A server that still accepts it is not checking exp.")
    if isinstance(payload.get("nbf"), (int, float)) and payload["nbf"] > now:
        add("info", "not-yet-valid", "nbf is in the future; the token is not valid yet.")

    # 7. sensitive data in the payload (it is only base64, not encrypted)
    SENSITIVE = ("password", "passwd", "pwd", "secret", "api_key", "apikey", "private_key", "ssn", "credit_card")
    leaked = [k for k in payload if any(s in k.lower() for s in SENSITIVE)]
    if leaked:
        add("low", "payload-leak", f"The payload is readable by anyone and contains sensitive-looking claims: {', '.join(leaked)}.")

    if not findings:
        add("ok", "no-issues", "No obvious weaknesses from static inspection. Still test alg confusion and signature verification against the live server.")
    return findings


SEV_ORDER = {"error": 0, "critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5, "ok": 6}


def main():
    ap = argparse.ArgumentParser(description="Static checks for a JWT, for authorized testing.")
    ap.add_argument("token", help="the JWT, or - to read from stdin")
    ap.add_argument("--secret-wordlist", help="file of extra HMAC secrets to try, one per line")
    ap.add_argument("--json", action="store_true", help="output JSON")
    a = ap.parse_args()
    token = sys.stdin.read().strip() if a.token == "-" else a.token
    extra = []
    if a.secret_wordlist:
        with open(a.secret_wordlist, encoding="utf-8", errors="ignore") as f:
            extra = [line.strip() for line in f if line.strip()]
    findings = sorted(check(token, extra), key=lambda x: SEV_ORDER.get(x["severity"], 9))
    if a.json:
        print(json.dumps(findings, indent=2))
        return
    label = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO", "ok": "OK", "error": "ERROR"}
    for f in findings:
        print(f"[{label.get(f['severity'], f['severity'].upper())}] {f['id']}: {f['detail']}")


if __name__ == "__main__":
    main()
