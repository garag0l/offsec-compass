# offsec-compass 🧭

**Tell it what you're assessing — it points you to the right tool and how to run it.**

A single-page index and router for [@garag0l](https://github.com/garag0l)'s open-source security tools. Pick what you're working on (AWS review, IAM privesc, CloudTrail IR, MCP/AI-agent audit, network recon, skill integrity) and offsec-compass recommends the repo(s) to use, the exact commands, and — for the AWS tools — an in-browser runner you paste a read-only snapshot into.

### ▶ Live: **https://garag0l.github.io/offsec-compass/**

## Why

The tools span AWS trust/blast-radius, CloudTrail incident response, IAM privilege escalation, the MCP/AI-agent ecosystem, and network recon. If you don't already know which one fits, this chooses for you and hands you copy-paste commands.

## How the "run it for you" part works (and stays safe)

The AWS tools ([trustreach](https://github.com/garag0l/trustreach), [source-pivot](https://github.com/garag0l/source-pivot)) ship a **WebAssembly (Pyodide) browser UI** that runs the *actual* Python engine client-side. You generate an input snapshot with **one read-only command** — e.g.

```bash
aws iam get-account-authorization-details > gaad.json   # needs only ReadOnly/SecurityAudit
```

— and paste it into the runner. **The page never asks for or transmits your AWS credentials**; everything runs in your browser.

## The tools it routes to

| Area | Tool |
|------|------|
| AWS trust, vendor reach, secret blast-radius, AgentCore IAM | [trustreach](https://github.com/garag0l/trustreach) · [browser UI](https://garag0l.github.io/trustreach/) |
| AWS CloudTrail incident response (source→identity correlation) | [source-pivot](https://github.com/garag0l/source-pivot) · [browser UI](https://garag0l.github.io/source-pivot/) |
| AWS IAM privilege-escalation paths | [iam-privesc-finder](https://github.com/garag0l/iam-privesc-finder) |
| MCP SDK advisories / residual exposure | [mcp-sdk-audit](https://github.com/garag0l/mcp-sdk-audit) |
| Static rules for MCP server code | [semgrep-rules-mcp](https://github.com/garag0l/semgrep-rules-mcp) |
| Scanning exposed MCP servers | [nuclei-templates-mcp](https://github.com/garag0l/nuclei-templates-mcp) |
| MCP OAuth issuer verification | [mcp-issuer-check](https://github.com/garag0l/mcp-issuer-check) |
| Network / service recon triage | [nmap-recon-triage](https://github.com/garag0l/nmap-recon-triage) |
| Writing up pentest and bug bounty findings | [pentest-finding-writer](https://github.com/garag0l/pentest-finding-writer) |
| Agent-skill supply-chain integrity | [skills-lock](https://github.com/garag0l/skills-lock) |

## Run locally

It's a single static `index.html` — open it directly, or serve the folder:

```bash
python -m http.server -d . 8000   # then open http://localhost:8000
```

No build, no dependencies, no tracking.

## Authorized use only

offsec-compass only links and explains tools; the tools themselves are for systems you are authorized to test or defend. Use them accordingly.

## License

MIT — see [LICENSE](LICENSE). Built by [Murat Bekgi](https://muratbekgi.com).
