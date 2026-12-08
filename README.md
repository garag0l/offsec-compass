# offsec-compass 🧭

**Paste what you're holding — a token, a scan, an IAM snapshot, a spec, a vector, a hunch — and it runs the right tool, in your browser.**

A single-page console, router and index for [@garag0l](https://github.com/garag0l)'s open-source security tools. Paste input into the console and it detects the type and runs the matching tool in-browser; or pick one or more jobs and it recommends the tools; or browse the full catalog.

### ▶ Live: **https://garag0l.github.io/offsec-compass/**

## The console

Paste a JWT, an nmap XML, an `aws iam get-account-authorization-details` snapshot, an OpenAPI/Swagger spec (JSON or YAML), a CVSS vector, a Sigma detection idea, or a finding to lint. The page detects which tool fits (you can override it) and runs it.

Seven of the tools are standard-library Python with no network calls, so they run **entirely in your browser** through a Python runtime compiled to WebAssembly ([Pyodide](https://pyodide.org)):

| Input | Tool | Runs |
|---|---|---|
| JWT | [jwt-security-tester](https://github.com/garag0l/jwt-security-tester) | in-browser |
| CVSS vector | [pentest-finding-writer](https://github.com/garag0l/pentest-finding-writer) (cvss) | in-browser |
| OpenAPI / Swagger spec | [api-security-test-planner](https://github.com/garag0l/api-security-test-planner) | in-browser |
| `get-account-authorization-details` JSON | [iam-privesc-finder](https://github.com/garag0l/iam-privesc-finder) | in-browser |
| nmap XML | [nmap-recon-triage](https://github.com/garag0l/nmap-recon-triage) | in-browser |
| A written finding | [pentest-finding-writer](https://github.com/garag0l/pentest-finding-writer) (lint) | in-browser |
| A detection idea | [sigma-rule-writer](https://github.com/garag0l/sigma-rule-writer) | in-browser |
| Raw testing notes | [pentest-finding-writer](https://github.com/garag0l/pentest-finding-writer) | builds a Claude prompt |

**Your input never leaves the page.** It is processed by the in-browser runtime. The only things fetched over the network are the runtime itself (from a CDN) and the tool source under [`tools/`](tools/) in this repo — never your data. The tools that need a language model to write prose (the full finding, the full API test plan) hand you a ready-to-paste prompt instead of pretending to run it.

## Jobs and catalog

If you'd rather start from the task, pick one or more jobs (AWS review, IAM privesc, CloudTrail IR, MCP/AI-agent audit, network recon, API test, tokens, reporting, detection engineering, skill integrity) and the page lists the recommended tools, with a button to run them in the console or open their browser UI. The full catalog lists every tool.

The AWS blast-radius and CloudTrail tools ([trustreach](https://github.com/garag0l/trustreach), [source-pivot](https://github.com/garag0l/source-pivot)) have their own WebAssembly UIs; you generate an input snapshot with **one read-only command** and paste it in. The page never asks for or transmits AWS credentials.

## Run locally

It's a static site. Serve the folder (so the console can fetch the vendored tool source):

```bash
python -m http.server -d . 8000   # then open http://localhost:8000
```

No build step. The `tools/` directory holds copies of the Python scripts from the tool repos, vendored so the page is self-contained; see [`tools/README.md`](tools/README.md).

## Authorized use only

offsec-compass runs read-only analysis tools on input **you** provide; the tools themselves are for systems you are authorized to test or defend. The AWS tools work on a snapshot you generate with a read-only command; the page never sees live credentials.

## License

MIT — see [LICENSE](LICENSE). Built by [Murat Bekgi](https://muratbekgi.com).
