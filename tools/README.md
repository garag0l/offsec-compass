# Vendored tool scripts

These are copies of the Python scripts from the individual tool repos, vendored here so the
console on the main page is self-contained and loads them from the same origin (GitHub Pages)
instead of fetching across origins at runtime. Each is standard-library-only and offline.

| File | Source repo |
|---|---|
| `jwt_check.py` | [jwt-security-tester](https://github.com/garag0l/jwt-security-tester) |
| `cvss.py` | [pentest-finding-writer](https://github.com/garag0l/pentest-finding-writer) |
| `lint_finding.py` | [pentest-finding-writer](https://github.com/garag0l/pentest-finding-writer) |
| `sigma_from_text.py` | [sigma-rule-writer](https://github.com/garag0l/sigma-rule-writer) |
| `parse_openapi.py` | [api-security-test-planner](https://github.com/garag0l/api-security-test-planner) |
| `iam_privesc.py` | [iam-privesc-finder](https://github.com/garag0l/iam-privesc-finder) |
| `nmap_triage.py` | [nmap-recon-triage](https://github.com/garag0l/nmap-recon-triage) |

The source repo is the canonical version. Each script is run here exactly as its CLI runs it
(the page sets `sys.argv` and calls the module's `main()`), so behaviour matches the tool.

To refresh a copy, replace the file with the current version from its source repo. These copies
carry no local edits.
