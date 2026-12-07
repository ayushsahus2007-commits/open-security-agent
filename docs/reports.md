# Findings and fixes reports

Open Security Agent produces two reports for a piece of software:

- **Findings report** — everything the analyzers found in one revision, with counts, severity, the types of problem in plain language, the files most affected, and each finding's location and fix.
- **Fixes report** — what changed between two revisions: fix rate, fixed, still open and new findings, progress by severity and by type, and for every fix the evidence that the code actually changed.

Both are single HTML files in the [project site](https://opensec.bernardoiannini.com/) design. They open offline, make no network request, run no script, print cleanly to PDF, and are available in English and Portuguese (`--lang pt`).

Live examples, generated from public intentionally vulnerable applications:

- [OWASP Juice Shop — findings](https://opensec.bernardoiannini.com/reports/juice-shop-findings.html) · [em português](https://opensec.bernardoiannini.com/reports/juice-shop-findings-pt.html)
- [dvpwa — fixes after one SQL injection fix](https://opensec.bernardoiannini.com/reports/dvpwa-fixes.html) · [em português](https://opensec.bernardoiannini.com/reports/dvpwa-fixes-pt.html)

## Run it on your software

```bash
pip install "open-security-agent[yaml]"

# 1. Assess the current revision. --out must be outside --scope.
open-security-agent assess --scope ./my-app --out ./reports/before --name "My App" --revision "$(git -C my-app rev-parse --short HEAD)"

# 2. Fix what the findings report lists, then assess the new revision.
open-security-agent assess --scope ./my-app --out ./reports/after --name "My App" --revision "$(git -C my-app rev-parse --short HEAD)"

# 3. Compare the two.
open-security-agent fixes-report --before reports/before/assessment.json --after reports/after/assessment.json --out reports/fixes-report.html
```

`assess` writes `assessment.json` and `findings-report.html` into `--out` and prints a short summary. Re-render the HTML in another language with `open-security-agent findings-report reports/before/assessment.json --out findings-pt.html --lang pt`.

To include results from scanners you already run, pass their exports: `--scanner trivy=trivy.json --scanner gitleaks=gitleaks.json`. Supported: Checkov, Gitleaks, Kubescape, Nuclei, OSV-Scanner and Trivy. Their findings appear with severity *Unrated*, because the import keeps the rule and location but not the scanner's own rating.

## What runs

| Analyzer | What it looks for |
| --- | --- |
| `route-audit` | Routes that change data or reach a record by ID with no authorization check while similar routes next to them have one (Python, Express, NestJS, Next.js). |
| `taint-slice` | Request data, route parameters and AI-tool arguments that reach SQL, shell commands, `eval`, unsafe deserialization, outbound HTTP, file paths or templates, across functions (Python) and within files (JavaScript/TypeScript). |
| `crypto-inventory` | Private keys in the repository, disabled TLS checks, unsafe JWT settings, weak keys and algorithms, and cryptography that needs a post-quantum migration. |
| `review-manifests` | Kubernetes workloads and cluster objects (privileged containers, root users, wildcard RBAC, exposed Secrets). |
| `skill-audit` | AI-agent skills, rules and MCP configuration only (`.claude`, `.cursor`, `skills/`, `AGENTS.md`, `mcp.json`, …): download-and-run steps, hidden instructions, unpinned launchers. |
| `sigma-check` | Sigma detection rules, when the repository has any. |
| `discover` | The technology stack, shown in the report header. |

Tests, documentation, translations, lockfiles, vendored and built files are skipped where they would only add noise.

## Reading the numbers

- **Findings to act on** counts every finding except *Planning* items. Planning items are post-quantum migration candidates: safe today, but on the NIST IR 8547 retirement path (2030–2035).
- **Severity** is the analyzer's rating. *High* means untrusted data reaches a dangerous operation without a matching sanitizer, a route lacks the guard its neighbours have, or a secret is exposed. *Low* includes flows that pass a sanitizer for that category and outdated algorithms whose use needs checking (an MD5 cache key is harmless).
- **Fix these first** lists the three types with the highest severity and count, with what they mean and how to fix them.
- **What was analysed** shows every analyzer, how many files it read and whether it finished. An incomplete analyzer is also reported on the command line.

## How a fix is counted

Every finding has an identifier built from what it is and where it is (file, route, function chain, algorithm), not from its line number. Adding or moving code does not make a finding look fixed or new.

When a finding from the first assessment is missing from the second:

- its file changed → **fixed** (*code changed*);
- its file was deleted → **fixed** (*file removed*);
- its file is byte-for-byte identical → listed under *Not detected any more, but the file did not change* and **not** counted as fixed, because the difference comes from the analyzers, not the code.

The fix rate is fixed findings divided by findings to act on in the first assessment. The report warns when the two assessments name different software, ran different analyzers or toolkit versions, or did not finish.

## What the reports contain

Locations (relative path and line), types, severity, CWE, counts and fix guidance. They never contain source code, secret values, hostnames or IP addresses. The HTML sets a Content Security Policy that blocks every external request.

## Limits

The analyzers read source code; they do not run it. A finding is a candidate with a location to review, not proof that an attack succeeds against the deployed system, and an empty report does not prove the software is safe. The [static benchmark](case-studies/static-access-control-and-taint.md) lists what the analyzers find and miss on public applications. Confirm each finding at its location and cover the fix with a regression test.
