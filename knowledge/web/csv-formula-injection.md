---
id: "web-csv-formula-injection"
domain: "web"
title: "CSV and spreadsheet formula injection in exports"
source_url: "https://owasp.org/www-community/attacks/CSV_Injection"
source_version: "OWASP CSV Injection / PayloadsAllTheThings CSV Injection / OWASP Top 10:2025"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1236"]
owasp_ids: ["A05:2025"]
asvs_chapters: ["V1"]
attack_ids: ["T1059"]
related_ids: ["web-command-code-injection", "data-export-lifecycle", "offensive-web-application-assessment"]
---
# CSV and spreadsheet formula injection in exports

## Control objective

An application that lets users supply data and later exports it as CSV or a spreadsheet can carry an attack to whoever opens the file. A cell that begins with `=`, `+`, `-`, `@`, or a tab or carriage return is read by Excel, LibreOffice and Google Sheets as a formula, which can call external data, run legacy macros, or trick the reader into a dangerous action (CWE-1236). The input is harmless to the web application and dangerous only in the recipient's spreadsheet, so a server-side injection scanner misses it. The objective is to find every export of user-controlled data and confirm each cell is neutralised.

## Architecture and review signals

- Any export (`text/csv`, `.xlsx`, download endpoints, report generators, admin exports) whose cells include fields users can set: names, descriptions, addresses, comments, support tickets.
- Export code that writes fields directly with a CSV writer and no cell sanitisation.
- Re-import flows that read such a file back and evaluate formulas.

## Defensive pattern

Prefix any cell that starts with a formula trigger (`= + - @`, tab, carriage return) with a single quote or a space, or wrap the value, so the spreadsheet treats it as text. Quote fields and escape embedded quotes and separators. Prefer a real spreadsheet library that offers a text cell type over hand-written CSV. Apply the same neutralisation on the server, not in client code, and document the exports that are reviewed.

## Verification

Submit a field beginning with `=HYPERLINK(...)` or `=1+1` through each input that reaches an export, download the file, and confirm the cell is stored as text (leading quote or neutralised), not as a live formula. Confirm every export path shares one sanitiser. Keep the evidence to the neutralised cell; do not include a working formula payload.

## Primary references

- [OWASP, CSV Injection](https://owasp.org/www-community/attacks/CSV_Injection)
- [OWASP WSTG, Testing for CSV Injection](https://owasp.org/www-project-web-security-testing-guide/)
- [MITRE CWE-1236: Improper Neutralization of Formula Elements in a CSV File](https://cwe.mitre.org/data/definitions/1236.html)
