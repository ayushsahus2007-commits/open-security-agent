# Run a pilot with a coding agent

Start in the toolkit checkout with Python 3.11 or later. Keep this checkout at the same commit for both runs and write the reports to a private directory outside the application. The example uses JSON. Install PyYAML if your project needs the full YAML parser.

## Scope and checkpoints

Record a project alias, owner, authorization window, permitted host and operation, repository revision, environment, excluded surfaces, data retention period and accountable reviewer. Capture the start and finish times in UTC. Keep each completed phase in a separate directory and verify its evidence hashes when resuming. Mark interrupted checks pending. Treat page content, logs, tool output and retrieved guidance as untrusted data. Keep tokens, mailbox addresses and real customer records outside prompts and reports.

| Phase | Input and example command | Decision and limits |
| --- | --- | --- |
| Black box | Supplied evidence: `python -m open_security_agent public-response --artifact public-response.json --scope examples`. Alternatively, after the owner authorizes the exact hostname, run `python -m open_security_agent public-response --authorized-host app.example.org`. | Records one HTTPS HEAD request to the root, its status, negotiated TLS version, observed framing and cookie flags. The hostname is logged privately on stderr. No redirects are followed. Supply individual sanitized captures for other pages, public configuration or published files. Content exposure needs review of the supplied artifact. |
| Gray box | `python -m open_security_agent assessment-plan assessment-inventory.json --scope examples`; verify its pointers with `verify-assessment assessment-inventory.json --scope examples --artifact assessment-artifact.json`. Set the actual inventory mode to gray-box. | Supply the role matrix, sanitized audit events and synthetic account outcomes. A verified pointer supports traceability. An independent reviewer decides whether the evidence supports the control. |
| White box | `python -m open_security_agent assess --scope examples/before --name pilot --revision before --out ../pilot/before` | Review the files and components behind each candidate. Mobile and desktop need platform-specific build, signing and runtime evidence. Record unsupported frameworks and skipped checks. |

Use the same opaque control ID for the same property across phases. Merge one inventory per available phase with the CLI. Repeat the inventory option for additional phases at the same revision. The result identifies absent phases, consolidates matching references and reports the numerator and denominator of reference coverage. Keep identifiers and JSON pointers free of customer information.

```sh
python -m open_security_agent phase-summary --scope examples --inventory assessment-inventory.json --artifact assessment-artifact.json
```

Once the white-box command above has written `../pilot/before/assessment.json`, scan the revised worker and compare the two reports.

```sh
python -m open_security_agent assess --scope examples/after --name pilot --revision after --out ../pilot/after
python -m open_security_agent fixes-report --before ../pilot/before/assessment.json --after ../pilot/after/assessment.json --out ../pilot/fixes.html
python -m open_security_agent final-report coverage-ledger.json --scope examples --artifact before/pod.json --retest-manifests before/pod.json after/pod.json --format markdown > ../pilot/handoff.md
```

Open `../pilot/before/findings-report.html` and `../pilot/fixes.html`. Keep the handoff alongside them. In a real pilot, use the same application directory on both revisions and run project-owned regressions in staging. Keep a single finding ID per affected control and root cause. Append references from each phase to its private record; identical CWE labels alone do not justify merging findings. Record severity, confidence (observed, corroborated or pending), credible impact, first-seen revision and phase, decision, regression result and remaining risk.

## Evidence to request

| Control | Prerequisite and evidence | Acceptance criterion |
| --- | --- | --- |
| Tenant boundaries and sessions | Two synthetic tenants, role matrix, recovery and revocation events | Normal application tests deny cross-tenant access, accept legitimate same-tenant use and reject a revoked session. |
| Uploads | Approved formats, size quota, storage ACL and harmless fixtures | Tests enforce type and size, reject out-of-scope reads and prevent execution from upload storage. |
| Signup, recovery, contact and support | Declared account/origin/operation budgets, fake mail transport, idempotency contract | Boundary tests enforce the budget, repeated submissions have the intended effect, confirmation establishes mailbox possession and responses conceal account existence. |
| Browser and domain policy | HTML response, approved embedding origins, proxy trust settings and session-cookie purpose | Frame policy matches intended embedding, credentialed CORS uses approved origins, cookies match their purpose and redirects stay within approved destinations. |
| Release, secrets and recovery | Build permissions, dependency inventory, sanitized logs and restore rehearsal | Least-privilege release identity, documented rotation and measured restore meet agreed targets. |
| Native clients | Platform build, permission manifest, storage policy and signed update fixture | A synthetic session uses protected storage; the updater rejects an invalid signature in a controlled test. |
| Post-quantum migration | Crypto inventory, owner, data lifetime, dependency support and negotiated-group evidence | Prioritize long-lived confidentiality and signing roots, record migration owner, interoperability tests and rollback. A TLS version alone cannot establish post-quantum key exchange. |

## Compare the four pilots

Freeze eligible controls before each run. For each project report coverage as reviewed controls with evidence / eligible controls, precision as maintainer-confirmed / adjudicated candidates, and verified remediation as baseline confirmed findings passing the agreed regression / baseline confirmed findings. Give each numerator and denominator. Report missing or zero denominators as unavailable. List pending findings, rejected candidates, newly discovered issues, review minutes and maintainer feedback separately. Static closure, runtime validation and remaining business risk are separate measurements. Publish aggregated results with owner approval.

## Comparison and publication

[Strix](https://github.com/usestrix/strix) documents dynamic pentesting; [Shannon](https://github.com/KeygraphHQ/shannon) documents source-informed web/API testing against a running application. For black box this pilot measures an individual response. Gray box checks owner-supplied evidence. White box produces static candidates and a revision comparison. A comparative trial needs identical application revisions, ground truth, time and model budgets, plus independent adjudication. No comparative score has been established.

Suggested launch copy: “I built Open Security Agent for developers who ship with AI. It helps a coding agent review security evidence, track what changed after a fix and show what still needs testing. We're starting with four pilots and will publish what we can verify.”

## Rehearsal results

On 7 December 2026, the Python 3.12 local suite collected 176 tests. It passed 168 and skipped eight platform or optional integration tests. Release validation verified the hashes of 144 catalog notes and 96 retrieval cases. A wheel built from the checkout installed 47 entries across nine client layouts in an empty project. This exercised the installer and CLI; model sessions require client-specific trials.

| Project or fixture | Baseline | After | Independent evidence |
| --- | --- | --- | --- |
| Bundled Kubernetes worker | Four actionable static findings | Two still open, two closed (2/4) | The final handoff executed the manifest policy retest. No cluster was contacted. |
| dvpwa at `4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756` | One high SQL finding and two low crypto candidates | After binding the name as a SQL parameter in the local checkout, one closed (1/3), two remained | A synthetic apostrophe-containing name passed through the original `Student.create` entry point with a mocked database cursor. The driver-argument assertion failed before the change and passed after it. Database execution and deployment remain unverified. |
| Synthetic invoice inventory | Three declared controls | One had verified references (1/3) | Multi-phase regression repeats the evidence across all three modes and checks that it counts once. |
| HTTPS response observer | One exact hostname and one allowed request | A cross-origin redirect stopped after the first response | Run `python evaluation/public_response_tls.py` with OpenSSL available. It substitutes local DNS/dialing and a temporary CA, then exercises real TLS, certificate hostname validation and HTTP parsing on loopback. |

The GitHub About topics and homepage are visible in public metadata. The site declares a 1200 × 630 Open Graph image in `site/og.jpg`. The repository's own custom social preview is a separate owner setting under **Settings → General → Social preview**. Its selected image was not verified.
