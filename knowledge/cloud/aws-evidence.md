# AWS Access Analyzer triage and evidence handoff

## Choose the input by the question

Use external-access analyzer output to review resource policies against the analyzer’s trust boundary. Use inventory to check which accounts, regions and assets the team owns. Use IaC policy checks to evaluate a proposed change. Use incident records for conclusions about events that actually occurred. Each source answers a different question.

| Question | Candidate evidence | Suggested layer |
| --- | --- | --- |
| Is an external grant an approved integration? | IAM Access Analyzer plus the resource policy, exception and owner | Security Review |
| Does a new policy change a security property? | Policy diff and the team's IaC checks | Yellow Team and Security Builder |
| Would the owner see a recurrence? | Expected event, routing and sample alert | Blue Team |
| Did the approved change take effect? | Fresh analyzer export and effective configuration | Purple Team and Green Team |

## Import a local export

Run `python3 -m open_security_agent aws-findings examples/aws-findings.json` to try the synthetic data. For your own account use an existing JSON export from the AWS CLI `list-findings` operation for an external-access analyzer. The importer preserves the finding ID, original array position, upstream status, visibility indicator and input hash. Resource identifiers, principals, raw actions and conditions remain in the original export. Keep raw evidence and any generated report with real finding IDs private.

The importer does not query AWS. A continuation token signals that the export may be incomplete. Its absence does not establish coverage. An active finding needs review even when the service reports that it is not public. A specific external principal may still have access. Archived and resolved records remain historical. Confirm account and region scope, intended external principal and resource owner before scheduling a change.

[AWS CLI ListFindings](https://docs.aws.amazon.com/cli/latest/reference/accessanalyzer/list-findings.html) · [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html)
