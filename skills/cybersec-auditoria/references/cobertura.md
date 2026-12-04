# Coverage record and findings

Record the revision and list the surfaces before review. Mark each surface as `reviewed`, `pending`, or `out-of-scope` and give a reason. Pending surfaces stay in the denominator. Treat earlier evidence as historical until the current revision is checked.

Record each finding's location, security property, assumptions, contextual risk, and proposed fix. Use `confirmed`, `needs-validation`, or `dismissed`. Confirmation needs inspectable evidence on a reviewed surface. Production effects require evidence from the corresponding environment.

## Local format

```json
{
  "revision": "fixture-local",
  "surfaces": [
    {"id": "login", "status": "reviewed", "reason": "Reviewed the session service and its tests."},
    {"id": "consumer", "status": "pending", "reason": "The consumer manifest still needs review."}
  ],
  "findings": [
    {"id": "A-01", "surface": "consumer", "status": "needs-validation", "reason": "The effective policy revision is unavailable."}
  ]
}
```

From the skill directory, run `python3 scripts/validar_registro.py /path/to/record.json`. The validator checks references and statuses, then prints coverage counts.
