# Contributing

Choose an observable security property and say which component owns it. A good first contribution pairs a short source-backed note with a synthetic fixture where the rule applies and one where it should stay quiet.

1. Use a topic branch. Keep role briefs and matching native agent definitions in sync. Run the adapter consistency test after edits.
2. For catalog changes, add an original Markdown note in knowledge/ or architecture/, cite a primary source, then run `python3 -m open_security_agent index`. Commit the updated index. If an upstream text has separate reuse conditions, link it and write an original note.
3. Run `python3 -m unittest discover -s tests -v` and `python3 evaluation/benchmark.py`. For MCP or browser changes install the optional requirements. For browser tests set `OPEN_SECURITY_AGENT_TEST_BROWSER=1` and install Chromium through Playwright.
4. In the pull request, describe the input, expected result, actual result, false positives and limits. Use synthetic data. Put private reports and credentials outside Git history.

The project welcomes engineering reviews, tests, docs and translations. Use [SECURITY.md](SECURITY.md) for vulnerability reports.
