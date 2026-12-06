# Publish Open Security Agent to PyPI

The maintainer needs a PyPI account. In [PyPI Publishing](https://pypi.org/manage/account/publishing/), add a pending GitHub Trusted Publisher with these values.

| Field | Value |
| --- | --- |
| PyPI project name | `open-security-agent` |
| Owner | `iannini25` |
| Repository | `open-security-agent` |
| Workflow filename | `publish-pypi.yml` |
| Environment name | `pypi` |

In the repository, configure the `pypi` environment for deployments from `main`. Once the publisher is registered, run **Actions → Publish to PyPI → Run workflow** on `main` and enter the version in `pyproject.toml`. The build job checks both distributions and installs the resulting wheel. The publish job receives a short-lived OIDC credential from PyPI.

After a successful run, verify from a clean environment outside the checkout.

```bash
pip install open-security-agent
open-security-agent search "SQL injection"
```

Before the first PyPI release, use `uvx --from git+https://github.com/iannini25/open-security-agent.git@v0.5.0 open-security-agent demo`.
