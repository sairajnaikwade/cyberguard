# Contributing to CyberGuard

## Report a bug

Include the commit or branch, operating system, Python version, and whether you used Docker or a local environment. Describe what you expected and what happened. Give a minimal example using fictional data.

For example, if a CSV export drops a field, include a fabricated input row and the expected CSV header. Remove personal information, hostnames, addresses, credentials, and real security findings from logs and screenshots.

For a security issue in CyberGuard itself, use GitHub's private vulnerability reporting option if available. Otherwise follow the [private reporting instructions](SECURITY.md). Do not post sensitive details in a public issue.

## Submit a change

1. Follow the [setup instructions](README.md#installation--setup) and create a topic branch from `main`.
2. Keep each pull request focused on one change. For a bug fix, add a regression test that fails before the fix and passes afterward.
3. Use synthetic fixtures and mock external services. Tests should never depend on live targets, real credentials, or sending email.
4. From the repository root, run the same test command as [CI](.github/workflows/ci.yml).

```sh
python -m pytest --cov=. --cov-report=term-missing --cov-report=xml tests/
```

In your pull request, explain the user-visible effect, link any related issue, and list the checks you ran. Mention any checks you could not run. For documentation changes, check links and preview the Markdown.
