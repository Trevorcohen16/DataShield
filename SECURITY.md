# Security Policy

DataShield is early-stage software and is not suitable for production security enforcement.

## Reporting a vulnerability

Do not disclose exploitable vulnerabilities in public issues. Use GitHub's private security advisory reporting feature. Include affected version/commit, impact, reproduction steps, and mitigation where possible. Never include real customer data or live credentials.

## Security expectations

- Never log raw submitted text or secret values.
- Treat all submitted content as untrusted.
- Enforce request-size limits and timeouts.
- Keep credentials out of source control.
- Use TLS in deployed environments.
- Apply least privilege to database and storage credentials.
- Review dependencies and licenses before release.

Detection can produce false positives and false negatives. A clean scan does not prove content is safe. DataShield must not be the only security control protecting sensitive information.
