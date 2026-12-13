# Security Policy

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability, exposed credential, private identifier, or unsafe deployment detail.

Use GitHub's private vulnerability-reporting feature when it is available. Otherwise, contact the maintainer through the private contact method listed on the GitHub profile.

Include the affected file or component, reproduction conditions, expected impact, and any recommended mitigation. Do not include live credentials, private addresses, personal data, or exploit material in public evidence.

## Supported state

Security fixes target the current default branch. Historical releases and archived repositories are preserved for portfolio context and are not guaranteed to receive fixes.

## Redeployment gate

The historical implementation is not approved for redeployment until the findings in [MODERNIZATION.md](MODERNIZATION.md) are resolved and validated. Do not expose it publicly. Require authenticated private HTTPS, scoped network access and least privilege.
