# Security Policy

## Supported versions

Security fixes are currently intended for the latest published release. The project is preparing its first public release, so no older public release series is currently designated as supported. Supported runtime versions are CPython 3.11–3.13; see [PACKAGING.md](PACKAGING.md).

## Reporting a vulnerability

Please do not report exploitable vulnerabilities in public issues, discussions, or chat messages. Once the repository is published, use GitHub's **Report a vulnerability** action (a private security advisory) for the Bastion repository. The repository owner must enable private vulnerability reporting in the repository's **Settings → Security → Private vulnerability reporting** before release.

Include the affected version or commit, platform/runtime, steps to reproduce, security impact, and any suggested mitigation. Do not include real DNS history, client identifiers, credentials, API keys, database files, cookies, or session secrets in a report. Use synthetic examples wherever possible.

The private GitHub reporting channel is a release prerequisite. Until it is enabled and verified on the public repository, there is no confirmed private reporting contact; do not publish a release that claims otherwise.

## Response

The maintainer will review reports, assess severity and affected versions, and coordinate a fix and disclosure with the reporter. No response-time or remediation-time guarantee is currently offered. Please allow reasonable time for investigation and avoid public disclosure while a report is being handled.

## Deployment notes

Keep the DNS listener and dashboard restricted to trusted networks. The dashboard's built-in server uses HTTP; remote access should go through a correctly configured HTTPS reverse proxy. Review [DNS_SECURITY.md](DNS_SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md) before deployment.
