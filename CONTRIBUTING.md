# Contributing to Bastion

Thanks for considering a contribution. Bastion handles DNS traffic and local network policy, so changes should preserve resolver behavior, policy precedence, and privacy boundaries.

## Before opening a change

- For a security vulnerability, use the private process in [SECURITY.md](SECURITY.md), not a public issue.
- For a bug report, include the Bastion commit/version, Python version, operating system, exact steps, and relevant sanitized logs. Remove client addresses, domain history, usernames, database files, cookies, API keys, and session secrets.
- For a feature, describe the user problem and expected behavior before making a broad architectural change.

## Development setup

Use CPython 3.11 or newer (3.11–3.13 are the supported versions):

```sh
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.lock
python -m unittest discover -s tests -v
```

Do not use a live appliance database for development or tests. The root `.gitignore` excludes runtime databases and secrets; verify `git status` before committing and never force-add ignored runtime data.

## Change guidelines

- Keep DNS packet handling fast. Do not add synchronous network calls, slow disk operations, or external API calls to the resolver hot path.
- Preserve existing client/group policy precedence, RBAC restrictions, kill-switch behavior, and IPv4/IPv6 UDP/TCP handling.
- Keep optional Gemini and other API-backed functionality disabled unless explicitly configured by an administrator.
- Update user-facing documentation when behavior, configuration, data flows, supported platforms, or security limits change.
- Add or update focused tests for behavior changes. Keep tests deterministic and independent of external services and personal data.
- Avoid adding dependencies for work that can be handled clearly with the standard library or existing dependencies. If a dependency is necessary, explain why and review its maintenance, license, and security posture.

## Pull requests

Keep changes focused and describe:

1. The problem and the behavior changed.
2. The files and subsystems affected.
3. Tests and manual checks run, including platform/runtime.
4. Any migration, configuration, privacy, or operational impact.

Do not include generated databases, logs, secrets, personal telemetry, local screenshots, or unrelated formatting changes. Contributors should only submit material they have the right to contribute. Submitted contributions are distributed under the repository's GNU Affero General Public License version 3 only (AGPL-3.0-only), subject to any separate written agreement.

## License and DCO sign-off

Bastion uses the GNU Affero General Public License version 3 only (AGPL-3.0-only). By submitting a contribution, you agree that it may be distributed under that license unless you and the project maintainer have a separate written agreement. Each commit must include a Developer Certificate of Origin (DCO) sign-off. See [DCO](DCO) for the DCO 1.1 text.

### Sign off each commit

Add a `Signed-off-by` line to each commit using your real name and the email address you use for project contributions:

```sh
git commit -s -m "Describe the change"
```

The sign-off records your DCO certification that you have the right to submit the contribution under the project license. It does not assign your copyright to Bastion. Sign-off identity details become part of the public Git history. If you forget the sign-off, amend the commit before submitting it (`git commit --amend -s`).
