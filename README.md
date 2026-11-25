# Bastion

Bastion is a self-hosted DNS filtering and network policy appliance. It provides a DNS resolver with blocklists and per-client/group policies, a local dashboard, query history and telemetry, and optional security features such as experimental Gemini classification and DNS tunneling detection.

Bastion applies policy only to DNS requests that reach its listener. It is not a general-purpose firewall and cannot force devices to use it. Read [DNS_SECURITY.md](DNS_SECURITY.md) before relying on it for network enforcement.

## Status

Bastion is under active development. The project is preparing for a public release; installation and upgrade instructions should be validated against the exact release and platform before deployment. Do not expose the DNS listener or HTTP dashboard directly to the public internet.

## Supported runtime

- CPython 3.11, 3.12, or 3.13.
- Linux is the appliance target, including Raspberry Pi OS. macOS is used for development. Windows is not currently supported as a deployment platform.
- Bastion needs permission to bind DNS port 53 and access to the network interfaces and routes used for client discovery and upstream resolution.
- Runtime state is stored in `data/` by default. Set `BASTION_DATA_DIR` before startup to use a different writable data directory.

See [PACKAGING.md](PACKAGING.md) for dependency, SBOM, and vulnerability-audit details.

## Password changes and recovery

Users can change their own password from User Profile & Session after signing in; Bastion requires the current password for a normal self-service change. An administrator can reset another account from the Role-Based User Accounts table. The administrator sets a temporary password, which the user must replace at their next login. Resetting a password invalidates that account's existing sessions.

If the only administrator is locked out, use the local recovery tool. Stop Bastion first, then run it as an account that can write the configured data directory:

```sh
.venv/bin/python tools/reset_password.py --username ADMIN_USERNAME
```

The tool asks you to confirm the database path and username, then prompts for the temporary password without echoing it or placing it in shell history. It updates only the selected account in `shield.db`; it does not delete users or alter `session_secret.key`. If Bastion uses a custom data directory, set the same `BASTION_DATA_DIR` value used by the service or pass `--data-dir /path/to/data`. The user will be required to choose a new password at next login. Keep shell and physical access to the appliance restricted: anyone able to run this tool as the data owner can reset accounts.

## Install and run

From the project root, create a Python 3.11 environment and install the pinned dependencies:

```sh
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.lock
```

Start Bastion:

```sh
sudo .venv/bin/python bastion.py
```

By default, DNS listens on port 53 over UDP and TCP, and the dashboard listens on HTTP port 8080. Both listeners bind to all interfaces in the current implementation. Open `http://<bastion-lan-address>:8080` from a trusted local network. The first visit prompts you to create the initial administrator account. Use a unique password of at least six characters.

Binding port 53 usually requires root or the platform's equivalent capability. Running the process with elevated privileges increases the impact of a process compromise; a restricted service account and narrowly granted bind capability are preferable where the operating system supports them. Restrict dashboard access with the host firewall. For remote/public dashboard access, use a properly configured HTTPS reverse proxy and keep the direct HTTP port inaccessible to untrusted networks. See [DNS_SECURITY.md](DNS_SECURITY.md).

If you access the dashboard through a DNS hostname or reverse proxy, configure `BASTION_ALLOWED_HOSTS` with the exact hostname(s). Only enable `BASTION_TRUST_PROXY=1` when the dashboard port is reachable exclusively through a trusted proxy that overwrites forwarded headers. See [DNS_SECURITY.md](DNS_SECURITY.md) for details.

Useful command-line options:

```text
--port PORT          DNS listener port (default 53)
--dash-port PORT     Dashboard HTTP port (default 8080)
--upstream IP        Initial upstream resolver IP (default 1.1.1.1)
--aggression N       Initial Experimental AI aggression (default 7)
--model NAME         Initial Gemini model identifier
--allow DOMAIN       Add a permanent never-block override, then exit
```

Run `python bastion.py --help` for the current command-line interface. Most policy and network behavior is managed from the authenticated dashboard. Experimental AI is optional and should remain disabled unless an administrator intentionally configures it and provides an API key.

## Configuration and data

The dashboard exposes DNS/network, filtering policy, user access, appearance, logging, threat detection, and experimental settings. DNS listener behavior and enforcement limits are documented in [DNS_SECURITY.md](DNS_SECURITY.md). Packaging and dependency maintenance are described in [PACKAGING.md](PACKAGING.md).

By default, Bastion creates and uses:

- `data/cache.db` — query/cache and related application data.
- `data/shield.db` — policies, user accounts, and settings.
- `data/session_secret.key` — session-cookie signing key; keep this private and preserve it when restoring a deployment.
- `data/never_block.txt` — permanent safety overrides.

These files contain sensitive operational data. Do not publish them, attach them to bug reports, or commit them to Git. Keep the entire data directory private and restrict filesystem permissions to the Bastion service account.

## Backup and upgrade

1. Stop Bastion cleanly before making a file-level backup, so SQLite WAL data is checkpointed.
2. Back up the complete configured data directory, including both databases, `session_secret.key`, and `never_block.txt`. Protect the backup as sensitive data.
3. Update the source and install the reviewed lock file into the intended virtual environment:

   ```sh
   .venv/bin/python -m pip install -r requirements.lock
   ```

4. Start Bastion and verify login, DNS resolution, policy enforcement, dashboard telemetry, and startup logs before considering the upgrade complete.

For restore, stop Bastion first and restore the whole data directory with its ownership and permissions. Restoring the databases without the matching session key invalidates existing sessions; users will need to log in again. Never replace a live database by copying individual SQLite files while the process is running.

## Security, privacy, and reporting

Bastion stores DNS history and policy data locally, but it is not accurate to say that no information ever leaves the appliance. Upstream resolvers receive queries Bastion forwards; optional integrations and configured feeds/webhooks make additional outbound requests. The dashboard also requests Google-hosted favicons using displayed domain names. See the data-flow details in [DNS_SECURITY.md](DNS_SECURITY.md).

Read [THREAT_MODEL.md](THREAT_MODEL.md) for the trust boundaries and remaining risks. Report vulnerabilities privately using the process in [SECURITY.md](SECURITY.md). See [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes.

## License

Bastion is licensed under the GNU Affero General Public License version 3 only (AGPL-3.0-only). See [LICENSE](LICENSE). Contributions must include a DCO 1.1 sign-off; see [CONTRIBUTING.md](CONTRIBUTING.md) and [DCO](DCO). Third-party dependencies and assets remain under their respective licenses; review [PACKAGING.md](PACKAGING.md) and the generated SBOM before redistributing a build.

## Version and update notices

The running version is read from VERSION (BASTION_VERSION can override it for packaged builds). Bastion never updates itself. To enable an optional check for the latest published GitHub release, set BASTION_UPDATE_REPOSITORY=OWNER/REPOSITORY in the Bastion service environment. The check runs in a background thread, is cached for 24 hours, and returns only release-version metadata; no DNS history, client details, or policy data is sent. GitHub receives the appliance's normal network request metadata, including its public IP address. Leave the setting unset to disable release checks.
