# Bastion

## What is Bastion?

Bastion is a tool you run at home, for example on a Raspberry Pi, that filters which websites and services the devices on your network can reach. It works at the DNS level, which is the step where a device looks up a website's address before it connects.

The main idea is that different devices can have different rules. A child's tablet can be stricter than a work laptop, a smart TV can be limited, and a guest phone can be left mostly alone. A dashboard shows what each device is trying to reach.

## Why Bastion exists

I used Pi-hole and AdGuard Home before building Bastion. They're good tools, but I wanted more control over individual devices, such as temporarily blocking or bypassing filtering for one device for a set amount of time. I also wanted a DNS lock I could switch on in an emergency, and a single place to manage rules per device, per group and per subnet.

Those features won't matter to everyone. They're most useful on a busy network with many devices, where one setting for everything stops being enough.

## Should you use it?

If Pi-hole, AdGuard Home or Technitium already do what you need, there's probably no reason to switch. They're more mature and widely tested, and Bastion is still in beta. Bastion is aimed at homelab and home users who want fine-grained control and a simple dashboard.

## Technical overview

Bastion is a self-hosted DNS filtering and network policy appliance. It provides a DNS resolver with blocklists and per-client/group policies, a local dashboard, query history and telemetry, and optional security features such as experimental Gemini classification and DNS tunneling detection.

You can also [hold new devices until you approve them](docs/wiki/Policies-Clients-Groups-and-Subnets.md#hold-new-devices-until-approved) (off by default), and per-device blocks and pauses stay with the device when its IP address changes.

Bastion applies policy only to DNS requests that reach its listener. It is not a general-purpose firewall and cannot force devices to use it. Read [DNS_SECURITY.md](DNS_SECURITY.md) before relying on it for network enforcement.

## Try the demo

[Open the interactive Bastion demo](https://bastion.projectplayground.dev). It runs in an isolated temporary session with simulated activity; it does not forward your DNS queries or filter DNS for your devices.

## Screenshots

This dashboard capture is from Bastion's simulated demo site; the demo banner is part of the image.

![Bastion dashboard](screenshots/main_dashboard.png)

<details>
<summary>View more screenshots</summary>

### Clients & Groups

![Clients and groups](screenshots/clients_groups.png)

### Client Inspector

![Client inspector](screenshots/client_inspector.png)

### Blocklists

![Blocklists](screenshots/blocklist.png)

Blocklist feeds can target **All** clients or one or more groups. Clients in multiple groups receive the union of their groups' feeds; new feeds default to All. Target changes for enabled feeds remain staged until **Sync Shield** succeeds; changing targets on a disabled feed does not request a sync until it is enabled. See the [Blocklists wiki guide](docs/wiki/Filtering-and-Blocklists.md) for feed targeting and sync details.

### Allow and Deny Rules

![Allow and deny rules](screenshots/allow_deny.png)

### Threat Detection

![Threat detection](screenshots/threat_detection.png)

### Event Forwarding

![Event forwarding](screenshots/event_forwarding.png)

### Experimental Features

![Experimental features](screenshots/experimental.png)

</details>

## Development note

AI tools have assisted with Bastion's development, including implementation, documentation, and debugging. They are not required to install or run Bastion. The project maintainer remains responsible for reviewing changes, validating behavior, and release decisions.

## Status

Bastion is a pre-release project (`0.1.0-beta.1`); a stable public release has not been tagged. The documented appliance deployment targets Linux with CPython 3.11–3.13 and systemd. Network interface and firewall configuration still depend on the host and network where Bastion is installed.

The DNS listener should be reachable only from client networks you intend to serve; do not expose port 53 to the public internet. The dashboard uses plain HTTP on port 8080 and binds to all interfaces by default. Keep direct access to that port restricted to trusted networks. For remote administration, put it behind an HTTPS reverse proxy and block direct access to port 8080.

## Runtime and platform notes

- The documented Python range is CPython 3.11–3.13, with dependencies listed in `requirements.lock`.
- Bastion is Python software, but Python availability alone does not guarantee that every feature works on every operating system. The resolver uses standard sockets; client and gateway discovery use OS-specific facilities.
- Linux, including Debian and Raspberry Pi OS, is the tested appliance target. The installation guide describes a Linux `systemd` service.
- macOS-specific gateway and neighbor-discovery paths exist, and macOS is used for development, but it is not the documented appliance deployment.
- Windows and other operating systems have not been validated as complete deployment targets. The core may run where dependencies install, but network discovery, DNS socket behavior, service setup, and hardware telemetry can differ.
- DNS port 53 may require elevated bind capability or privileges. Runtime state is stored in `data/` by default; set `BASTION_DATA_DIR` before startup to use a different writable data directory.

See [PACKAGING.md](PACKAGING.md) for dependency, SBOM, and vulnerability-audit details.

## Password changes and recovery

Administrators can change their own password from **Settings → Users & Access → User Profile & Session**; Bastion requires the current password for a normal self-service change. Regular (**User**) accounts don't currently have a menu page for this. An administrator can reset another account from the Role-Based User Accounts table. The administrator sets a temporary password, which the user must replace at their next login. Resetting a password invalidates that account's existing sessions.

If the only administrator is locked out, use the local recovery tool. Stop Bastion first, then run it as an account that can write the configured data directory:

```sh
.venv/bin/python tools/reset_password.py --username ADMIN_USERNAME
```

The tool asks you to confirm the database path and username, then prompts for the temporary password without echoing it or placing it in shell history. It updates only the selected account in `shield.db`; it does not delete users or alter `session_secret.key`. If Bastion uses a custom data directory, set the same `BASTION_DATA_DIR` value used by the service or pass `--data-dir /path/to/data`. The user will be required to choose a new password at next login. Keep shell and physical access to the appliance restricted: anyone able to run this tool as the data owner can reset accounts.

## Install and run

The Linux appliance should run under `systemd`, not as a process attached to an interactive terminal. The example below assumes the project is installed at `/opt/bastion`, uses the `.venv` virtual environment, and runs as a dedicated `bastion` service account. Adjust the paths if you install it elsewhere.

On Debian and Raspberry Pi OS, install Python and its virtual-environment support if needed:

```sh
sudo apt update
sudo apt install -y python3 python3-venv
python3 --version
```

Use a `python3` version from 3.11 through 3.13. Debian 12 normally provides 3.11; Debian 13 and current Raspberry Pi OS normally provide 3.13. If the version shown is outside that range, install a supported Python version before continuing. From the project root, create the environment with that interpreter and install the pinned dependencies:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.lock
```

Create a non-login service account. The systemd unit creates `/var/lib/bastion` for private runtime data:

```sh
sudo useradd --system --user-group --home-dir /var/lib/bastion --no-create-home --shell /usr/sbin/nologin bastion
```

Create `/etc/systemd/system/bastion.service`:

```ini
[Unit]
Description=Bastion DNS Security Appliance
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bastion
Group=bastion
WorkingDirectory=/opt/bastion
Environment=BASTION_DATA_DIR=/var/lib/bastion
StateDirectory=bastion
StateDirectoryMode=0700
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/opt/bastion/.venv/bin/python /opt/bastion/bastion.py
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
KillSignal=SIGINT

[Install]
WantedBy=multi-user.target
```

Ensure the service account can read the project files and execute the virtual-environment Python. The unit grants only `CAP_NET_BIND_SERVICE`, which lets Bastion bind DNS port 53 without running the full Python process as root. It stores databases and the session signing key in `/var/lib/bastion`, owned by the service account.

Load and start the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now bastion
sudo systemctl status bastion --no-pager
```

`enable` starts Bastion at boot; systemd keeps it running when the terminal closes and restarts it after an unexpected failure. View logs with `sudo journalctl -u bastion -f`; stop viewing with Ctrl+C without stopping Bastion. Use `sudo systemctl stop bastion`, `sudo systemctl start bastion`, and `sudo systemctl restart bastion` to control it.

By default, DNS listens on port 53 over UDP and TCP, and the dashboard listens on HTTP port 8080. Both listeners bind to all interfaces in the current implementation. Open `http://<bastion-lan-address>:8080` from a trusted local network. The first visit prompts you to create the initial administrator account. Use a unique password of at least six characters.

**Then load the blocklists:** open **Settings → Filtering Policies → Blocklists** and click **Sync Shield**. A new installation does no feed-based blocking until this first sync succeeds, and automatic updates are off by default. See [Load the blocklists](docs/wiki/Installation-and-First-Run.md#load-the-blocklists-required-for-feed-blocking) for how to confirm that blocking works.

Restrict dashboard access with the host firewall. For remote/public dashboard access, use a properly configured HTTPS reverse proxy and keep the direct HTTP port inaccessible to untrusted networks. See [DNS_SECURITY.md](DNS_SECURITY.md).

If you access the dashboard through a DNS hostname or reverse proxy, configure `BASTION_ALLOWED_HOSTS` with the exact hostname(s). This also applies to names such as `bastion.local` and to Tailscale (`100.64.0.0/10`) addresses. Setting it **replaces** the built-in defaults, so also list every IP address or other name you use to open the dashboard (put IPv6 addresses in brackets). Only enable `BASTION_TRUST_PROXY=1` when the dashboard port is reachable exclusively through a trusted proxy that overwrites forwarded headers. See [DNS_SECURITY.md](DNS_SECURITY.md) for details.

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

1. Stop the systemd service cleanly before making a file-level backup, so SQLite WAL data is checkpointed:

   ```sh
   sudo systemctl stop bastion
   ```

2. Back up the complete configured data directory (the systemd example uses `/var/lib/bastion`), including both databases, `session_secret.key`, and `never_block.txt`. Protect the backup as sensitive data and preserve its ownership and permissions.
3. Update the source and install the reviewed lock file into the service virtual environment:

   ```sh
   /opt/bastion/.venv/bin/python -m pip install -r /opt/bastion/requirements.lock
   ```

4. Start Bastion and verify the service, login, DNS resolution, policy enforcement, dashboard telemetry, and startup logs:

   ```sh
   sudo systemctl start bastion
   sudo systemctl status bastion --no-pager
   sudo journalctl -u bastion -n 100 --no-pager
   ```

For restore, stop Bastion first and restore the whole data directory with its ownership and permissions. Restoring the databases without the matching session key invalidates existing sessions; users will need to log in again. Never replace a live database by copying individual SQLite files while the process is running.

## Security, privacy, and reporting

Saved query history is limited by age and by number of records: by default 30 days or 1,000,000 records, whichever is reached first. Administrators can change these limits; see [Query history limits](docs/wiki/Operations-Backup-and-Troubleshooting.md#query-history-limits).

Bastion stores DNS history and policy data locally, but it is not accurate to say that no information ever leaves the appliance. Upstream resolvers receive queries Bastion forwards; optional integrations and configured feeds/webhooks make additional outbound requests. The dashboard also requests Google-hosted favicons using displayed domain names, and Bastion automatically [checks GitHub for new releases](#version-and-update-notices); there is currently no setting to turn that check off. See the data-flow details in [DNS_SECURITY.md](DNS_SECURITY.md).

Experimental AI is a separate, optional runtime feature and is off unless an administrator saves a Gemini API key and enables it. When enabled, Bastion sends batches of eligible domain names and the configured sensitivity value to Google Gemini for background classification; DNS replies do not wait for this work. Elevated-risk reviews may also look up the domain through RDAP and certificate-transparency services, then send registration and certificate evidence to Gemini for a second advisory review. These requests do not include client IPs, device names, local query counts, or DNS query timestamps. AI results are advisory and do not automatically change DNS policy. Google receives normal API connection and account metadata, and API charges may apply. See the Experimental AI help in Bastion for details.

Read [THREAT_MODEL.md](THREAT_MODEL.md) for the trust boundaries and remaining risks. Report vulnerabilities privately using the process in [SECURITY.md](SECURITY.md). See [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes.

## License

Bastion is licensed under the GNU Affero General Public License version 3 only (AGPL-3.0-only). See [LICENSE](LICENSE). Contributions must include a DCO 1.1 sign-off; see [CONTRIBUTING.md](CONTRIBUTING.md) and [DCO](DCO). Third-party dependencies and assets remain under their respective licenses; review [PACKAGING.md](PACKAGING.md) and the generated SBOM before redistributing a build.

## Version and update notices

The running version is read from `VERSION`; `BASTION_VERSION` can override it. Bastion never installs updates. The optional notifier checks GitHub in a background thread for up to 100 releases from `BastionShield/Bastion`. It ignores drafts and invalid SemVer tags, includes prereleases, and reports an update when the highest valid version returned is newer than the installed version. The check result is kept in memory for up to 24 hours; a forced check can run at most once every 60 seconds. Public repositories need no GitHub token. To check a private repository, set `BASTION_UPDATE_TOKEN` in the server environment with repository read access, and never publish or distribute the token. `BASTION_UPDATE_REPOSITORY=OWNER/REPOSITORY` can override the default repository. The request does not send DNS history, client details, policy data, or the installed Bastion version. GitHub receives the API request and ordinary connection metadata, including the appliance's public IP address. At least one published release with a valid SemVer tag must appear in the returned releases for the notifier to report a version.
