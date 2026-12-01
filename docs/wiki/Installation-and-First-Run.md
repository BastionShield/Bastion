# Installation and First Run

## Supported appliance runtime

The documented deployment target is Linux, including Raspberry Pi OS, with CPython `>=3.11,<3.14` and systemd. The repository has also been developed and tested on macOS, but macOS is not the documented appliance deployment. Windows is not a supported target. Hardware discovery, socket behavior, and telemetry vary by host.

Bastion needs permission to bind port 53 and read network/routing information used by client discovery and upstream features. The checked-in packaging guide pins the Python dependency set in `requirements.lock`.

## Install the source and dependencies

Obtain a trusted release/source checkout and place it at the path you intend to use. On Debian and Raspberry Pi OS, install Python and its virtual-environment support if needed:

```sh
sudo apt update
sudo apt install -y python3 python3-venv
python3 --version
```

Use a `python3` version from 3.11 through 3.13. Debian 12 normally provides 3.11; Debian 13 and current Raspberry Pi OS normally provide 3.13. If the version shown is outside that range, install a supported Python version before continuing. The following commands assume the checkout is at `/opt/bastion`:

```sh
cd /opt/bastion
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.lock
```

The code does not include an installer script or Docker image. The systemd unit below is an example documented in `README.md`; it is not a unit file shipped in this repository. Review the paths and account before enabling it.

## Create a restricted service account and data directory

```sh
sudo useradd --system --user-group --home-dir /var/lib/bastion \
  --no-create-home --shell /usr/sbin/nologin bastion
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

Ensure the service account can read the source and execute `.venv/bin/python`. The unit grants the process only the capability needed to bind low ports, and stores runtime data under `/var/lib/bastion`.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now bastion
sudo systemctl status bastion --no-pager
```

`enable` configures startup at boot. Check logs with `sudo journalctl -u bastion -f`; press `Ctrl+C` to leave the log view. To stop or restart the service, use `sudo systemctl stop bastion` or `sudo systemctl restart bastion`.

## Check for a port 53 conflict before starting

Bastion listens on port 53 over both UDP and TCP. Find the current owner before changing resolver services:

```sh
sudo ss -lntup '( sport = :53 )'
systemctl status systemd-resolved --no-pager
resolvectl status
```

If another DNS daemon owns port 53, decide which service should provide DNS before stopping or reconfiguring it. On systems using `systemd-resolved`, the stub listener may use `127.0.0.53:53`; changing `DNSStubListener` can affect the host's own name resolution. Read the OS-specific resolver instructions, preserve a working upstream resolver for the host, then restart the relevant service and confirm port 53 is free. Do not copy generic commands that disable the host resolver without checking `/etc/resolv.conf` and your network manager.

For isolated development, `bastion.py --port PORT` can select a nonstandard DNS port. That is a real CLI option, but clients and tests must explicitly query that port; it is not a transparent replacement for the network's port-53 resolver.

## Dashboard and initial administrator

The dashboard defaults to HTTP port `8080`, bound to all interfaces. From a trusted LAN, visit:

```text
http://<bastion-lan-address>:8080
```

On an empty data directory, the first page prompts you to create the initial administrator. Usernames must be at least 2 characters; passwords must be at least 6 characters. Use a much longer unique password in practice. Bootstrap is available only while no user exists.

After setup, verify the dashboard loads, sign in, and check the service logs and listener sockets. Then query the Bastion address directly from a client with `dig @<bastion-lan-address> example.com A` and `dig +tcp @<bastion-lan-address> example.com A`.

## Load the blocklists (required for feed blocking)

A new installation has no blocklist rules loaded, so **feed-based blocking does nothing until the first successful sync**. Automatic blocklist updates are off by default. The Bastion host needs working internet access to download feeds.

1. Sign in as an administrator and open **Settings → Filtering Policies → Blocklists**.
2. Check that the feeds you want are enabled. **OISD Big** is enabled by default; it is an ad and tracker list. Enable a malware and phishing feed too if you want that protection.
3. Click **Sync Shield** and wait for the sync to finish. Review any errors or warnings in the sync console.
4. Open **Dashboard**. The **Blocklist feeds are not loaded** warning should be gone.
5. Confirm blocking from a client. `doubleclick.net` is an advertising domain:

   ```sh
   dig @<bastion-lan-address> doubleclick.net A
   ```

   With the default blocking mode, the answer is `0.0.0.0`. If you chose NXDOMAIN blocking mode, the status is `NXDOMAIN`. If you get a normal address instead, check **Dashboard → Live traffic** for that request and confirm that protection is on, the enabled feeds list the domain, and no allow rule or policy override applies to the client.

If you want feeds refreshed later without manual syncs, turn on **Automatic blocklist updates** on the Blocklists page. See [Filtering and Blocklists](Filtering-and-Blocklists.md).

## CLI options actually implemented

`python bastion.py --help` is authoritative. Current options are:

| Option | Default | Effect |
|---|---:|---|
| `--port PORT` | `53` | DNS listener port |
| `--dash-port PORT` | `8080` | Dashboard HTTP port |
| `--upstream IP` | `1.1.1.1` | Initial upstream resolver IP |
| `--aggression N` | `7` | Initial Experimental AI aggression value (1–10) |
| `--model NAME` | `gemini-3.5-flash-lite` | Initial Gemini model identifier |
| `--allow DOMAIN` | — | Add a permanent never-block override, then exit |

Most runtime settings are stored in `shield.db` and managed in the dashboard. Set `BASTION_DATA_DIR` before launching the process to use a different writable data directory.
