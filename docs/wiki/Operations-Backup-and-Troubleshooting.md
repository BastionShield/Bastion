# Operations, Backup, and Troubleshooting

## Runtime files

By default, application data is placed under `data/` next to the application. Set `BASTION_DATA_DIR` to relocate it. Common files include:

| File | Purpose |
|---|---|
| `cache.db` | DNS response cache, query history, cached AI verdicts and related telemetry |
| `shield.db` | Shield feeds/rules, settings, users, policies, operational events, subnet and tunneling state |
| `session_secret.key` | Signs dashboard session cookies; keep private and preserve across restore |
| `never_block.txt` | Permanent safety/never-block overrides |

SQLite uses WAL mode in several stores. Treat the entire data directory as sensitive: it can contain queried domains, client IPs, account records, and policy details. Do not commit it or attach it to public issue reports.

## Safe backup

Stop Bastion before a file-level backup so SQLite can close/checkpoint its WAL files:

```sh
sudo systemctl stop bastion
sudo tar -C /var/lib -czf "$PWD/bastion-data-$(date +%F).tar.gz" bastion
sudo systemctl start bastion
```

The example assumes the documented systemd unit uses `/var/lib/bastion`. If you chose another `BASTION_DATA_DIR`, archive that directory instead. Store the archive securely and retain file ownership/permissions. Restore the complete data directory with Bastion stopped. Restoring databases without the matching `session_secret.key` invalidates existing sessions, so users must sign in again.

Never copy only one SQLite database file while Bastion is running. Back up both databases, their sidecar files if present, the session key, and the safety override file together.

## Upgrade

Bastion does not self-install updates. Review the release notes and source changes, back up the data directory, stop the service, update the application files, and install the reviewed lock file into the same virtual environment:

```sh
sudo systemctl stop bastion
/opt/bastion/.venv/bin/python -m pip install -r /opt/bastion/requirements.lock
# Replace/update the application source using the release's documented method.
sudo systemctl start bastion
sudo systemctl status bastion --no-pager
sudo journalctl -u bastion -n 100 --no-pager
```

Run the version-matched test suite in a development/staging environment before upgrading a production appliance. Verify DNS over UDP/TCP, dashboard login, telemetry, policies, and startup logs after the update. If your saved history is over the [query history limits](#query-history-limits), nothing is removed until an administrator approves it. Database schema migrations run from the application on startup; retain a restorable backup in case the new version does not work with your data.

## Update checks

Bastion checks GitHub for newer releases so the dashboard can show an update notice. It never downloads or installs updates.

- **When:** the check runs automatically when the signed-in dashboard loads, and the page asks again every 24 hours while it stays open. Bastion keeps the result in memory for up to 24 hours, so a restart allows a new check. Administrators can also select **Check for updates** in **Settings**; a forced check runs at most once every 60 seconds.
- **What is contacted:** `api.github.com`, for the release list of `BastionShield/Bastion`.
- **What is sent:** an ordinary API request with a fixed `Bastion-Update-Notifier/1.0` identifier. It includes no DNS history, client details, policy data, or installed version. GitHub receives normal connection details, including the appliance's public IP address.
- **Turning it off:** there is currently no setting to turn the check off. If the host cannot reach GitHub, DNS filtering is not affected.

An update is reported only when a published GitHub release has a version tag newer than the installed version (for example, `v0.1.0`). Prereleases count; drafts do not. The environment variables `BASTION_UPDATE_REPOSITORY` (a different `OWNER/REPOSITORY`) and `BASTION_UPDATE_TOKEN` (read access to a private repository) are optional. Keep any token private.

## Query history limits

Bastion always limits saved query history in two ways: by age and by number of records. Whichever limit is reached first removes the oldest records. Removal is automatic, and there is no unlimited setting.

| Setting | Choices | Default |
|---|---|---|
| **Keep history for** | 1, 7, 30 or 90 days | 30 days |
| **Keep at most** | 100,000, 250,000, 500,000, 1,000,000, 2,000,000 or 5,000,000 records | 1,000,000 records |

To change them, an administrator selects **History settings** above **Dashboard → Live traffic**. The window also shows the number of saved records, the oldest entry and the database size. **Cancel** closes it without saving. If new limits would delete records, **Apply** shows about how many and asks you to confirm. Deleted records cannot be recovered, so [back up](#safe-backup) first if you need them.

**First start with existing history:** if saved history is already over the default limits, Bastion deletes nothing. The Dashboard shows administrators a warning, and automatic removal starts only after an administrator opens **History settings** and applies the limits. Until then, history can keep growing past the limits.

**How removal works:** a background task checks the limits shortly after startup, about once a minute after that, and when limits are saved. It deletes in small batches so DNS answering can continue, so history can be slightly over a limit between checks. Removing a large number of records can take several minutes, depending on the hardware.

**What changes when records are removed:**

- Dashboard totals, rankings, Client Inspector counts and Domain Review use saved history only, so their numbers can go down. Domain Review looks back at most 30 days, or less if history is kept for less time.
- On a busy network, the record limit can be reached within a day. The 24h charts then say that today is incomplete and up to what time history has been removed.
- Space freed inside `cache.db` is reused, but the file does not get smaller on disk. Bastion does not compact it.

**Size and startup time:** Bastion reads saved history at startup, before it begins answering DNS, so more saved records mean a slower start. In one test on a desktop-class machine, 1,000,000 records took about 280 MB and about 4 seconds to read. Size depends on your domain names, and slower hardware such as a Raspberry Pi will take longer. Check startup time and free disk space on your own system before choosing a higher limit.

**Clear Query History** is separate. It deletes **all** saved query history and resets the related dashboard counts. It cannot be undone. Rules and blocklists are not removed.

## Uninstalling

These steps match the systemd setup in [Installation and First Run](Installation-and-First-Run.md). If you used other paths, names, or a different service account, adjust the commands.

1. **Move your network off Bastion first.** In your router's DHCP and DNS settings (both IPv4 and IPv6) and on any manually configured device, set a different DNS server. Renew device network connections and confirm that names resolve. If Bastion stops while devices still use it, their DNS lookups can fail.
2. If you want to keep your settings or history, make a [backup](#safe-backup).
3. Stop and disable the service, then remove its unit file:

   ```sh
   sudo systemctl disable --now bastion
   sudo rm /etc/systemd/system/bastion.service
   sudo systemctl daemon-reload
   ```

4. If you changed the host's own DNS setup to free port 53 (for example, `systemd-resolved` or another DNS service), restore it and confirm the host can still resolve names. Remove any firewall or reverse-proxy rules you added for Bastion.
5. Remove the application and its data. **This permanently deletes** settings, user accounts, rules, query history, and any saved Gemini API key. Check both paths before you run it:

   ```sh
   sudo rm -rf /opt/bastion /var/lib/bastion
   ```

6. Remove the service account:

   ```sh
   sudo userdel bastion
   ```

Backup archives are not removed by these steps. Delete them separately when you no longer need them; they contain sensitive data.

## Service commands

```sh
sudo systemctl status bastion --no-pager -l
sudo systemctl restart bastion
sudo systemctl stop bastion
sudo systemctl start bastion
sudo journalctl -u bastion -n 100 --no-pager
sudo journalctl -u bastion -f
```

The service name may differ if you created a custom unit. Use `systemctl list-units --type=service | grep -i bastion` to find it.

## Common problems

| Symptom | Check and response |
|---|---|
| Bastion exits with “address already in use” | Run `sudo ss -lntup '( sport = :53 )'`. Identify the process owning UDP or TCP 53 and plan the host resolver change before stopping it. Check systemd-resolved and `/etc/resolv.conf`; preserve host DNS. |
| Port 53 has no listener | Check `sudo systemctl status bastion --no-pager -l` and `sudo journalctl -u bastion -b -n 100 --no-pager`. Resolve the first startup error, then restart and verify UDP/TCP listeners. |
| Clients do not appear to use Bastion | Query `dig @<bastion-ip> example.com A` from a client; check router DHCP DNS, IPv4/IPv6 DNS advertisements, client VPN/secure DNS, secondary resolver settings, VLAN routing, and firewall rules. Bastion cannot force clients to use it. |
| The same device appears several times in **Clients & Groups** or the client filter | This is usually expected, not a bug. Bastion keeps one profile per MAC address and does not merge profiles with different MACs, even when they share a name, device type or IP. Many phones, tablets and laptops use a private or randomized Wi-Fi address that changes, and a router can give an IP address to a different device after a lease expires. Each new MAC gets its own profile. Check your router's DHCP table: a MAC whose second hex digit is `2`, `6`, `A` or `E` (for example `4a:5c:…`) is a locally administered, usually randomized, address. To stop new rows, turn off the private or randomized address for your network on that device. Old rows move to **Dormant Devices** after 7 days without DNS activity and can be removed with **Purge All Dormant**. |
| A legitimate domain is blocked | Inspect **Dashboard → Live traffic** for the decision and source. Then, under **Settings → Filtering Policies**, review **Allow / Deny** custom block rules and service policies, **Subnet Policies**, and **Blocklists**. Add a narrowly scoped allow rule only after identifying the matching policy; sync staged Shield changes when appropriate. |
| A domain is unexpectedly allowed | Check protection state, active bypasses, custom allow rules, subnet bypass/audit mode, group membership, active service rules, and whether the client sent the query to Bastion. Follow the documented precedence table. |
| Admin cannot sign in | Confirm the correct username, check service logs, and wait if login throttling is active. If all admins are locked out, stop Bastion and run `sudo -u bastion /opt/bastion/.venv/bin/python /opt/bastion/tools/reset_password.py --username ADMIN_USERNAME` (adjust account/path and `BASTION_DATA_DIR`). Use a secure local shell; the reset tool grants whoever can run it against the data directory the ability to reset an account. |
| HTTPS proxy shows host/cookie errors | Set `BASTION_ALLOWED_HOSTS` to the requested hostname. Enable `BASTION_TRUST_PROXY=1` only behind a trusted proxy that overwrites forwarded headers; set `BASTION_COOKIE_SECURE=1` for HTTPS and block direct access to port 8080. |
| Lookups return `SERVFAIL` with the upstream geofence on | Open **Settings → DNS & Network** and check the badges on the **Country / Region Upstream Geofence** card. If every upstream is blocked, add one in the allowed country, choose another country, or turn off the lock. See [Upstream country geofence](Upstream-DNS-and-Network.md#upstream-country-geofence). |
| IPv6 queries fail | Check the **Dashboard → System Health** card (**Enforcement Assurance → DNS listeners**), firewall/NDP/router advertisements, and whether the system supports IPv6 sockets. The server can fall back to IPv4-only; validate `dig -6` and `dig -6 +tcp` against the appliance's IPv6 address. |
| Blocklist update looks stuck | Check feed URL/network errors in **Settings → Filtering Policies → Blocklists**. A scheduled check stages changes; **Sync Shield** is still required to activate staged updates. |

## Password reset utility

The local recovery utility is `tools/reset_password.py`. Stop the service first. It prompts for the temporary password and updates one account in `shield.db`; it does not delete accounts or rotate `session_secret.key`. The user must change the password at next sign-in. Preserve the service's data directory environment when invoking it, or pass `--data-dir /path/to/data` as described in the repository README.
