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

Run the version-matched test suite in a development/staging environment before upgrading a production appliance. Verify DNS over UDP/TCP, dashboard login, telemetry, policies, and startup logs after the update. Database schema migrations run from the application on startup; retain a restorable backup in case the new version does not work with your data.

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
| A legitimate domain is blocked | Inspect **Home → Live traffic** for the decision and source; review **Allow / Deny** custom block rules, service policies, subnet posture, and **Blocklists**. Add a narrowly scoped allow rule only after identifying the matching policy; sync staged Shield changes when appropriate. |
| A domain is unexpectedly allowed | Check protection state, active bypasses, custom allow rules, subnet bypass/audit mode, group membership, active service rules, and whether the client sent the query to Bastion. Follow the documented precedence table. |
| Admin cannot sign in | Confirm the correct username, check service logs, and wait if login throttling is active. If all admins are locked out, stop Bastion and run `sudo -u bastion /opt/bastion/.venv/bin/python /opt/bastion/tools/reset_password.py --username ADMIN_USERNAME` (adjust account/path and `BASTION_DATA_DIR`). Use a secure local shell; the reset tool grants whoever can run it against the data directory the ability to reset an account. |
| HTTPS proxy shows host/cookie errors | Set `BASTION_ALLOWED_HOSTS` to the requested hostname. Enable `BASTION_TRUST_PROXY=1` only behind a trusted proxy that overwrites forwarded headers; set `BASTION_COOKIE_SECURE=1` for HTTPS and block direct access to port 8080. |
| IPv6 queries fail | Check the Home listener status, firewall/NDP/router advertisements, and whether the system supports IPv6 sockets. The server can fall back to IPv4-only; validate `dig -6` and `dig -6 +tcp` against the appliance's IPv6 address. |
| Blocklist update looks stuck | Check feed URL/network errors in Blocklists. A scheduled check stages changes; **Sync Shield** is still required to activate staged updates. |

## Password reset utility

The local recovery utility is `tools/reset_password.py`. Stop the service first. It prompts for the temporary password and updates one account in `shield.db`; it does not delete accounts or rotate `session_secret.key`. The user must change the password at next sign-in. Preserve the service's data directory environment when invoking it, or pass `--data-dir /path/to/data` as described in the repository README.
