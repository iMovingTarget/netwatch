# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- DNS queries for names with a space in them were logged by dnsmasq but not stored. That
  includes every name with a byte dnsmasq can't print, which it logs as `<name unprintable>`, so
  any client could keep its lookups out of Netwatch's log and metrics. They are stored now, with
  the name as dnsmasq logged it.
- Counts and ports out of range are usage errors: `-n -1` printed every row (SQLite reads
  `LIMIT -1` as no limit), and `dns check --port 70000` or a huge `dns top --hours` ended in a
  traceback. `dns check --name` rejects a name that isn't one (an empty or 64-character label)
  in one line instead of a traceback or a malformed query.
- `netwatch blocklist update` stops with one line, keeps the current list and leaves no
  temporary file when the allowlist can't be read (for example root-only after an edit) or the
  list can't be written; it was a traceback in the journal. The allowlist is now read before
  anything is downloaded.
- Stopping dnsmasq no longer logs "Failed to revert interface configuration: Link lo is loopback
  device" now and then: Ubuntu's stop hook ignores `DNSMASQ_EXCEPT`, so Netwatch's drop-in
  turns it off (there is nothing for it to undo).
- A planned shutdown of the Netwatch host no longer sends a `restart` alert when it comes back.
  `netwatch-notify` now records its own clean stop; a boot after one is logged, and only a host
  that went down without one (a crash, a power cut) raises the alert, now worded "went down
  without a clean shutdown". Before, starting a VM that had been shut down on purpose looked
  exactly like a crash.
- The blocklist update that catches up after the host was off now runs within 10 minutes of the
  boot instead of up to an hour later (`RandomizedDelaySec=10min`, was `1h`). A host started for
  less than an hour at a time could otherwise keep an old list indefinitely.
- Starting the VMs after more than 3 days off no longer fires NetwatchBlocklistStale a minute
  later, before the catch-up update could run; it now waits 30 minutes. NetwatchDiscoveryStale
  waits 10 minutes instead of 5, since the first scan after a start can take 6 minutes to show.
  Both cases are in the promtool tests.
- The LAN scan missed Wi-Fi devices that were awake: it sent its ARP requests 2 ms apart, and
  devices on Wi-Fi lost them in the burst, so a new one could join without raising a `new-device`
  alert. Requests now go out 10 ms apart; a /24 scan takes about 8 seconds instead of 4.

### Security
- Grafana 13.2.7 (was 13.2.5) in the monitoring stack: a security release of the same 13.2 line
  with three CVE fixes (24 Nov 2026). Prometheus stays on 3.13.5, the newest 3.13 LTS patch, and
  Alertmanager on 0.34.2, the newest of its line.
- `netwatch dns recent` and `dns top` escape control and non-ASCII characters in DNS names and
  answers, as the SSH and alert reports already did for usernames, so a name can't send escape
  sequences to the terminal. dnsmasq 2.92 already logs such names as `<name unprintable>`; this
  covers imported logs and other resolvers.

## [0.6.0] - 2026-11-02

### Added
- Telegram notifications (Phase 5). `netwatch-notify.service` checks the alerts table every 10
  seconds and sends each new alert to `NETWATCH_TELEGRAM_CHAT_ID` through a bot: critical alerts
  with sound, warnings silently. It is off until the chat ID is set and the bot token is in
  `/etc/netwatch/telegram-bot-token` (root only); systemd hands the token to the service alone
  with `LoadCredential=`. Setup: `docs/alerting.md`.
- Alerts raised before the notifier's first start are never sent. A repeat of an alert (same
  kind and subject) within `NETWATCH_NOTIFY_COOLDOWN_MINUTES` (30) is held back, and more than
  ten waiting alerts become one summary message. An alert is marked as sent (`notified_us`) only
  after Telegram accepted it, so alerts raised while Telegram can't be reached are sent later;
  failures are retried with a backoff, and Telegram's `retry_after` is honoured.
- A `restart` alert (warning) when the notifier finds its last heartbeat older than the host's
  boot: the host was down in between, and the message says from when to when.
- Commands: `netwatch notify test [--message TEXT]` (a message through the running service),
  `netwatch notify status`, and `netwatch notify chats` to find the chat ID. `install.sh` lists
  the chats when only the token is set up, and sends a test message after every install.
- Metrics: `netwatch_alerts_notified_total{result}`, `netwatch_telegram_errors_total`,
  `netwatch_alerts_unsent`, `netwatch_alerts_oldest_unsent_timestamp_seconds`, and the
  notifier's heartbeat.
- Alertmanager 0.34 on the monitoring host sends the health alerts to Telegram with the same
  bot: critical ones with sound and repeated every 4 hours, warnings silently and daily, with a
  "resolved" message. Loopback only, read-only container; `setup.sh --test-alert` sends a test
  alert. Without `TELEGRAM_CHAT_ID` in `.env` it runs with nowhere to send.
- Health alert `NetwatchAlertsNotSent` (critical): an alert has waited over 10 minutes to be sent.
- CI checks both Alertmanager configurations and renders the message template, and in the
  deploy job runs the notifier against a fake Telegram API on loopback: every alert arrives once,
  with the right sound, and the token is in no log line.

### Changed
- `NetwatchIngestStalled` is now `NetwatchServiceStalled`, and also covers netwatch-notify's
  heartbeat while notifications are on.
- The database schema stays at version 4, so going back to v0.5.0 needs no database steps.

## [0.5.0] - 2026-10-30

### Added
- Metrics for Prometheus (Phase 4). `netwatch metrics [--output FILE]` writes DNS queries by
  answer, SSH logins by outcome and alerts by kind as counters, plus devices, last scan,
  blocklist size and age, database size, heartbeats and the running version, in the Prometheus
  text format. Domain names, addresses and MAC addresses are never labels.
- `netwatch-metrics.timer` writes them every minute for node_exporter's textfile collector.
  With `NETWATCH_METRICS_LISTEN` set, `install.sh` installs Ubuntu's `prometheus-node-exporter`
  listening on that address only, sandboxed, reporting the systemd state of Netwatch's units and
  dnsmasq, and opens port 9100 in ufw for `NETWATCH_METRICS_ALLOW_FROM` only.
- netwatch-dns and netwatch-auth record a heartbeat every minute, busy or idle, so a stuck
  follower can be told apart from a quiet network.
- `monitoring/`: Docker Compose stack for a separate monitoring host (Prometheus 3.13 LTS and
  Grafana, pinned), eleven health alert rules with promtool unit tests, two provisioned
  dashboards, and `setup.sh`, which checks the configuration and runs the rule tests before
  (re)starting anything. See `docs/monitoring.md`.
- CI runs promtool on the configuration, the rules, their tests and the metrics output, and
  deploys the monitoring stack against a freshly installed host end to end.

### Changed
- Retention keeps a running total of the rows it deletes (in the `meta` table), so the counters
  never go down. The database schema stays at version 4.

## [0.4.0] - 2026-10-29

### Added
- LAN device discovery (Phase 3). `netwatch-discovery.service`, started every five minutes by
  `netwatch-discovery.timer`, sends an ARP request to every address in the IPv4 subnet of
  `NETWATCH_DISCOVERY_INTERFACE` (off when unset) and records every device that answers: MAC
  address, latest address, vendor from the IEEE registry (`ieee-data`), whether the address is
  locally administered, first and last seen. Networks larger than a /22 are refused.
- The first scan that finds anything is the baseline; after it, each MAC address seen for the
  first time raises one `new-device` alert (warning). Address history (which device held which
  address when) and new-device alerts are kept for `NETWATCH_DISCOVERY_RETENTION_DAYS` (90).
- Commands: `netwatch devices [--unknown]`, `netwatch devices label MAC NAME`,
  `netwatch devices scan [--from-file]`, and `examples/arp-scans.jsonl` to try them.
- `install.sh` installs `ieee-data` and runs the first scan when discovery is configured.
- CI scans a test LAN of network namespaces on a bridge, and installs a release without
  discovery to check the rollback path.

### Changed
- Database schema 4 (tables `devices` and `device_addresses`). An older release refuses the
  upgraded database; see `docs/rollback.md`.
- Alerts are stored by a module shared by every detector (`netwatch.alerts`).

## [0.3.0] - 2026-10-28

### Added
- Live SSH login monitoring (Phase 2). `netwatch-auth.service` follows sshd's journal (as `sshd`
  and `sshd-session`), stores every failed and successful login with its address, account,
  method and whether the account exists, and resumes after a restart without gaps; 90-day
  retention (`NETWATCH_AUTH_RETENTION_DAYS`).
- Alerts: `ssh-brute-force` (warning) when one address fails `NETWATCH_AUTH_MAX_FAILURES` (5)
  times within `NETWATCH_AUTH_WINDOW_MINUTES` (10), once per address per window, and
  `ssh-login-after-failures` (critical) for the first successful login from that address
  afterwards. Alerts are stored in a table later phases share and logged to the journal; the
  monitor reloads the current window from the database when it starts.
- Commands: `netwatch auth watch [--from-file]`, `netwatch auth recent`, `netwatch alerts`.
  Usernames, which clients choose, are escaped in the tables.
- `examples/sshd-journal.jsonl`: a real, anonymised sshd log from the VM.
- CI fails six SSH logins against the runner's sshd and checks the stored rows and the alert.

### Changed
- Depends on [log-analyzer](https://github.com/iMovingTarget/log-analyzer) 0.6.0 (installed
  from its git tag) for SSH parsing and rate tracking.
- Journal following moved from the DNS logger into `netwatch.journal`, shared by both services.

### Fixed
- `netwatch --version` from a shell shows the deployed revision; only the services did.

## [0.2.0] - 2026-10-28

### Added
- DNS logging and blocking (Phase 1). `install.sh` sets up dnsmasq on the address in
  `NETWATCH_DNS_LISTEN`, forwarding to `NETWATCH_DNS_UPSTREAMS` (default 1.1.1.1 and 9.9.9.9),
  and opens port 53 in ufw for `NETWATCH_DNS_ALLOW_FROM` only.
- `netwatch-dns.service` stores every query (time, client, name, type, status, answer, upstream)
  from dnsmasq's journal, resuming after a restart without losing or duplicating queries;
  30-day retention (`NETWATCH_DNS_RETENTION_DAYS`).
- `netwatch-blocklist.timer`: daily blocklist download (default StevenBlack unified hosts),
  allowlist in `/etc/netwatch/allowlist.txt`, sanity checks before replacing the current list.
- Commands: `netwatch dns recent`, `dns top`, `dns check`, `dns config`,
  `dns ingest [--from-file]`, `blocklist update`, `blocklist status`; `/usr/local/bin/netwatch`
  runs them as the `netwatch` user.
- `docs/rollback.md` and `examples/dnsmasq-journal.jsonl`.
- `deploy/check-host.sh` lists listening sockets, ufw's IPv6 setting and package states.

### Changed
- The state directory defaults to `/var/lib/netwatch`, and the CLI reads
  `/etc/netwatch/netwatch.env` itself, so commands work from a shell as well as under systemd.
- A dnsmasq drop-in (`DNSMASQ_EXCEPT=lo`) stops Ubuntu's dnsmasq start-up hook from registering
  127.0.0.1 as the host's resolver, which caused "Link lo is loopback device" warnings.

### Removed
- The Phase 0 placeholder service `netwatch-skeleton`; `install.sh` removes its unit.

### Fixed
- `check-host.sh` no longer prints a contradictory "DNSStubListener not set" line when
  `resolved.conf.d` is missing, and summarises long files instead of printing them in full.

## [0.1.0] - 2026-10-27

### Added
- `deploy/install.sh <ref>`: installs a tag, branch or commit as a hardened systemd service, with
  one virtualenv per commit, an atomic switch, removal of units a release no longer ships, and
  rollback by installing an older ref. `deploy/uninstall.sh` reverses it.
- `deploy/check-host.sh`: read-only report of what Netwatch depends on in a host.
- `netwatch-skeleton.service`: placeholder service that proves the deployment path (Phase 0).
- `netwatch --version`, including the deployed git revision.
- SQLite storage in WAL mode with schema versioning.
- Logging to the journal with syslog priorities.
- CI: ruff, pytest on Python 3.12 to 3.14 (Linux) and 3.14 (Windows), shellcheck, a unit
  hardening threshold, and an install, run and uninstall on a real systemd host.

[Unreleased]: https://github.com/iMovingTarget/netwatch/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/iMovingTarget/netwatch/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/iMovingTarget/netwatch/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/iMovingTarget/netwatch/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/iMovingTarget/netwatch/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/iMovingTarget/netwatch/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/iMovingTarget/netwatch/releases/tag/v0.1.0
