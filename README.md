# heartdesk

heartdesk is a dashboard server written in Go for watching several servers from one place. It provides:

- a Monitor web UI with per-server cards (resources, services, logs, SSL, fail2ban, backups, and more)
- a scheduler that collects metrics and runs periodic jobs
- authentication (password, TOTP 2FA, lockout, CSRF, trusted-proxy handling) and role-based access to screens and actions
- alerting (email, plus a small registration hook for additional notifiers)
- tenant management and a Vendor Console for managing tenants, agents and licenses

It receives heartbeat reports over HTTP from the agent side. The agent side is the sibling project [heartpost](https://github.com/ishizakahiroshi/heartpost), which sends signed reports from the monitored servers.

License: Apache-2.0 (see `LICENSE`).

## Scope and boundaries

- **Purpose:** watch several servers from one screen, and act on them.
- **Owns:** users, roles, tenants and license records; alert rules; the screens built from the reports it receives.
- **Does not own:** sending reports from the monitored servers, the report and signing packages, and the rule that decides a server has stopped reporting or has come back. Those belong to [heartpost](https://github.com/ishizakahiroshi/heartpost); heartdesk imports its `report`, `agentsig` and `liveness` packages. heartdesk keeps when each server last reported and applies heartpost's `liveness` rule to it: the same calculation turns a server red on the screen and sends the `agent_silent` alert, once when the reports stop and once when they return. Integrations specific to one deployment belong to the embedding application (see [Embedding the application](#embedding-the-application)).
- **Depends on:** heartpost (as a Go module), and an SMTP server for alert mail.
- **Kind:** a tool you install and run yourself. Pre-release, source only.

AI coding agents: stay inside this scope, and follow your own global AI settings.

## Status

**Pre-release. Source only, no prebuilt binaries. Use at your own risk.**

- This code was split out of an internal server-monitoring tool that is still in use. The split is not finished.
- Features specific to one deployment (customer-facing integrations) are not included. The public `app` package provides extension points for applications that own those integrations; see [Embedding the application](#embedding-the-application).
- The old internal names have been replaced by heartdesk names: environment variables are `HEARTDESK_*`, the root is `HEARTDESK_BASE_DIR` (for example `/var/lib/heartdesk`), with `config/`, `data/`, `log/` and `bin/` under it, and the commands are `heartdesk-doctor` and `heartdesk-scheduler`. Old names are not supported.
- Many comments are in Japanese.
- **What has been checked.** On 2026-10-21 the server and the scheduler were run on Windows and on Linux (Ubuntu in WSL) with a synthetic setup, never against real servers: start-up, login, account lockout, the main screens in dark and light themes, receiving signed reports from an agent, alert mail through a local test SMTP server, GeoIP lookups with a synthetic database (and with a missing or broken one), the Nextcloud login button for nine tenant configurations, and the refusal of host-changing operations for remote agents. The commands that host-changing operations would run were checked with fake executables, not on a real host. `go build`, `go vet` and `go test ./...` pass on Windows and Ubuntu in CI; the main packages' tests were also run on Linux.
  - On 2026-12-16 the `agent_silent` alert was run on Windows with a synthetic setup (the server and the scheduler as two processes, a made-up agent, a 2-minute threshold and a 1-minute evaluation interval): one alert when the reports stopped, none while they stayed stopped or after the scheduler was restarted, one when they returned, and none for an agent that never reported. Mail delivery was not part of that check: no mail server was configured, so only the decision and the alert text in the scheduler log were observed.
- **Not checked yet:** host-changing operations on a real host (apt, systemd, fail2ban), the Nextcloud login against a real Nextcloud (the OCS call), lookups with a real GeoIP database or the IPinfo API, mail through a real mail server, and the reverse-proxy rules. Do not rely on any behavior not listed here as verified.
- Known limitations are listed in [Known limitations](#known-limitations).

## Known limitations

These limitations also apply to the embedding API.

- **Sessions are kept in memory.** Restarting the server signs everyone out.
- **Alerts evaluate the machine heartdesk itself runs on.** The scheduler's `alerts` job reads `data/csv/resource_log.csv`, which `collect_resources` writes on that machine, so memory and disk rules are not evaluated per monitored agent. The alert mail has a fixed Japanese one-line body and no server name. The "recovery value" field of a rule is not used. Several settings in `config.toml` (`[scheduler] alert_rules_path` / `alert_state_path`, and most `[alerts]` keys except `rules_file`, `state_file`, `notify_when` and `agent_resources`) are not read by the alerting code.
- **`agent_silent` (a server stopped reporting) is the exception to the line above.** It is evaluated for every agent that has an `[agent."<agent_id>"]` table, the alert names the server, and it is on before you save it in the alert settings (turn it off there if you do not want it). The same is true of `access_changed`, `state_changed_unattended` and `state_gap` (see [Settings change log](#settings-change-log)), of `egress_new_peer`, `egress_volume`, `egress_scan` and `egress_gap` (see [Outgoing traffic](#outgoing-traffic)), of `lan_sweep`, `lan_knock`, `lan_new_device` and `lan_gap` (see [Home network](#home-network)), of `agent_resource_high` (only with `[alerts] agent_resources`) and of `peer_monitor_down` (see [Two monitors](#two-monitors)); every other rule is off until you turn it on. A rule that is on but reaches nobody is listed in the alert settings card and in the change log card. It reads the last stored report of each agent; an agent that has never reported is shown in red but sends no alert. A recipient that is limited to selected rules does not receive it until the rule is selected for that recipient. The "cooldown" field is not used by this rule.
- **Alert mail** is sent over SMTP with STARTTLS on port 587 or 25 and requires a user name and password; a server without STARTTLS is refused. SMTP settings live in `data/json/alert_rules.json` and are not editable in the UI. That file holds the SMTP password in plain text and is written with mode 0600, so the scheduler must run as the same user as the server.
- **`cmd/alerts`** is an older copy of the alert logic that keeps its state in a fixed temporary path. Use the scheduler's `alerts` job.
- **GeoIP** is configured with `[paths].geoip_db` (an absolute path to a MaxMind-format database, also for the optional update job) and, for lookups through the API, the IPinfo token. Without them no country is shown. With an IPinfo API that answers slowly, every lookup of the same address waits up to 3 seconds.
- **Host-changing operations** (Monitor action buttons) run only on the machine heartdesk runs on (the agent configured with `is_primary = true`); remote agents are refused. `apt_update` and the `apt_upgrade` family report "started" even if the command later fails; read `data/json/apt_update_state.json` and `data/log/apt_update_*.log`. There, `maintenance_left_on` says whether the job left Nextcloud in maintenance mode. After an upgrade that failed halfway the mode stays on until the next upgrade succeeds or somebody switches it off; `backup_mariadb` also leaves such a mode on as long as dpkg reports half-installed packages. In every other case the next successful upgrade or backup switches the mode off, also one that somebody switched on by hand. `fail2ban_ban` does not refuse your own or a loopback address, and "unban" works only for the four built-in jails. These operations use `sudo -n` and need a matching sudoers entry.
- **Login failures** are logged with the length and character kinds of the typed password (not the password itself).
- The server expects a single instance per data directory; there is no shared session or lockout store between instances. Two monitors that receive the same reports (see [Two monitors](#two-monitors)) are two separate installations.

## Check that it compiles

```sh
go vet ./...
go build ./...
```

`go build ./...` does not write a binary when several packages are built. To build the server, run `go build .` in the repository root (this writes an executable).

Tests: `go test ./...` (not all packages have tests).

## Build

The server will not start unless a secret named `vendorSecret` is injected at build time. It is the key used to sign and check license keys (HMAC-SHA256 over `<tenant_id>.<agent_id>`). The source deliberately has no default, because anyone who knows the value can create valid license keys.

You choose the value yourself. It must be the same value you use to compute every license key that this build has to accept: the Monitor's own key in `secrets.toml` (see "Run") and the license keys of agents that call `/api/license/verify`. A key computed with a different value is rejected. The value is embedded in the binary, so treat the binary as secret too.

```sh
VENDOR_SECRET="$(openssl rand -hex 32)"   # keep it: you need it again to compute license keys
go build -ldflags "-X github.com/ishizakahiroshi/heartdesk/internal/license.vendorSecret=${VENDOR_SECRET}" -o heartdesk .
```

Without the flag the server stops at start-up with `license verification failed: license: vendorSecret not injected at build time; rebuild with -ldflags ...`. Use the full module path in `-X`. These commands use POSIX shell syntax. On Windows, run them in Git Bash (which ships `openssl`); PowerShell has no `openssl` by default. Output from `openssl` in Git Bash can end with a carriage return: when you redirect it to a file, strip the `\r` (for example `| tr -d '\r'`), or a key will be one byte too long.

## Run (minimal setup)

This is based on the setup used for the 2026-10-21 start-up check; sections that were left empty there are omitted. Samples are in `examples/config/`.

**1. Environment variables**

- `HEARTDESK_CONFIG_DIR`: directory with `config.toml` and `secrets.toml`. If unset, `$HEARTDESK_BASE_DIR/config` is used (or `/var/lib/heartdesk/config` when `HEARTDESK_BASE_DIR` is not set either).
- `HEARTDESK_BASE_DIR`: base directory for data and for `config/users.toml`. **Required** for the server: the process exits if it is unset. Everything heartdesk itself writes goes under it: `data/` (for example `data/vendor/`, `data/json/`, `data/audit/`, `data/nc_extract/`, `data/avatars/`), `data/logs/` (the scheduler's job logs, such as `collect_resources.log`), `log/` (the login event log) and `bin/`. The scheduler and the other commands use the same root; only code paths that run without `HEARTDESK_BASE_DIR` fall back to `/var/lib/heartdesk`. Places on the monitored host (Nextcloud under `/var/www/nextcloud`, `/var/log/nginx`, `/var/log/fail2ban.log*`, `/var/backups/mariadb`, `/etc/...`) and lock files in `/var/lock` are not moved.
- `HEARTDESK_TENANT_ID`: optional. Unset means the tenant `default`, which this minimal setup uses.
- `HEARTDESK_LOGIN_LOG_PATH`: optional. By default the login event log goes to `$HEARTDESK_BASE_DIR/log/heartdesk_login_events.jsonl`. If that directory does not exist, a line is logged at each login and login still works; create it (`mkdir -p "$HEARTDESK_BASE_DIR/log"`) or set this variable to a writable file path to avoid it.

**2. `config.toml`** (in `HEARTDESK_CONFIG_DIR`; sample: `examples/config/config.toml.example`)

- `[server] listen_addr`: listen address. If empty, `:8765` (all interfaces) is used. Prefer loopback behind a reverse proxy.
- `[agent."<agent_id>"]` with `agent_id`, `agent_type` (`vps` or `rental`), `agent_label`: one table per monitored server.
- `[agent."<agent_id>"] intermittent`: optional, default `false`. For a machine that is normally switched off (a desktop PC): while it is silent the wall shows it as stopped instead of bad, and `agent_silent` does not notify. A machine that is on but no longer reports looks the same (unless `awake_with` is set), so do not set it on a server. Somebody works at such a machine directly, which the login record does not show, so `state_changed_unattended` is not sent for it either; the changes are recorded and shown as usual.
- `[agent."<agent_id>"] awake_with`: optional, default empty, only with `intermittent = true`. A list of other agents that run on the same machine (for example the one inside its virtual machine). While at least one of them keeps reporting, the machine is on; when that has lasted longer than the limit in `[agent_health]` and this agent had already been silent for longer than that when the other one last reported, `agent_silent` says that the machine is on but its reports stopped, and the wall shows it in red instead of as stopped. An agent counts as reporting while its last report is at most 10 minutes old, so at least one agent in the list must report more often than that; the 5-minute timer that comes with heartpost is enough. Its machine must also stay on for longer than that limit: a virtual machine that is started only to send one report does not count. The count starts again after an interruption, when the other machine was started again (known from the uptime in its report) or when the alerts were not evaluated for three intervals (at least 15 minutes), so sleeping and waking up send nothing. List only agents that never run while this one is meant to be off. At most one such alert is sent per machine in 24 hours; the notice that it is back is sent when a report really arrives, and only after such an alert. It says until when no further alert is sent, even if the reports stop again. The wall does not wait for the count, so it can be red for a few minutes after the machine wakes up. An unknown agent, or the agent itself, is written to the log at start and ignored.
- `[agent."<agent_id>"] is_primary`: optional, default `false`. Set `true` only for the server that heartdesk itself runs on. For that agent, cards and actions run commands on this machine. For every other agent (including `default_agent`), cards are built only from the reports the agent sends, and a card whose data the agent does not send shows as unavailable.
- `[agent."<agent_id>"] short_name`, `not_measured` and `security_packages`: optional.

  ```toml
  short_name = "web"
  not_measured = { backup = "made by the hosting provider", cert = "no web site" }
  security_packages = ["php8.*"]
  ```

  `short_name` is a short name for the server. `not_measured` lists the checks that are not made on this server on purpose, each with the reason. The names are `services`, `memory`, `disk` (usage), `disk_full` (the day the disk will be full), `load`, `updates` (pending security updates), `reboot` (a reboot is pending), `cert`, `backup` and `jobs` (scheduled jobs); `report` (the server reports at all) cannot be left out. `security_packages` lists name patterns (`*`, `?`, `[...]`) of packages that count as security updates although their repository does not mark them as such. An unknown name, a check without a reason (also when `not_measured` is a plain list of names, or the reason is not a string) or an invalid pattern is written to the log at start and at each reload, and makes [`heartdesk-doctor`](#doctor) fail; the server still starts. Any other value of the wrong type stops the configuration from loading, as for every other setting. `short_name` and `not_measured` are used by [What needs attention](#what-needs-attention): a check listed in `not_measured` is shown there as left out, with your reason, and `updates` also counts the packages in `security_packages`, from the settings of the server's tenant and of this heartdesk together. The [home screen](#home-screen) shows that answer; no other built-in screen and no alert uses these settings.
- `[ui] default_agent`: the agent shown first. It does not make that agent local; see `is_primary`.
- `[ui] default_view`: optional. `"home"` opens [the new home screen](#home-screen) at `/monitor/` for `vendor_staff`; it goes before `default_agent`. Everybody else still gets the screen of `default_agent` (or the list of servers). Takes effect after a restart. Any other value has no effect, is written to the log and makes `heartdesk-doctor` fail.
- `[agent_report] strict_license`: the default is `true`, which rejects a report that has no Bearer (JWT) token. The minimal setup sets `false` so that reports with only the HMAC signature are accepted.
- `[[watch_files]]`: optional, at most 32. Watches something that cannot run an agent by the age of a file it writes:

  ```toml
  [[watch_files]]
  id = "hourly-export"                          # a-z, 0-9, _ and -; not the name of an agent
  label = "hourly export"                       # shown on the wall and in the alert; default: the id
  path = "/var/lib/watch-stamps/hourly-export"  # absolute path on the monitor
  stale_after_minutes = 180                     # default 180
  hint = ""                                     # one more sentence for the alert
  ```

  Only the modification time is read, never the contents, so an empty file that is touched is enough; both the server and the scheduler must be able to see it. The wall shows one line per file under the servers: updated, stopped, or not readable (missing, no permission, or more than 2 minutes in the future). The last two are counted as bad and also appear in the red bar. When the file is older than the limit, `agent_silent` is sent once, and once more when the file is written again; at most one alert that it stopped is sent per file in 24 hours, and the notice that it is back says until when. A file that disappears is judged by the last time that could be read; a file that was never readable sends no alert and is only shown on the wall. The wall is drawn by the server and the alert is sent by the scheduler: a file that only the scheduler cannot see (another user, or `ProtectHome=` in its service) looks fine on the wall. The scheduler then writes the reason to its log, once per change, with the id and without the path. After the monitor's machine starts, a file that is old or missing is not judged for half of `stale_after_minutes` (at least 30 and at most 90 minutes), because nothing could be written while it was off. The labels are shown to everybody who can open the wall, whatever the tenant; the path never leaves the server. An id that is used twice or belongs to an agent, or a path that is not absolute, stops the start. Write all entries in one configuration file.
- `[alerts] agent_resources`: optional, default empty. A list of `memory_high`, `disk_high`, `cpu_high`, `swap_high`, `load_high` and `temp_high`. When a monitored server stays over the threshold of one of these rules, the alert `agent_resource_high` is sent by mail and LINE, all servers in one message, with the value, the threshold, since when, and when the value was measured. Every disk of a server is judged on its own (at most 16: those that are over the threshold, then the fullest ones), so a drive that is always nearly full does not hide another one that fills up; for ntfy that also applies when `disk_high` is in this list. A drive that is unplugged is not reported, neither as full nor as recovered, and is not a new alert when it comes back within 24 hours. The thresholds, how long they must be exceeded and when the same server may be reported again are those of the wall (`resource_thresholds` and the rules in the alert settings card); a rule or a server that is switched off there is not reported, nor is a server whose reports have stopped (that is `agent_silent`). When no report arrived for an hour (or for as long as the threshold must be exceeded or the limit in `[agent_health]`, if one of them is longer), for example because a PC was asleep, the time starts again; for the metrics in this list that also applies to ntfy. Without this setting these go only to ntfy, and the new rule is neither sent nor shown. It goes to LINE by default. **Restart heartdesk (or send SIGHUP) after changing this setting**: the process that receives the reports keeps the settings it started with, and until then disks are not sent; the scheduler writes a warning to the log. The first alert about a disk that is already full may be repeated by ntfy after the change. **If `[line] rules` is already written, add `agent_resource_high` there**: a rule that reaches nobody makes `destination` in `/healthz/duty` false, and with [two monitors](#two-monitors) the standby then stops holding, so that every alert arrives twice. After changing this setting, check that `destination` is true on the monitor that sends. It shares the 3 messages a day of `egress_scan`, `egress_gap`, `lan_sweep`, `lan_knock` and `lan_gap`, of which at most 2 are only about it and the gaps, so that the first scan of a day still gets through; the rest waits for the next day and is left out if the server is back to normal by then. That a server is back to normal is not sent. A name that cannot be used is written to the log and ignored. With [two monitors](#two-monitors), write the same list on both. With several tenants, write it in the shared `config.toml`.
- `[agent_health] vps_alert_min` / `rental_alert_min`: optional, default `15` (minutes) for both. A server whose last report is more than this many minutes old is shown in red, and the `agent_silent` alert is sent for it. The agent reports every 5 minutes, so the default waits for three missed reports.
- `[line] to` and `channel_access_token` (in `secrets.toml`) and `rules` (in `config.toml`): optional. Alerts are also sent to one LINE user from a LINE official account. Without `rules` only `access_changed`, `state_changed_unattended`, `state_gap`, `peer_monitor_down`, `agent_silent`, `egress_new_peer`, `egress_volume`, `egress_scan`, `egress_gap`, `lan_sweep`, `lan_knock`, `lan_new_device`, `lan_gap` and `agent_resource_high` are sent. If `rules` is already written, add the ones you want. When one message covers several rules, LINE and each mail recipient get only the part about the rules they selected. LINE counts every message against the monthly quota of the account; the alerts about outgoing traffic, the home network and `agent_resource_high` are limited to 5 a day together (155 a month) for that reason (see [Outgoing traffic](#outgoing-traffic)). `agent_silent` is not part of that limit: each machine with `awake_with` and each `[[watch_files]]` entry can add 2 messages a day (stopped and back), 62 a month, and an ordinary server has no limit at all. Count them before you list many files.
- `[egress] learn_days`: optional, default `7`. For this many days after a server's first `egress` report with the status `ok` heartdesk only learns whom the server talks to and sends no `egress_new_peer` or `egress_volume`; see [Outgoing traffic](#outgoing-traffic). `0` means no learning (everything is new at the first report); a negative number counts as the default.
- `[[egress.web_crawlers]] agent_id` and `user`: optional, one entry per program whose job is to visit many web sites (a crawler, a link checker). New peers outside on port 80 or 443 of this user on this server are learned and recorded but not reported as `egress_new_peer`. Everything else is reported as before: other ports, peers inside, more than 500 addresses in a minute, a minute whose ports are not all known, and `egress_volume`. `user` is the name in the card "外へ出た通信"; a user without a name, such as one from `DynamicUser=` in systemd, is written as `uid:61234`. systemd normally gives a service the same number each time, but does not promise it; if it changes, the alert comes back. Let the program run under a user of its own, because a program that was tampered with and runs under this user can also reach web servers without an alert. The peers still take up places on the agent (3,000 per user), so a very busy crawler can cause `egress_gap`; heartdesk forgets its web peers first when its own table is full, so that other peers of this user can still be learned and reported. An entry without one of the two values matches nobody. Write all entries in one configuration file: a second file replaces them one by one. Restart heartdesk after changing this setting. With [two monitors](#two-monitors), write the same on both.
- `[lan_watch] learn_days`: optional, default `7`. The same for `lan_watch` and `lan_new_device`; see [Home network](#home-network).
- `[peer] name`, `healthz_url`, `fail_after` and `[alerts] notify_when`: optional, only for a setup with two monitors; see [Two monitors](#two-monitors). Without them nothing is checked and every alert is sent.

An `agent_id` must look like `<tenant_id>-<name>` (for the default tenant: `default-web-01`). The part before the first `-` is the tenant ID and may contain only `a-z`, `0-9` and `_`. Entries in `[agent_keys]` and `[agent_allowed_ips]` whose tenant matches but which have no `[agent."<id>"]` table are dropped at load time with a log message.

**3. `secrets.toml`** (in `HEARTDESK_CONFIG_DIR`; keep it out of git; sample: `examples/config/secrets.toml.example`)

- `[vendor_license] tenant_id` and `license_key`: checked at every start-up. The key has the form `<tenant_id>.<tenant_id>-monitor.<signature>`, where `<signature>` is the lowercase hex HMAC-SHA256 of the string `<tenant_id>.<tenant_id>-monitor` with `vendorSecret` as the key. For the default tenant:

  ```sh
  printf '%s' "default.default-monitor" | openssl dgst -sha256 -hmac "$VENDOR_SECRET" | sed 's/^.*= //'
  ```

  Put `default.default-monitor.` followed by the printed hex into `license_key`.
- `[agent_keys]`: `"<agent_id>" = "<shared key>"`. The key used to sign that agent's reports. An agent with no entry is rejected.
- `[agent_allowed_ips]`: `"<agent_id>" = ["<ip or CIDR>", ...]`. An agent with no entry, or an empty list, is rejected with HTTP 403. The address checked is the one heartdesk sees (a forwarded address is used only when the request comes through a configured trusted proxy).

**4. `users.toml`** (default: `$HEARTDESK_BASE_DIR/config/users.toml`; `HEARTDESK_USERS_TOML` overrides the path; sample: `examples/config/users.toml.example`)

Each `[[users]]` entry has `id`, `username`, `name`, `password_hash`, `role` and `access_screens`.

- `role` is one of `vendor_staff`, `tenant_admin`, `tenant_user`.
- `access_screens` is a list of `monitor` and/or `vendor`. If it is omitted or empty, the user cannot open any screen.
- `tenant_id` is the tenant the user belongs to (`a-z`, `0-9` and `_`). When `tenants.toml` is in use, every `tenant_admin` and `tenant_user` needs one that is listed in `tenants.toml`, or start-up stops. The session tenant then comes from this field, not from the host name of the login request, and a login sent to another tenant's host is refused. Without `tenants.toml` it is optional and login works as before.
- `disabled = true` refuses the user and ends the open sessions, also when another value of the same entry is wrong.
- If a trusted reverse proxy names the users (`HEARTDESK_TRUSTED_PROXY_KEY_FILE`), the names are looked up here as well. A disabled user is refused. With `tenants.toml`, the tenant comes from `tenant_id`, and a `tenant_admin` or `tenant_user` who is not listed is refused. Without `tenants.toml`, a user who is not listed is accepted, so disable a user instead of deleting the entry. The role comes from the proxy, not from this file, and `access_screens` is not used: these users always see the Monitor screen only.
- `password_hash` is the string `bcrypt$` followed by a bcrypt hash, so a stored value looks like `bcrypt$$2a$12$...`. A bare `$2a$...` hash without the `bcrypt$` prefix is refused. The repository has no command that makes this hash, so use a small program outside the repository. In an empty scratch directory, save this as `main.go`, run `go mod init hashgen && go get golang.org/x/crypto@v0.51.0 && go mod tidy` (the pin keeps it on the same `x/crypto` version as heartdesk; the latest one needs a newer Go), then `go run . '<your password>'`:

  ```go
  package main

  import (
  	"fmt"
  	"os"

  	"golang.org/x/crypto/bcrypt"
  )

  func main() {
  	h, err := bcrypt.GenerateFromPassword([]byte(os.Args[1]), 12)
  	if err != nil {
  		panic(err)
  	}
  	fmt.Println("bcrypt$" + string(h))
  }
  ```

  This prints one line to paste into `password_hash`. The password ends up in your shell history; clear it or type it another way if that matters.

**5. Start**

```sh
export HEARTDESK_CONFIG_DIR=/path/to/config
export HEARTDESK_BASE_DIR=/path/to/base
./heartdesk
```

Open `http://<listen_addr>/login` in a browser. After login, the Monitor is at `/monitor/`. (These are the default paths, used when `HEARTDESK_ROUTING_MODE` is unset.)

**6. Agent reports**

`POST /api/agent/report` is authenticated by the signature, not by a login session. The sender sets these headers: `X-Agent-Id`, `X-Agent-Timestamp` (Unix seconds; by default it must be within 120 seconds of the server clock, see `[agent_report] timestamp_skew_sec`) and `X-Agent-Signature` (lowercase hex HMAC-SHA256 of `<timestamp>.<raw body>`, keyed with that agent's `[agent_keys]` value). The JSON body must contain the same `agent_id`. The agent-side sender is [heartpost](https://github.com/ishizakahiroshi/heartpost).

Not part of this minimal setup and not described here: `tenants/<id>/` overrides, the `[security]`, `[alerts]` (except `notify_when`), `[geoip]` and `[nextcloud]` sections, TOTP, and the scheduler.

The login page shows the "Nextcloud" login button only when `HEARTDESK_TENANT_ID` names a tenant in `tenants.toml` that has a public host (the button also needs a reverse-proxy rule that passes `/nextcloud/heartdesk-login` to `<login path>/nc`). In this minimal setup the button is not shown.

Cards for a monitored agent show what that agent reported. With only the basic report from the 2026-10-21 check, cards such as system updates, services, disk and SSL show as unavailable until the agent sends the matching data.

## Revoking an agent

If a server's keys leaked, or a server must no longer report, a `vendor_staff` user can stop it in the Vendor Console card "ライセンス管理", tab "失効". The list offers every agent whose key is in the configuration, that has reported, or that was issued a license here.

- **What stops, at once and also after a restart:** `/api/agent/report` answers 403 to every report of that agent, whether it is signed with the `[agent_keys]` or the `[aggregator_agent_keys]` value; `/api/license/verify` and `/api/license/heartbeat` refuse it too. Nothing that arrived before is deleted.
- **What does not stop:** the warnings about it. The server turns red like any server that stopped reporting, with "（失効中）" after its name, and `agent_silent` is sent once under its usual conditions. So revoking the wrong agent does not go unnoticed. To end the warnings of a server that is gone for good, remove its `[agent."<agent_id>"]` table and its line in `[aggregator_agent_keys]`: either one alone keeps the server on the screen.
- **Undoing it:** issue a license for the same agent ID again ("再発行して戻す" in the same tab opens the form with the ID filled in). The next report is accepted; the license key is the same as before. An offline license for that agent ends the revocation as well. With `strict_license`, a server that was revoked for more than 72 hours gets a new token at heartpost's next license heartbeat (every 6 hours by default) or when heartpost is restarted.
- **After a leak,** put a new value in `secrets.toml` and on the server before you issue again; issuing alone accepts the old key again.
- Only this heartdesk refuses the reports. With [two monitors](#two-monitors), or when the server also reports to an aggregating heartdesk, revoke it on each one.
- The list is `data/license/revoked_agents.json`. If it cannot be read, the server does not start and names the file. A revocation that an earlier version recorded only wrote a line in the license ledger; it still stops nothing until you revoke the agent again.

This was checked with unit tests and synthetic data only.

## What needs attention

`GET /monitor/?api=attention` (also `HEAD`) answers with what somebody has to deal with now. It is decided in one place (`internal/attention`), so that a screen only draws the answer. The [home screen](#home-screen) does that. It makes eleven checks: `report` (does every server still report?), `services`, `memory`, `disk`, `disk_full`, `load`, `updates`, `reboot`, `cert`, `backup` and `jobs`. It does not look at `awake_with` or `[[watch_files]]` yet: a machine with `intermittent = true` is `off` while it is silent, even when it is known to be on.

- **States.** Every check of every server (`machines[].cells[]`) is `stopped`, `act` (with the urgency `today`, `soon` or `later`), `unknown`, `ok` or `off` (with the reason). It starts as `unknown` and changes only with evidence, so a missing or failed value never looks normal. `headline.all_clear` is true only when everything the user may see is `ok` or `off` and nothing is hidden from that user.
- **`services`.** A service that is neither `active` nor `unknown` is `stopped` after two reports that were measured at different times, or when 10 minutes have passed since it was first seen and no better value came. Until then the check is `unknown`. Only the time up to the last report counts, without the time in which the server was silent or heartdesk was not running, and after more than an hour of silence the two reports are counted anew.
- **`memory`, `disk` (the fullest place) and `load` (CPU, swap, load per core, temperature).** The lines and the seconds are the ones of the alerts for that server (`memory_high`, `disk_high`, ... in `data/json/alert_rules.json`, or the built-in values). For the server heartdesk itself runs on, two alerts exist (on its reports and on what heartdesk measures itself): the lower line and the shorter time of the two apply, and the recovery line saved on the screen, for each disk place that was over the line. A value over its line stays `ok` until the seconds have passed (`note` says for how long, such as `93%（3 分前から）`); memory and disk from 97% on do not wait. Memory and disk are checked also when their alert is off; `load` looks only at the values whose alert is on, and is `off` when all four alerts are off or the server has none of the values whose alert is on. While the settings of a tenant cannot be read, its servers are compared with the lines of their last report.
- **`disk_full` (the day a disk place will be full).** heartdesk keeps one measurement of the used and free space per day and place (9 days, in `data/json/attention_track.json`). `act` when the growth of the last 7 days leaves no space within 30 days, or when there is no space left: `today` for the last day, `soon` within 7 days, otherwise `later`; `due` is that day. The growth is the smaller one of the median per day and the average without the measurement that grew most, and space must have grown at least 4 times (or every time, if the server was measured less often), so one big file or a place that is cleaned up every week is not an item. So that an item does not come and go, it goes away at once only when the space lasts for more than 90 days (at the growth it was made for), after a day when it lasts for more than 45 days, and otherwise when the growth has stopped for about a week. `unknown` while the measurements cover less than 5 days, when only two measurements a week apart show the growth, for a place without `used_kb` and `available_kb`, or when the last measurement is older than 36 hours. When heartdesk starts, it reads the last 9 days once for each server, in the background, from the report files (`data/json/agent_reports`); reports stored in SQLite are not read, so there the first 5 days are `unknown`. The urgency of `disk` follows from the growth of the last day or of the week, whichever is faster: `later` when the place does not grow, `today` when the growth is not known, when a second day like the last one would fill it, from 97% on, and for a user from whom `disk_full` is hidden. Only the last measurement of a day counts, so a place that is nearly full only during the night is noticed by `disk`, not by this check. If `disk` and `disk_full` name the same place of a server, they are one item (`checks` lists both).
- **`updates`.** `act` while at least one security update is pending: a package from a `*-security` repository, as for the alert `security_updates_pending`, or one that matches `security_packages`. If updates are installed automatically (`auto_enabled` in the report; when the agent could not find out, `update_svc` is empty and its last answer counts), it stays `ok` ("自動で入る予定") until updates have been seen pending for 48 hours, although the alert is sent at once. Time in which the server or heartdesk was off does not count, and neither does time after the last list that could be read. An old list is still believed when it names an update ("少なくとも 3 件"), but "none" counts only while the list itself is at most 48 hours old.
- **`reboot`.** `act` while the running kernel is not the newest installed one, as for the alert `reboot_required`; `unknown` when a version is empty (unless the report itself says `kernel_outdated`).
- **`updates` and `reboot` are one item for all servers** (`key` is just `updates` or `reboot`), because they are dealt with together: `machines` and `companies` list the servers the user may see, `detail` has the number for each, and urgency, `since` and `measured_at` are the earliest ones. Servers whose value cannot be read are not in it but in `unknown`.
- **`cert`.** The days left are counted from the expiry date in the report at the time of the answer, not taken from the report. `act` below 14 days, or from 30 days on when the automatic renewal failed (`le_status_class` is `danger`; this stays until `le_status` is `更新成功` or `正常（更新不要）` or the expiry date moves on, because other words do not say how the last renewal ended): `today` for the last day and after the expiry, `soon` within 7 days, otherwise `later`.
- **`backup`.** `act` when the newest copy the agent saw was at least 36 hours old at the time of that report, or when it could read every place and found no copy. An agent sends `null` for a place that does not exist, cannot be read or is not configured; if no copy is seen and a place is `null`, the check is `unknown`. A file without content (smaller than 100 bytes, such as an empty input that was compressed) is not a copy; if a place has only such files, that is `act`. If there is no new copy but one with a date in the future or an unreadable date, the check is `unknown`. With two places, one new copy is enough; if the last copy in the other place is old, its date is in `note`. The standard heartpost agent does not report backups: for its servers, write `backup` in `not_measured`, otherwise the missing value becomes an item after 36 hours.
- **`jobs` (scheduled jobs).** Judged only for the server heartdesk itself runs on (`is_primary = true`), from the state file of the scheduler; it is `off` for all other servers. When the scheduler starts, it writes there which jobs it is going to run and how often, so a job that was given up or switched off is not missed. `act` (`soon`, one item for all jobs)
  - when the last run failed, for a job that runs once a day or less often; after two failures in a row, for one that runs every 30 minutes or less often; after two failures and 30 minutes, for one that runs more often;
  - when a run has not finished an hour after it was due (a run that is going on gets twice the time of the last good one on top, the first one 3 hours);
  - when it could not run to its end twice in a row, because it was cut off by a restart or the scheduler was not running at that time (once is not a failure).

  A job that has nothing to work on is not a failure either: `heartdesk_extract` on a server without Nextcloud (no log, no directory for it, and never read before), or `update_geoip_db` without a path or a token still shows as failed on the card of scheduled jobs, but not here. To switch a job off, set `<job id> = false` in `[scheduler.jobs]`. `unknown` until a job has succeeded for the first time, and while the state cannot be read or no job runs at all. If no server is marked `is_primary`, the item (`key` is `jobs`) and the unknown place have no server and are shown to those who also see `watch.notify`.
- **`watch.notify`: can alerts still be sent?** Only for `vendor_staff`, and for everybody without `tenants.toml`; other users are not told when alerts are down, and `headline.all_clear` can be true for them. `stopped` when the scheduler does not run any more, when the evaluation of the alerts has not succeeded for 15 minutes (or two intervals and 5 minutes, if that is longer), when the last alert was not delivered (for 7 days), or when the job that watches the other heartdesk (`[peer]`) is late or keeps failing; the `text` says which. `unknown` right after a start, until the first evaluation is due. `off` when the job `alerts` is switched off or no rule has a destination. `headline.all_clear` is never true while it is `stopped` or `unknown`, and with nothing else to do the headline is `notify_down`.
- **Old and missing values.** A value is too old after 30 minutes, for `disk_full`, `updates`, `reboot`, `cert` and `backup` after 36 hours. For `services` it is 36 hours if the agent sends only changes (its reports carry `agent_schedule`). Dates without a time zone are read in the zone of `reported_at` in the same report. An agent that writes `reported_at` in UTC (`Z`), as the standard heartpost agent does, but these dates in local time gives no way to know its zone: an expiry date, the age of a list and the age of a backup are then off by the difference to UTC (a list or a backup that seems to be up to 14 hours ahead counts as just made). A failed, empty or old value is `unknown`. What was found bad stays an item until a good value arrives, also while the collector fails and after a restart (`data/json/attention_track.json` keeps since when).
- **"The value does not arrive" (`missing:<agent_id>`).** When a value of a server that reports has not been usable for 36 hours, the server gets one item that lists these checks; the cells stay `unknown`. After the server or heartdesk was off for long, the item waits until reports have come in for a while without the value: 30 minutes, 3 hours for `updates`, `reboot`, `cert` and `backup`, and 26 hours for values that an agent which sends only changes repeats once a day. A report that says that the list of updates could not be read (`update_list_status` is `error`) gets this item at once, as the alert `updates_collection_failed` is sent at once. If a check is left out on purpose, write it in `not_measured`.
- **`headline.kind` = `stale`: heartdesk itself does not know.** Reports cannot be saved; or nothing has arrived since the start (only until the silence limit has passed); or no server reports any more and two or more of them (not counting `intermittent` ones) fell silent together, so that no report of any server arrived after them. A server that fell silent while others still reported is `stopped` instead. The items of a `stale` answer are the ones at `as_of`, the last report of any server the user may see, so the server that reported last is not among them. Only `jobs` and `watch.notify` are always the current ones. Right after a start they are the ones at the moment heartdesk last ran, so a server that was silent before the restart keeps its item.
- **Who sees what.** `vendor_staff` sees every server, other users only those of their own tenant. Without `tenants.toml` everybody sees the servers listed in `[agent."<id>"]` (or, if none is listed, every server that has reported), and only `vendor_staff` also those that have just a key in `[aggregator_agent_keys]` and are listed in the settings of their own tenant. A check whose card is hidden from the user (`sec-agent-status` for `report`, `sec-services` for `services`, `sec-resources` for `memory`, `disk` and `load`, `sec-storage-forecast` for `disk_full`, `sec-updates` for `updates` and `reboot`, `sec-ssl` for `cert`, `sec-database` for `backup`, `sec-cron-status` for `jobs`) is only counted in `scope.hidden_checks`; the times of the last reports (`last_report`, `checked_at`, `as_of`) are still returned, so that old values are not taken for current ones.
- **Servers that are not watched.** A server that has only a key and is listed in no settings is `unknown` while it reports, and otherwise only counted in `scope.unlisted` (returned to `vendor_staff`); `headline.all_clear` can still be true. To have it watched, list it in the settings of its own tenant: in a `tenants/<id>/vps/*.agent.toml` file if that tenant uses such files (tables of servers without a file are then ignored), otherwise in an `[agent."<id>"]` table. `scope.unlisted` goes down when it worked.
- **Servers of another tenant without a key here.** A server that is listed only in the settings of its own tenant is judged once this heartdesk has accepted a report from it, until 30 days after its last report. An empty key for it in `[aggregator_agent_keys]` turns that off.
- **After a change of the settings**, send SIGHUP or restart heartdesk. Until then only the scheduled alerts such as `agent_silent` use the new files, so an alert can be sent for a server that is still `ok` here. (`alert_rules.json` needs neither: it is read for every report and every answer.) After SIGHUP without a restart, both the settings heartdesk started with and the new ones are used: a server that was removed from the settings of this heartdesk is still watched as before, and for a server that is in both, the shorter silence limit applies and it counts as `intermittent` only if both say so.
- **[Revoked servers](#revoking-an-agent).** A revoked server stays in the answer with "（失効中）" after its name. Once its last report is too old, `report` is `stopped` like for any silent server (`act` for the server heartdesk runs on, a rental server, and one that never reported), and the item says that its reports are refused because it is revoked. A refused report with a wrong clock does not weaken that. A revoked machine with `intermittent = true` is `off`, with that reason. A revoked server does not count as one of the servers that fell silent together.
- **For a client.** Do not trust an answer older than `valid_sec` seconds (from `generated_at`), and send `X-Requested-With: XMLHttpRequest`, so that an expired login gives HTTP 401 instead of a redirect.

## Home screen

`GET /monitor/?view=home` shows only what needs attention now, in the order of urgency, then what is unknown and what is normal. It is on trial next to the other screens: only `vendor_staff` can open it (others are sent to the screen they had before), and each side links to the other. Set `[ui] default_view = "home"` to open it first.

- It draws the answer of `GET /monitor/?api=attention` and reads it again every minute. When the last answer is older than `valid_sec`, or none came, the heading changes to "いまの状態は分かりません" and nothing is called normal any more. When the login has expired it says so and offers to log in again.
- With more than 10 items, items of the same kind become one row.
- `?view=home&rule=<rule_id>` opens the item that an alert is about: a notifier can put this URL into its message (`rule_id` is the first argument of `Notify`). Every item whose `alert_rules` contains the rule is marked (for `agent_resource_high`, every item about memory, disk or load). If there is none, the screen says so, because the problem may be gone, unknown, or not among the checks.
- **An application built on heartdesk can add to it** (`app.Extensions`, for `app.New`):
  - `Attention` adds checks to `GET /monitor/?api=attention`. `Collect` returns the findings of all tenants, each with its `Company`; heartdesk shows a user only those of the own tenant (one without a company only to those who see everything) and leaves the check out when the user may not see the card `CardID` (hidden, or refused by the rules of the application's own card). When there is nothing to do, return a finding `AttentionOK` or `AttentionOff`: an empty list means that there is no answer yet, and is `unknown`. `Collect` runs for every answer, so let it read only what a scheduled job has saved. If it fails or takes longer than 3 seconds, the check is `unknown`; so is a finding without `MeasuredAt` or one measured longer than `ValidFor` ago. Such places are counted in `counts.elsewhere`.
  - `Pages` adds pages to the navigation (`?view=home&page=<id>`). They need the right to open the home screen and to see their card `CardID`; `Authorize` can add a rule. The styles are the classes in `web/static/css/home.css`.

## Settings change log

An agent can send a snapshot of its server's settings in two collectors: `host_state` (scheduled and resident jobs, watched files) and `access_state` (listening ports, accounts, SSH keys, sudo rights, sshd and PAM settings, remote desktop on Windows). heartdesk compares each snapshot with the one before and keeps every difference. An agent that does not send these collectors is not affected.

- **What is kept.** `data/state_log/<agent_id>.jsonl` has one line per change (when the agent saw it, when it arrived, the section, the name, the value before and after). It is never deleted by age. `<agent_id>.current.json` next to it is the current state. A section that is seen for the first time adds one `first_seen` line, not one line per item. Section names are not fixed: a section heartdesk does not know is compared and recorded in the same way.
- **What does not count as a removal.** A section whose status is not `ok`, that is missing from the snapshot, or that is too large (more than 5,000 items, or a value over 512 bytes) keeps its last readable contents.
- **Late and repeated reports.** A snapshot that arrives after a newer one never changes the current state; a change that only the late snapshot shows is still recorded, marked as late. The order in which snapshots arrive does not matter, and the same report received twice adds nothing.
- **Was somebody there?** Each change has a window (from the previous look to this one) and one of five results: `attended` (somebody was logged in from a device registered on the monitoring wall), `stranger` (only from a device that is not registered, or is registered as paused), `automatic` (unattended-upgrades really installed or removed something in the window), `unattended` (none of these) or `unknown` (the agent does not send the `activity` collector, or the login log does not reach back that far). Machine-to-machine logins (role "machine") do not count. sudo, and logins from the server itself, are taken for the stranger's when a stranger is logged in and that user is not. **Register the devices you log in from**; until then every login is a stranger. A login that arrives later corrects the result.
- **Alerts.** One server gets one message per evaluation, however much changed, and at most 6 messages an hour; what does not fit waits for the next one. The message gives the number of changes per section (keys, accounts, sudo rights, sshd, remote desktop and PAM first), names the first five items, and never contains values. All three rules are on by default:
  - `access_changed`: SSH keys, accounts, sudo rights, sshd, remote desktop (section `remote_desktop`) or PAM settings changed. Sent whoever was there, and the message says who was logged in.
  - `state_changed_unattended`: anything else changed while the result was `unattended`, `stranger` or `unknown`. Sent at least 3 minutes after the report arrived, after judging again. When `access_changed` is off, its sections are handled here. Not sent for an agent with `intermittent = true`.
  - `state_gap`: the record has a gap. A snapshot or a section has not been collected for 30 minutes (including a section that was never readable, for example because the agent may not read sudoers), the snapshot heartdesk holds has differed from what the agent says for 30 minutes, the agent has kept saying for 30 minutes that it last looked at its settings more than 2 hours ago, the agent dropped reports, or one of the limits below was reached. For an agent with `intermittent = true` the 30 minutes end at its last report, so the time it is switched off does not count.
- **Limits per server**, so that one server cannot use up the time or the disk of the monitor. Reaching one is reported by `state_gap`, never passed over in silence:
  - More than 1,000 changes (or 1 MiB) in one snapshot become one line with the number per section; this is always reported.
  - 10 MB of new lines a day (Japan time); then one line says that recording stopped, and it resumes the next day. Changes of keys, accounts, sudo rights, sshd, remote desktop and PAM may use 2 MB more.
  - 64 sections per collector and 8 MB of current state; a section over the limit is not taken in.
- **Where to see it.** The Monitor card "サーバーの設定の変化" (`GET /monitor/?api=state_changes[&agent=<agent_id>][&limit=<n>]`, newest first, and `GET /monitor/?api=state_current&agent=<agent_id>`). Login, card access and the tenant boundary are checked as for the inventory. Invisible and direction-changing characters in the values are shown as `?`.

Limits of what it can tell:

- An SSH session that is left open from a registered device counts as "somebody was there" all the time, so `state_changed_unattended` stays silent for that server. `access_changed` is not affected.
- An agent that is listed only in `[aggregator_agent_keys]`, without an `[agent."<agent_id>"]` table, is recorded and shown but sends no alerts (the same as for the inventory rules).
- The log grows forever. One line is about 400 bytes: 10 changes a day are about 1.5 MB a year for one server. The daily limit keeps the worst case at about 4 GB a year for one server.
- Disconnects without a user name (sshd writes them for everyone who fails to log in) are only counted per day, not kept in the login log, unless a login from the same address came before.
- When the agent sends `updates` much less often than the snapshots, an automatic update can be reported before its log arrives. The log has no time zone; the offset in the `activity` collector is used, or UTC and the offset of the report when there is none.
- The alerts about pending updates ignore a value that is more than 3 days old.
- A server that is taken over can send false snapshots. The record shows what the agent said, not what is true.

## Outgoing traffic

An agent can count what its server sends out and report it in the `egress` collector: the address, the port, the protocol, the user, the program when it is known, and the number of packets and bytes; never the contents. heartdesk remembers whom each server talks to and says so when that changes. An agent that does not send this collector is not affected: no file, no card and no alert setting appears for it.

- **What is one peer.** User, protocol, port and address. Addresses outside are grouped (IPv4 by /24, IPv6 by /48), because large services change theirs often. Addresses inside (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, `fc00::/7`, `fe80::/10`) are kept one by one. Some rows have no address, only an amount: Tailscale's own packets, traffic that did not fit into the agent's table (`overflow`) and TCP or UDP without an owner (`unowned`, for example what the kernel sends after a program has closed). They are never reported as new peers, but their volume is compared like any other.
- **Learning.** For `[egress] learn_days` (default 7) after the first `egress` report of a server that says it is counting (status `ok`) arrived, peers are only learned. A restart does not change that start, and the days before counting worked do not use up the period. When it is over, one message says how many peers were learned. Whether something happened during the learning is decided by the time of the event, not by its arrival, so reports that were held back while heartdesk was down are learned too.
- **Alerts.** One server gets one message per evaluation, counted apart from the settings changes so that neither can hold back the other. A message names at most five peers; the rest is a number. All four rules are on by default:
  - `egress_new_peer`: a peer that is not in the table, after the learning. It is learned at the same time, so each peer is reported once. More than 40 new peers of one user within a minute (`egress_burst`) belong here too, because ordinary programs do that, but only when all of them are outside, there are at most 500 addresses, and the single events of the same minute show that only one or two of the ports 53, 80, 123 and 443 were used. Not for a user in `[[egress.web_crawlers]]`, as long as it only reaches web servers outside.
  - `egress_volume`: the bytes of one hour to one peer exceeded five times the largest hour so far, and 50 MiB. Not during the learning. A total that covers several hours, because the counting had stopped, is recorded and shown but not compared.
  - `egress_scan`: the agent saw more than 40 new peers of one user within a minute (except the case above), or one user reached for more than 20 new inside addresses within 10 minutes. Also during the learning. The same user is reported once an hour.
  - `egress_gap`: the agent's counting table was missing, changed or cleared, or could not be read and was made again, the table filled up so that part of the traffic was counted without its peer, the agent has not been able to count for 30 minutes, `egress` has not arrived for 60 minutes although other reports of the same server kept arriving (once per outage; a server that is silent altogether is the business of `agent_silent`), the agent dropped events, an event was unreadable, or one of the limits below was reached. Also during the learning.
- **How many messages.** `egress_new_peer`, `egress_volume` and `lan_new_device` (see [Home network](#home-network)) together: the first message of a server is sent at once, the next one 12 hours later at the earliest (outgoing traffic and home network are spaced separately), and at most 2 a day for all servers. `egress_scan`, `egress_gap`, `lan_sweep`, `lan_knock`, `lan_gap` and `agent_resource_high` together: at once, at most 3 a day for all servers, at most 2 of them for one server (outgoing traffic and home network together), so that a server that was broken into cannot use up the messages of the others, and at most 2 that are only about gaps and `agent_resource_high` or only about the other three rules, so that these cannot hold back a scan. The first message of the day about a scan of a server that has sent none yet is not held back by that last limit, so that devices in a home network cannot delay the scan alert of another server; those of their own server can wait until the next morning. A day starts at 8:00 in the morning in Japan, so that what had to wait does not arrive at night. What does not fit is not dropped: it goes into the next message, and what has waited longest comes first, whichever of these rules it is about. The numbers are fixed, and low enough that even a free LINE account (200 messages a month) has messages left for changes of SSH keys. The alerts about settings changes are not limited by this.
- **Late, repeated and reordered reports.** Every event has an ID and is counted once. The order of arrival does not matter. A report without `egress` is not taken for "no traffic": the agent leaves it out when nothing is new. The agent sends it at least every 10 minutes, so an hour without it is a gap (see `egress_gap`). This is not judged for an agent that reports less often than every 30 minutes.
- **What is kept.** In `data/egress_log/<agent_id>/`: `current.json` has the learned peers and is never deleted by age; delete it to start the learning again. `arrivals.json` holds the time of the last reports. `<yyyy-mm-dd>.jsonl` has the events and hourly totals by the day they arrived (Japan time) and is deleted after 90 days. After a crash a line can be there twice with the same `id`.
- **When the table is damaged.** An unreadable `current.json` is moved to `current.json.corrupt-<time>`, the learning starts again and `egress_gap` says so. With [two monitors](#two-monitors) you can take the table of the other one instead: stop heartdesk and its scheduler on the damaged side, copy `data/egress_log/<agent_id>/current.json` from the other monitor to the same place (same owner as the files next to it, mode 0600), and start them again. Reports that arrive in the meantime are sent again by the agent.
- **Limits per server.** Reaching one is reported by `egress_gap`, never passed over in silence:
  - 10,000 learned peers, at most 5,000 of them for one user. When it is full, peers that have not been seen for more than 30 days are forgotten, the oldest first (such a peer is new again when it comes back), and so are the web servers visited by a user in `[[egress.web_crawlers]]`, whatever their age. Only when there are none, further new peers cannot be learned or reported; the rows without an address have 1,000 places of their own.
  - 10 MB of new lines a day.
  - 3,000 events in one report, 64 bytes per name (longer names are shortened and marked), 1 PiB per number, and times up to 8 days old. Hourly totals older than that, or covering more than 8 days, are dropped without a notice.
- **Where to see it.** The Monitor card "外へ出た通信" of a server that sends `egress` (`GET /monitor/?api=egress_peers[&agent=<agent_id>][&limit=<n>]`, newest peers first). Login, card access and the tenant boundary are checked as for the settings change log. The four rules appear in the alert settings when the first `egress` report has arrived.

Limits of what it can tell:

- Whatever the server did before and during the learning is taken for normal.
- A new address inside a known /24 or /48 is not a new peer. A program that talks to many addresses (a crawler, a recursive resolver) keeps producing new peers.
- A server that already talks to more than 20 inside addresses when it starts to report causes one `egress_scan`.
- When two servers keep causing `egress_scan`, `egress_gap`, `agent_resource_high` or the alerts about the home network on one day, the 3 messages can be used up; those of the other servers then arrive the next morning. The card shows everything at once.
- The names of the programs come from the server and are easy to fake. A server that is taken over can send false reports or none at all.

This was checked with unit tests and synthetic data only.

## Home network

Phones and household appliances cannot run an agent. One server on the same network can count what they send to it and report it in the `lan_watch` collector: a device that looks for many other devices, a device that tries a port of that server that is not in use, and a device that is not in the list kept on that server. An agent that does not send this collector is not affected: no file, no card and no alert setting appears for it.

- **What is known about a device.** The short name and the kind (appliance, phone, PC, router) that the server gives it, or `unknown-` and six characters for a device that is not in the list. The hardware (MAC) address stays on the server. heartdesk refuses a name that looks like a hardware address and keeps nothing of an event but the fields it needs. A device that did nothing of the above does not appear at all. An event has its time, so it does say that this device was in the network then.
- **Learning.** For `[lan_watch] learn_days` (default 7) after the first `lan_watch` report that says it is counting (status `ok`) arrived, devices that are not in the list are only recorded. When it is over, one message says how many devices are in the list and how many are not.
- **Alerts.** One server gets one message per evaluation. All four rules are on by default:
  - `lan_sweep`: one device looked for many addresses within 15 minutes or, more slowly, within a day. How many is set on the server. Also during the learning.
  - `lan_knock`: one device tried ports of the server that are not in use: three or more, or one that is often used for break-ins (22, 23, 135, 139, 445, 1433, 2323, 3306, 3389, 5432, 5555, 5900, 5985, 6379, 7547). Anything else is only recorded and shown. Also during the learning.
  - `lan_new_device`: a device that is not in the list, after the learning. The message says when it may only be a phone that changed its address.
  - `lan_gap`: the same as `egress_gap`, for `lan_watch`; also when the server uses another network interface than before. Also during the learning.
- **How many messages.** They share the numbers of the alerts about [outgoing traffic](#outgoing-traffic); no message a day is added.
- **What is kept.** In `data/lan_log/<agent_id>/`, the same files as for outgoing traffic: `<yyyy-mm-dd>.jsonl` has the events and is deleted after 90 days. `current.json` has, for each device with an event, the day of the first one and how many there were, and is never deleted by age. Deleting it starts the learning again. The events are taken out of the general copy that heartdesk keeps of every report.
- **Limits per server.** 2,000 devices; when it is full, 100 devices that are not in the list are forgotten, the oldest first, which only affects the numbers on the card. When there are none to forget, `lan_gap` says so. 2,000 findings that wait to be sent; when a device floods the network with made-up addresses, findings about devices that are not in the list make room, the oldest first, and `lan_gap` says how many were lost. Findings about devices in the list are never dropped for them. The other limits are those of outgoing traffic. An event with a wrong name, port or number is not recorded, and `lan_gap` says how many there were.
- **Where to see it.** The Monitor card "家の網" of a server that sends `lan_watch` (`GET /monitor/?api=lan_watch[&agent=<agent_id>][&limit=<n>]`, newest events first, from the newest 20 MB of the records), with the same checks as the card about outgoing traffic. The four rules appear in the alert settings when the first `lan_watch` report has arrived.

Limits of what it can tell:

- Only what reaches that one server is seen, and nothing while it is off. What a device sends to the Internet or to another device is not.
- A device that searches very slowly, over IPv6 or only for devices that announce themselves is not noticed, and a device can pretend to be another one.
- A phone that changes its address is a new device each time.

This was checked with unit tests and synthetic data only.

## Two monitors

Two heartdesk installations can receive the same reports, so that one keeps watching while the other is down. Each one records, shows and evaluates everything by itself. In `config.toml` of each:

```toml
[peer]
name = "monitor-b"                                           # shown in the alert
healthz_url = "https://monitor-b.example.com/healthz/duty"   # the other monitor
fail_after = 3                                               # failures in a row; default 3

[alerts]
notify_when = "always"                                       # default; "peer_down" on the standby
```

- The scheduler requests `healthz_url` once a minute (`http` or `https`, no redirects, 10 seconds, at most 4 KiB; only HTTP 200 with `"status":"ok"` counts as up). The result is kept in `data/json/peer_state.json`. After `fail_after` failures in a row the `peer_monitor_down` alert is sent once, and once more when the other monitor is back. Both sides do this, whatever `notify_when` says. While nobody would receive the alert it stays pending.
- With `notify_when = "peer_down"`, the alerts that both monitors can see (those made from the agents' reports, and the wall's ntfy) are held instead of sent, but only while the other monitor confirms that it is on duty. `/healthz/duty` must say that its `notify_when` is `always`, that its last successful evaluation is at most 15 minutes old, and that it has a destination for its alerts; and the answer must come from another monitor, not from this one. If any of these is missing, alerts are sent as usual. `not_holding` in `peer_state.json` and the scheduler log give the reason.
- **Point `healthz_url` at `/healthz/duty`.** With the plain `/healthz` only the up/down notice works: nothing is held, and both monitors send every alert.
- Alerts about the machine heartdesk itself runs on (memory, disk, services, threat score, account lockout, the Nextcloud audit log) and `agent_silent` are never held. `agent_silent` can therefore arrive from both monitors. The exceptions are the machines with `awake_with` and the `[[watch_files]]`: while the other monitor is on duty, the standby neither sends `agent_silent` for them nor marks it as sent, and when it takes over it tells what is still stopped then, also when the other monitor has already told it. Write these settings the same on both.
- When the other monitor is judged to be down, or stops being on duty, the held alerts from the last 10 minutes before that are sent (from its last answer or last evaluation if that is earlier). Older ones are dropped, because the other monitor had time to send them. From then on alerts are sent directly.
- Cooldowns, "already sent" marks and recovery notices advance on the standby exactly as if it had sent the alerts, so it does not repeat old ones when it takes over.
- The standby counts the daily limits of the alerts about [outgoing traffic](#outgoing-traffic) like the primary. An alert that the primary still keeps back because of them is not dropped after 10 minutes: `/healthz/duty` lists marks of the waiting alerts, and the standby sends those when it takes over.
- When the primary comes back, it receives the reports it missed and sends its own alerts for them, so a change that happened while it was down can arrive twice.

Use the same alert rules on both. A rule that is on only at the standby is held although the primary does not send it. `/healthz/duty` says that the last alert was delivered, not that somebody read it.

This was checked with unit tests and synthetic data only, not with two real monitors.

## Replacing the server without refusing requests (systemd socket activation)

When systemd starts heartdesk with socket activation, heartdesk uses the socket that systemd holds instead of opening `listen_addr` itself. Restarting the service (for an update) then does not refuse requests: the ones that arrive between the old process stopping and the new one starting wait in the socket and are answered by the new process. The old process finishes the requests it is serving (up to 15 seconds) before it exits. Without socket activation heartdesk listens on `listen_addr` as before.

heartdesk expects exactly one socket. A different number of sockets stops start-up with an error. The socket's address is used even when it differs from `listen_addr` (the log says so); keep the two the same.

```ini
# /etc/systemd/system/heartdesk.socket
[Socket]
ListenStream=127.0.0.1:8765

[Install]
WantedBy=sockets.target
```

```ini
# /etc/systemd/system/heartdesk.service (add to the existing unit)
[Unit]
Requires=heartdesk.socket
After=heartdesk.socket
```

Enable the socket once with `systemctl enable --now heartdesk.socket` (stop the service first, so that the address is free), then `systemctl restart heartdesk.service` for each update. Do not stop the socket unit during an update: while it is stopped, the address is closed.

This was checked with unit tests (the socket passed by systemd is used, requests that connect before the server accepts are not refused, the variables are removed after use, and other processes' sockets or a wrong number of sockets are not taken). A restart under a real systemd has not been checked yet.

## Doctor

`heartdesk-doctor` checks that the templates, the JavaScript files and the configuration agree with each other. It reads `web/templates` and `web/static` from the **current directory**, so run it from the root of this repository:

```sh
HEARTDESK_CONFIG_DIR=/path/to/config go run ./cmd/heartdesk-doctor
```

It also lists mistakes in the `not_measured` and `security_packages` settings of the tenant in `HEARTDESK_TENANT_ID`.

It is a development check of the source tree, not a diagnosis of a running server. `heartdesk-doctor env` checks the environment variables: only `HEARTDESK_BASE_DIR` is required, and it reports which config directory and tenant would be used when `HEARTDESK_CONFIG_DIR` or `HEARTDESK_TENANT_ID` is unset.

## Health check

`GET /healthz` (also `HEAD`) needs no login and returns HTTP 200 with the body `{"status":"ok"}`. It returns no version, host name or configuration. Use it for uptime monitors, load balancers and container health checks.

```sh
curl -i http://127.0.0.1:8765/healthz
```

Other methods get HTTP 405.

`GET /healthz/duty` also needs no login. It is what another monitor reads (see [Two monitors](#two-monitors)):

```json
{"status":"ok","duty":"always","evaluated_at":"2026-12-25T03:00:00Z","destination":true,"wall_destination":false,"instance":"<changes at every start>"}
```

`duty` is `notify_when` (empty until the scheduler has evaluated the alerts once), `evaluated_at` is the last evaluation that succeeded, `destination` is true when every enabled rule about the agents reaches somebody and the last alert was delivered, and `wall_destination` is the same question for the wall's ntfy. While alerts wait for a daily limit there is also `waiting`, a list of marks (hashes) by which the other monitor recognizes its copies of them. It returns no name, address or text, but somebody who knows the ID of an agent can work out whether an alert about it is waiting. **Let only the other monitor reach `/healthz/duty`**, for example with an address rule in the reverse proxy.

## Layout

```
main.go              entry point: loads config, wires routes, starts the HTTP server
app.env.example      sample environment variables
examples/config/     minimal sample config.toml, secrets.toml and users.toml
internal/            shared packages: config, routing, auth, authz, alerts, scheduler,
                     vendorsvc (SQLite stores), license, navmeta (card registry), and others
core/monitor/        the Monitor: HTTP handlers, card APIs, agent report receiver
core/vendor_console/ Vendor Console exports and license-key rotation
cmd/                 command-line tools: alerts, heartdesk-doctor, heartdesk-scheduler
web/                 HTML templates and static files (CSS, JS), embedded into the binary
```

## Configuration

Settings are read from TOML files in the directory given by `HEARTDESK_CONFIG_DIR`, plus a few environment variables. `app.env.example` lists sample environment variables; see the note at the top of that file about which ones the current code reads. The tenant is chosen with `HEARTDESK_TENANT_ID` (default tenant ID: `default`). For a minimal working setup, see "Build" and "Run (minimal setup)" above.

The wall view can also show a sibling-activity section fed by an external
aggregator: drop a `sibling_metrics.json` file into
`$HEARTDESK_DATA_DIR/json/` (next to `wall_settings.json`). The format is
shown in `examples/sibling_metrics.json.example`; a `null` field means the
source could not determine the value and is displayed as "—". A missing or
invalid file simply hides the section, and data older than two hours is
marked stale.

## Embedding the application

The standalone manual alert evaluator is also available as the public `alertscli`
package. `alertscli.New(Options).Run(testMail)` performs one historical CLI cycle;
`Options.Paths` lets an embedding application supply all seven input/output paths
independently, while `TestSubject` and `TestBody` customize test-mail identity.
Omitted options retain standalone defaults. `Options.Dependencies` replaces clock,
file, command and mail effects per runner for synthetic verification. `Run(true)`
still performs normal evaluation before the execution stamp, test mail and state
save. This compatibility runner retains the manual CLI's legacy state and
best-effort behavior; it does not use the scheduler's alert evaluation semantics.

The public `github.com/ishizakahiroshi/heartdesk/app` package assembles the same
Monitor, authentication, report receiver and scheduler used by the standard CLIs.
Pass an absolute `Options.BaseDir`, explicit `ConfigDir` / `DataDir` when needed,
and either `Config`, `ConfigLoader`, or configuration files loaded with
`app.LoadConfig(configDir, tenantID)`. `ConfigLoader` serves the shared tenant
configuration cache as well as startup. The agent report, license verify and
heartbeat endpoints reject unknown tenants before any configuration is loaded or
cached. A tenant is known when it is the default or running tenant, is listed in
the routing configuration, has a `tenants/<id>` directory, appears as an agent_id
prefix in the default configuration, or `Options.TenantExists` returns true for
it. A successful `ConfigLoader` call does not make a tenant known, so an embedding
application that serves tenants only through `ConfigLoader` must also set
`TenantExists`. A supplied `Config` and `Environment` map
are copied; hook implementations and returned configuration must remain immutable.

An embedding application may set `Config.NCFileAccessDefaultServiceAccounts` to
define its own fallback for file-access alert classification. Supply it on both
the startup configuration and each `ConfigLoader` result. It is an in-memory
embedding field, not a TOML option. The optional `service_accounts` JSON setting
takes priority when present: `[]` disables service classification and a custom
list replaces the fallback. Missing or null uses the configuration's fallback;
standalone heartdesk assumes no service accounts.

`MonitorIdentity.LegacyStorageNamespace` optionally imports collapsed-card,
server-tree and sidenav-order preferences from a previous namespace before
rendering. The current namespace takes precedence whenever its key exists;
unknown or malformed old values are ignored and old keys are retained. The
default is empty, which disables migration.

```go
runtime, err := app.New(app.Options{BaseDir: root, Config: cfg})
if err != nil {
    return err
}
defer runtime.Close()
return runtime.Run(ctx)
```

`New` validates and assembles the application. It does not listen, open application
databases, run jobs, send notifications, or run privileged startup maintenance.
`Prepare(ctx)` opens durable stores and restores report state and token revocations.
`Handler()` returns HTTP 503 until preparation succeeds, including on `/healthz`.
For an HTTP server owned by the caller, call `Prepare(ctx)` before serving
`Handler()`. `Run(ctx)` calls `Prepare`, runs the normal startup maintenance, and
serves HTTP. `RunScheduler(ctx)` calls `Prepare` and starts the configured jobs;
`SchedulerOnly` supports a separate scheduler process. `Close` cancels work, waits
for active requests and jobs, and closes databases owned by the runtime. Request
handlers and jobs must honor context cancellation.

The current stores and registries permit **one runtime per process lifetime**.
After initialization has begun, another `New` fails with `ErrRuntimeInitialized`,
including after failure or `Close`. A runtime may start the Monitor and scheduler
once each. Preparation is idempotent; a failed preparation remains failed.
SIGHUP / `app.ReloadConfigCache()` clears tenant configuration cache entries.
Routing, environment snapshots, cookies, templates, extensions and startup config
remain fixed until process restart.

`Options.Extensions` registers additional cards, GET/HEAD APIs, POST actions and
GET exports. Hooks receive a `RequestContext` with the shared configuration,
routing, session, agent identity and template renderer. Screen, card, component,
capability, tenant and agent checks remain in the shared dispatcher. `AllActions`
adds required permissions, and `AnyActions` requires at least one listed permission.
`Endpoint.ReadOnly` classifies an added action before session creation; it does
not skip those permission checks or CSRF. `Endpoint.AliasFor` adds an action name
for an existing standard action and checks both names' permissions.

Additional `TemplateFS` and `StaticFS` assets cannot replace standard files or
template definitions. Card IDs, API/action/export names, jobs and overlapping
routes fail initialization on collision. `Routes` require shared screen
authentication or an explicit independent authenticator; `Methods` can restrict
them further. `Jobs`, `Notifiers`, and `OnReportSaved` attach application behavior
without copying the standard runner. Report hooks run after authentication and
successful durable persistence.

A `Notifier` can also implement `DestinationReporter` (`HasDestination(ruleID string) bool`)
to say whether it has a destination for a rule. `GET /healthz/duty` and the "no destination"
notice on the screens use the answer. A notifier without it is trusted once it has delivered
an alert in the last 30 days.

These names are taken by heartdesk; an application that already uses one of them for its own
extension stops at start-up with a collision error and has to rename it: the APIs
`state_changes`, `state_current`, `egress_peers`, `lan_watch` and `attention`, the cards
`sec-state-changes`, `sec-egress` and `sec-lan-watch`, the route `/healthz/duty`,
the template `home` (`home.html`), the static files `js/home.js` and `css/home.css`, and, only when
`[peer]` is configured, the job `peer_check`.

`app.ValidateCardConfiguration` checks extension definitions, configured card IDs
and legacy aliases without initializing a runtime. Customer diagnostics can use
this function without maintaining a second copy of the standard card registry.

Customer handlers can reuse `app.RequireScreen`, `WriteActionError`,
`SetDownloadHeader`, `CSVSafe`, `CSVBOM` and `ParseIntParam`. Screen authorization
uses the same session, method and CSRF checks as the standard middleware.
`app.JST`, `FormatDatetime` and `ParseTimestamp` preserve the standard presentation
formats. The public `httpx` package shares the internal client's TLS transports,
body limits, headers and context cancellation behavior.

`Card.ClientOnly` keeps the initial card shell and evaluates its `Data` callback
only through the authenticated card-refresh endpoint.

`DefaultTenantID`, `SelfServiceName`, `ExtractJobID`, routing, branding and cookie
options preserve an embedding application's existing identities. `LicenseConfig`
passes signing material in memory and fixes it before request handlers start.
Its `Issuer`, `Audience`, `OfflineAudience`, `OfflineType` and
`OfflineFilenameExtension` retain the standalone defaults when empty; explicit
values preserve an application's existing tokens and offline download names.
`ActionPermissionAliases` maps shared action names to existing policy keys so
explicit grants and denials survive renamed actions across policy layers.
Omitting `VerifyLicense` keeps the standard license verifier; a nil callback does
not disable verification. Authentication helpers such as `DefaultSessionManager`,
`DefaultStore`, `SessionFromRequest`, `ActionAllowed` and `CanUseCard` expose the
same stores used by the runtime. See `app/testdata/external` for an external-module
compilation fixture with no imports from `heartdesk/internal`.

Report observers receive private copies of configuration and collector payloads;
editing them cannot alter the receiver's caches. User-store path selection honors
explicit options, then existing process environment, then the standard default.

`AuthIdentity` preserves an application's existing login presentation, Nextcloud
entry path, challenge cookie, TOTP issuer and unregistered-account message.
`OperationalIdentity` preserves lock names, script metadata and the trusted audit
principal. `MonitorIdentity` controls display names, browser preference keys and
login-history wire/export names; `VendorName` sets the license attribution.
These optional configurations are validated and copied at startup, and empty
fields keep the standalone defaults. Nextcloud entries must be root-relative paths.

`CardAliases` maps former card IDs to registered current cards when reading
existing policy and preference files. It does not migrate those files on read.
Policy precedence across role, tenant, agent and user layers remains unchanged;
colliding old/current keys in one layer use the more restrictive card mode.
API and export endpoints may also use `AliasFor` to expose a former name for a
same-kind built-in target. Both the alias and its target must authorize the request.
Nextcloud extraction writes to the configured event and access-event directories,
so producers and score readers can continue sharing an existing data location.

## Dependencies

- Go 1.25.13 or later (see `go.mod`; an older `go` command downloads that toolchain by itself unless `GOTOOLCHAIN=local` is set)
- The agent-side signing package from heartpost (`github.com/ishizakahiroshi/heartpost`)
- SQLite through `modernc.org/sqlite` (no cgo)
