# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

## [0.4.0] - 2026-12-26

### Added

- Home screen `GET /monitor/?view=home`, on trial for `vendor_staff`: only what needs attention now,
  what is unknown and what is normal, drawn from `GET /monitor/?api=attention`. It says
  "いまの状態は分かりません" when the answer is too old or does not come.
  `?view=home&rule=<rule_id>` marks the item an alert is about. The other screens are unchanged
  except for a link to it. See "Home screen" in the README. An embedding application that has its own
  template `home`, `js/home.js` or `css/home.css` has to rename it.
- `[ui] default_view = "home"` opens that screen first. Without it nothing changes.
- `app.Extensions` has `Attention` (checks an application adds to `GET /monitor/?api=attention`) and
  `Pages` (pages it adds to the home screen). Both go through the same tenant and card rules.
- `GET /monitor/?api=attention`: what needs attention now, decided in one place and cut down to
  the servers and cards the user may see. It makes eleven checks: whether every server still
  reports, stopped services, memory, disk usage, the day a disk will be full, load (CPU, swap,
  load per core, temperature), pending security updates, a pending reboot, the expiry of the
  certificate, the age of the newest backup, and the scheduled jobs of heartdesk itself. It also
  says whether alerts can still be sent (`watch.notify`). Memory, disk and load use the lines and
  the seconds of the alerts for that server.
  Security updates and reboots are one item for all servers the user may see. A server that installs
  updates automatically gets 48 hours (while it is on) before its pending updates become an item. The standard heartpost
  agent does not report backups; list `backup` in `not_measured` for its servers. A server that reports
  but whose value has not been usable for 36 hours gets one item for that. Since when something is
  bad is kept in `data/json/attention_track.json`, so it survives a restart and a collector that
  starts to fail. For the day a disk will be full, the first start reads the report files of the
  last 9 days once, in the background; they can be large. A missing or failed value is "unknown", never "normal", and so is the whole answer
  while reports cannot be saved, right after a start, and when no server reports any more and two
  or more fell silent together (the answer is then the one at the last report). For this the report
  receiver remembers (in memory) when it last refused a report of a registered agent or could
  not save one, and heartdesk writes the time to `data/json/monitor_alive.json` once a minute.
  Screens, alerts and the answers of the receiver are unchanged. See "What needs attention" in
  the README.
- `[agent."<agent_id>"] intermittent = true` for a machine that is normally switched off, such
  as a desktop PC. While it is silent the wall shows "停止中" instead of an error, and
  `agent_silent` does not alert. A machine that never reported is still shown as an error.
- Three optional settings for each server, in `[agent."<agent_id>"]`: `not_measured` (checks
  that are not made on it on purpose, each with the reason), `short_name`, and
  `security_packages` (name patterns such as `php8.*` of packages that also count as security
  updates). `GET /monitor/?api=attention` uses them (`not_measured` for the checks it makes);
  the new home screen shows that answer, no other screen and no alert does. An unknown check
  name, a check without a reason, `report` in `not_measured` or an invalid pattern is written
  to the log and makes `heartdesk-doctor` fail; the server still starts. Without these keys
  nothing changes.
- Reports from a Windows PC, whose drives arrive as `C:`, `D:`, ... The wall shows the fullest
  drive in the disk meter and lists the free space of every drive in the detail sheet.
- Settings change log. When an agent sends snapshots of its settings (`host_state`,
  `access_state`), heartdesk compares each one with the one before and keeps every
  difference in `data/state_log/<agent_id>.jsonl`, which is not deleted by age. Late
  snapshots never overwrite the current state, repeated reports add nothing, and a section
  that could not be read is not taken for a removal. Each change says whether somebody was
  logged in from a registered device, only a stranger was, an automatic update ran, nobody
  was there, or that this is unknown. New Monitor card "サーバーの設定の変化" with the APIs
  `state_changes` and `state_current`. The size of one report's changes, of one day and of
  the current state is limited per server; reaching a limit is reported.
- Alert rules, all on by default, none of which is sent for an agent that does not send the
  snapshots: `access_changed` (SSH keys, accounts, sudo rights, sshd or PAM settings changed,
  whoever was there), `state_changed_unattended` (other settings changed while nobody was
  logged in from a registered device and no automatic update ran) and `state_gap` (a
  snapshot was not collected, the agent stopped looking or dropped reports, or a limit was
  reached). One server gets one message per evaluation and at most 6 an hour.
- Outgoing traffic. When an agent sends the `egress` collector, heartdesk learns whom each
  server talks to and keeps the table in `data/egress_log/<agent_id>/`, with the events and
  hourly totals of the last 90 days. Every event is counted once by its ID, late, repeated
  and reordered reports give the same table, and everything is limited per server; reaching
  a limit is reported. New Monitor card "外へ出た通信" with the API `egress_peers`, shown only
  for servers that send it. `[egress] learn_days` (default 7) sets how long a server is only
  learned, from the first report that says it is counting. `[[egress.web_crawlers]]` names a user
  on a server whose job is to visit many web sites; its new web peers are recorded but not
  reported. See "Outgoing traffic" in the README.
- Alert rules for it, all on by default, none of which is sent, shown or missed as "no
  destination" until a server sends `egress`: `egress_new_peer` (a peer that was not learned,
  and one notice when the learning is over), `egress_volume` (an hour with more than five
  times the largest so far and more than 50 MiB), `egress_scan` (many new peers in a short
  time, other than a few hundred web servers) and `egress_gap` (the counting stopped,
  was tampered with or lost something, or only `egress` stopped arriving). They go to LINE by
  default; if `[line] rules` is already written, add them there. The first two are limited to
  one message per server in 12 hours and 2 a day for all servers, the other two to 3 a day,
  at most 2 of them for one server and 2 about one rule only; the rest goes into the next
  message. The day starts at 8:00 in Japan.
- Home network. When an agent sends the `lan_watch` collector, heartdesk records what that
  server noticed about the other devices on its network: a device that looks for many others,
  a device that tries a port that is not in use, and a device that is not in the list kept on
  the server. The events of the last 90 days and, for each device, the day of the first event
  and the number of events are in `data/lan_log/<agent_id>/`; hardware addresses are not, and
  a device that did nothing of this does not appear. The events are taken out of the general
  copy of every report. New Monitor card "家の網" with the API `lan_watch`, shown only
  for servers that send it. `[lan_watch] learn_days` (default 7) sets how long devices that
  are not in the list are only recorded. See "Home network" in the README.
- Alert rules for it, all on by default, none of which is sent, shown or missed as "no
  destination" until a server sends `lan_watch`: `lan_sweep`, `lan_knock`, `lan_new_device`
  (and one notice when the learning is over) and `lan_gap`. They go to LINE by default; if
  `[line] rules` is already written, add them there. They share the daily numbers of the
  alerts about outgoing traffic: `lan_new_device` those of `egress_new_peer`, the others
  those of `egress_scan`, of which at most 2 are only about gaps or only about the rest
  (the first message of a server on a day that is not only about gaps does not wait for
  this) and at most 2 about one server. What has waited longest is sent first, whichever
  rule it is about.
- Two monitors that receive the same reports: `[peer]` (`name`, `healthz_url`,
  `fail_after`) makes the scheduler check the other monitor once a minute and send the new
  `peer_monitor_down` alert once when it stops and once when it returns.
  `[alerts] notify_when = "peer_down"` makes this monitor hold the alerts about the agents
  while the other one confirms that it is on duty, and send the last 10 minutes of them when
  it no longer does. Records, screens and alert state advance the same on both sides.
  Without these keys nothing changes. See "Two monitors" in the README.
- `GET /healthz/duty`, without login: whether this monitor is the one that sends alerts, when
  it last evaluated them, whether they reach somebody, and a mark that changes at every
  start. `/healthz` is unchanged.
- Alerts can be sent to LINE: `[line] to` and `channel_access_token` in `secrets.toml`, and
  `rules` in `config.toml` to choose which ones. Without these keys nothing is sent. When a
  message covers several rules, LINE and each mail recipient get only the parts they selected.
- A rule that is on but reaches nobody is shown in the alert settings card. A notifier of an
  embedding application can implement `app.DestinationReporter` to say whether it has a
  destination; one that does not is trusted once it has delivered an alert.
- `[alerts] agent_resources = ["memory_high", "disk_high"]` also sends mail and LINE when a
  monitored server stays over one of these thresholds (new rule `agent_resource_high`). All
  servers are in one message, which says how much, on which disk, since when and when it was
  measured. Every disk of a server is judged on its own. It shares the 3 messages a day of
  `egress_scan`, `egress_gap`, `lan_sweep`, `lan_knock` and `lan_gap`. That a server is back to
  normal is not sent. A server that stopped reporting is left out, and the time a PC was asleep
  does not count. Restart heartdesk after writing it. If `[line] rules` is already written, add the rule there;
  otherwise the standby of two monitors stops holding and every alert arrives twice.
  Without this key nothing is sent, and the rule is not shown.
- `[agent."<agent_id>"] awake_with = ["<other agent_id>"]` for a machine with
  `intermittent = true`. While another agent on the same machine keeps reporting but this one
  has stopped, the wall shows "起きているのに連絡なし" in red and `agent_silent` is sent, at most
  once in 24 hours. Sleeping and waking up send nothing. The other agent must report more
  often than every 10 minutes. Without this key such a machine is still only shown as stopped.
- `[[watch_files]]` watches something that cannot run an agent by the age of a file it writes.
  The wall shows one line per file under the servers, a stopped or unreadable one counts as
  bad, and `agent_silent` is sent when it stops and when it returns. Only the modification
  time is read, and the API does not return the path. A duplicate id or a relative path stops
  the start. Without this key nothing is shown, and the API has no new field.
- The section `remote_desktop` of `access_state` (remote desktop on Windows) is always
  reported when it changes, like the SSH keys.
- For a machine with `intermittent = true`, `state_changed_unattended` is not sent (the
  changes are still recorded and shown), and `state_gap` does not count the time after its
  last report.

### Changed

- `scheduler_state.json` also keeps the last success, since when a job fails and how often, and the
  plan of the running scheduler (which jobs, how often). It is written atomically and under its
  lock, so that a job started by hand cannot lose the record of another one; a broken file is moved
  to `.broken`. A mark "running" that is left from before a restart is cleared.
- `collect_r2_metrics` is no longer run without `account_id` and `api_token` in `[cloudflare_r2]`
  (it failed every day), and `audit_aggregated_cleanup` not without `[audit_aggregated] enabled = true`.
- For applications that embed heartdesk: `app.ErrNothingToDo` for a job that has nothing to work on,
  and the Monitor reads the state file that was passed in `Options.SchedulerConfig`. The card of
  scheduled jobs now follows `[scheduler] state_file`, too.
- The wall view has a new layout. The headline says how many servers need
  attention, every server card shows its full status reason and CPU, memory and
  disk meters, and the latest events are listed in words above the timeline. The
  layout follows the pane width by itself, so the layout button is gone. Settings
  are split into two tabs, deleting a known device takes two presses, and the
  detail sheet no longer blinks or loses its scroll position on refresh.
- Reports that carry only some collectors no longer blank the screens. The monitoring
  wall, the server overview and the cards use the newest value of each collector instead
  of the newest report, and show how old a value is ("2 時間前の値") when it is 15 minutes
  or more older than the last contact. The newest values are also kept in
  `data/json/agent_latest/<agent_id>.json`, so a collector that is sent once a day is still
  there after a restart, and the scheduler reads them too. A late report no longer
  replaces a newer value. The last contact still advances with every report.
- The update time shown on the resources, fail2ban and cron cards is the time of that
  value, not of the last report.
- The wall's ntfy notices are sent in the background, one at a time, and are kept until they
  are delivered (up to 24 hours, 200 notices). A slow or dead ntfy server no longer delays
  the reports of the agents. After one failure the rest waits for the next report.
- sshd disconnects without a user name (everyone who fails to log in) are no longer added to
  the login log; only their number per day is kept. They used to push real logins out of the
  part of the log that the screens read.
- The alerts about pending updates no longer use a value that is more than 3 days old.
- **Start-up stops when `tenants.toml`, `actions_*.toml` or `cards_*.toml` cannot be read or
  parsed**, and names the file. Before, such a file counted as missing, so one typo removed the
  tenant boundary and every denied action and hidden card. A missing file is still fine. If a
  permission file breaks while the server runs, the last readable settings stay in force.
- **The login history of heartdesk itself (card, APIs and export) is shown only to
  `vendor_staff`**, whatever the card settings say: it holds the user names and addresses of
  every tenant. The phpMyAdmin login card is not affected.
- A screen that stays in use, such as the wall, is no longer signed out after 8 hours. In
  return, editing `users.toml` (role, screens, tenant, password) or a permission file by hand
  ends the open sessions of the users it concerns within about a minute, as a change in the
  user management screen already did. A user who changes their own password keeps the screen
  in use.
- An administrator must give a new user a password of at least 8 characters, the same rule as
  for changing it.
- **"失効実行" in the Vendor Console now stops the agent.** From that moment, and after a
  restart, its reports are refused, with the `[agent_keys]` as well as the
  `[aggregator_agent_keys]` value, and so are license verification and token renewal. Before, it
  only wrote a line in the ledger. Issuing a license for the same agent again undoes it; the
  screen lists the revoked agents and says so. The warnings about a server that stopped reporting
  stay as they are and show "（失効中）" after its name; `GET /monitor/?api=attention` also says that
  the reports are refused because the server is revoked. The list of agents to revoke now also has
  those that only have an aggregator key. Revocations recorded by earlier versions still stop
  nothing until the agent is revoked again. See "Revoking an agent" in the README.
- The two wall notification switches that never sent anything ("no contact" and "high load or
  long AI runs") are gone from the settings form. Their saved values are kept.

### Fixed

- The database backup no longer opens a Nextcloud whose upgrade failed halfway: a maintenance
  mode that was on before the backup stays on as long as dpkg reports half-installed packages.
  If only `apt-get update` failed, nothing was replaced yet, so the upgrade job switches off
  the mode it had switched on.
- The database backup no longer hangs in maintenance mode when the backup disk is full.
- User management: resetting a user to the role defaults no longer removes every screen,
  saving a `vendor_staff` user no longer removes the Vendor Console, locked users are shown as
  locked and can be unlocked, and deleting a user also deletes the 2FA secret.
- A changed password keeps the spaces that were typed, and the 72-byte limit is explained.
- License keys issued in the Vendor Console are signed with the secret that
  `/api/license/verify` checks. Every key issued on the screen used to be refused.
- Certificates, fail2ban and backup lists that could not be collected are shown as unknown on
  the server health card, and failed certificate renewals are shown on the SSL card.
- One request with a very long query no longer makes the audit log unreadable.
- A report in which CPU, memory, load or disk could not be collected is no longer shown as 0%
  on the server overview, the resources card, the wall and the graphs, but as "—" or as not
  collected, and no longer sends a "back to normal" alert for a value that is still too high.
  Memory usage of shared hosting, which the agent does not measure, is shown as "—" as well.
  When readings fail for an hour or more, the time an alert waits for starts again with the
  next reading. The number of banned addresses is shown as "—" when fail2ban was not read.
- The 24-hour chart in the wall's detail sheet draws each reading at the time it was taken and
  leaves a gap where nothing was collected for more than 90 minutes. The points used to be
  spread evenly, so the last value of a server that had stopped reporting looked current.
- A certificate whose expiry date could not be read is no longer shown as "0 days left".
- The update card says so when the list of updates could not be read, instead of a green
  "0 packages". This includes the server the Monitor itself runs on, where a hanging
  `apt list` is now stopped after 10 seconds.
- The two Vendor Console tables of agents showed every agent that had ever reported as "ok",
  however long it had been silent. They now count the minutes since the last report and use the
  same limit as the agent status card and the `agent_silent` alert (`[agent_health]`).

### Security

- A tenant's users no longer see the names and last report times of other tenants' agents in
  `?api=agent_status`, the agent status card and `/api/monitor/services`.
- Only `vendor_staff` can read the wall settings (ntfy address and topic, known devices). The
  settings button is hidden for everybody else.
- Sessions from the trusted proxy headers get the same denied actions and hidden cards as a
  normal login.
- Users who come in through the trusted proxy headers are now looked up in `users.toml`. A user
  with `disabled = true` is refused. With `tenants.toml`, the tenant comes from `users.toml` as in
  a normal login, so the hidden cards and the visible servers of the tenant apply, and a
  `tenant_admin` or `tenant_user` who is not listed is refused (add the entry with its
  `tenant_id`). Without `tenants.toml` a user who is not listed is still accepted: disable a user
  instead of deleting the entry. The role still comes from the proxy.
- `disabled = true` in `users.toml` now holds although another value of the same entry is wrong.
  Before, such an entry was skipped, and the user stayed as before until the next start.
- Sign-in attempts sent at the same time can no longer pass the lockout limit.
- A request whose session ends while it is being served can no longer read a hidden card.
- A user who was deleted, or whose permissions changed, while the body of a request was still
  arriving can no longer finish that request. Before, a deleted administrator could hold back
  the body and still create a new administrator.
- A password that was replaced in `users.toml` can no longer be overwritten from a screen that
  still uses the old one, and a login waiting for its 2FA code is refused.
- The name that an agent sends for itself is shortened to one line of 64 characters in
  `agent_silent`. Names written in the configuration are used as they are.

## [0.3.13] - 2026-12-18

### Fixed

- The Vendor Console cards "サーバー健全性" and "CVE で当たる台を調べる" now also list the VPS
  agents that report to this Monitor but are not defined in its own configuration. With
  `tenants.toml`, a Monitor only loads the agents of its own tenant, so an aggregating
  Monitor showed only its own server although the reports of the other tenants' servers
  had arrived. The same agents were already shown in "テナント × Agent ビュー". The agent
  type and label written in the configuration still take precedence over the reported ones.

## [0.3.12] - 2026-12-18

### Added

- systemd socket activation: when systemd passes a listening socket (`LISTEN_PID` /
  `LISTEN_FDS`), the server uses it instead of opening `listen_addr`. Restarting the
  service for an update then keeps the address open, and requests that arrive while the
  process is being replaced wait instead of being refused. Exactly one socket is accepted;
  any other count stops start-up with an error. See "Replacing the server without
  refusing requests" in the README. Without socket activation nothing changes.

### Changed

- The Vendor Console card "サーバー健全性" shows, in one row per server, when the server
  last reported, the security updates left, the main runtimes (PHP, web server, database,
  Redis) with their versions, the certificate expiry, the fail2ban bans in force and the
  latest backup file. Each cell is one of "fine", "action needed", "unknown" (not
  received, unreadable or old) or "not received" (the collector sends nothing), and a
  "理由" button opens the details. Values that are missing or older than 36 hours are
  shown as unknown, never as "none" or "0": an update list that was never fetched or is
  older than 36 hours no longer reads as "no updates". Rows with something to do or
  something unknown come first. The source of a runtime (`sury`, Ubuntu or other) is an
  estimate from the package version string, not the apt origin. Kernel updates and held
  packages moved from their own columns into the update cell and the details.

### Fixed

- The status dots of the "サーバー健全性" card were never coloured: the card put the
  colour class on the dot itself, but the stylesheet colours a dot only inside an element
  with that class. The card now uses its own labelled cells.

- Saving alert recipients in the UI keeps each recipient's rule selection. Before, the
  selection was dropped and every recipient received every rule again. A recipient with
  no rule selected receives every rule, as before; rule IDs the screen does not show are
  ignored.
- Outside Linux (Windows, macOS, FreeBSD) the scheduler keeps its per-job lock files in
  the temporary folder (`os.TempDir()`) instead of `/var/lock`. On Windows, which has no
  `/var/lock`, every job run logged `lock acquire failed ... (continuing)` and the lock did
  not stop a second run of the same job. Linux still uses `/var/lock`.

### Deprecated

- `monitor.EvaluateWallOfflineAlerts` (the monitoring wall's ntfy "no contact" notice).
  heartdesk never calls it, so that notice and its recovery notice are not sent; the
  alert that runs is the `agent_silent` rule. It stays only for embedding applications
  that may call it and will be removed in a later release.

## [0.3.11] - 2026-12-16

### Added

- Alert rule `agent_silent` ("報告が止まった"): an alert when a monitored server stops
  reporting, and another when its reports return. One alert per outage; a server that
  stays silent is not reported again, also across a restart of the scheduler. The decision
  is heartpost's `liveness` package, the same rule its own monitor uses.
  - **It is on by default**, unlike every other rule: it runs for each agent that has an
    `[agent."<agent_id>"]` table even when `alert_rules.json` does not mention it. After
    upgrading, a server that is still in the config but no longer reports produces one
    alert at the first evaluation. Turn the rule off in the alert settings if you do not
    want it; a rule saved as off stays off.
  - An agent that has never reported sends no alert (it is still shown in red).
  - A recipient that is limited to selected rules receives it only after the rule is
    selected for that recipient. A recipient without a selection receives it.
  - An alert that could not be delivered on any configured path is tried again at the next
    evaluation. With no mail and no other notifier configured, nothing is sent or retried.
  - The standalone `cmd/alerts` evaluator does not know this rule (as with the other rules
    added after it was split off).

### Changed

- The default for `[agent_health] vps_alert_min` and `rental_alert_min` is now `15` minutes
  for both (it was `5` for VPS and `10` for rental). With the old VPS default, one report
  that arrived a few seconds late turned the server red. A value written in `config.toml`
  is used as before. The screen and the `agent_silent` alert use the same value.
- A server turns red when its last report is **more than** the configured minutes old
  (heartpost's rule). Before, the age was cut to whole minutes and compared with "at
  least", so the boundary moves by up to one minute.
- Requires `github.com/ishizakahiroshi/heartpost` v0.3.7 (was v0.3.6) for its `liveness`
  package.
- `users.toml` has a new `tenant_id` field. When `tenants.toml` is in use, every
  `tenant_admin` and `tenant_user` must have a `tenant_id` listed in
  `tenants.toml`, or start-up stops with an error that names the user. The
  session tenant of these users comes from this field instead of the host name
  of the login request, and a login sent to another tenant's host is refused
  (password, TOTP and Nextcloud logins). Without `tenants.toml` nothing changes.
  User management asks for the tenant when it creates a tenant user or changes
  a role to one. Existing sessions keep their tenant until the next login.
  Embedding applications: when `tenants.toml` is in use, `UserStore.AddUser`
  now refuses `tenant_admin` and `tenant_user` with an error and writes
  nothing. Use `UserStore.AddUserWithTenant` with a tenant listed in
  `tenants.toml` for these roles. In the same setup, `UserStore.UpdateUserRole`
  and `UserStore.UpdateUserTenant` refuse a change that would leave a
  `tenant_admin` or `tenant_user` without a tenant listed in `tenants.toml`,
  and write nothing. To give a user without a tenant a tenant role, call
  `UpdateUserTenant` first and then `UpdateUserRole`.
- Agent layer action denies are also looked up under the session tenant.

- `app.CSVSafe` (and every CSV export that uses the same rule) now also prefixes
  `'` to values that start with a tab or a carriage return, in addition to `=`,
  `+`, `-` and `@`. Spreadsheet programs can skip those characters and read the
  rest as a formula. Embedding applications that call `app.CSVSafe` get the same
  change in their CSV output.
- Turning two-factor authentication off now asks for the current 6-digit code
  from the authenticator app, on both the 2FA settings page and the profile 2FA
  tab. Failed codes count toward the login lockout. A user who lost the
  authenticator needs an administrator reset.
- Offline licenses are recorded on the license ledger as `offline_issue`, with
  their `jti` and `kid`, so the Vendor Console lists them apart from online
  issues. They still count as an active license for the agent until revoked.
  The first start after the update runs migration `002_ledger_offline_issue`,
  which rebuilds the `license_ledger` table (rows and IDs are kept). Back up
  `vendor.db` before updating.

## [0.3.10] - 2026-12-02

### Added

- Vendor Console "Agent 一覧": a version column compares each agent's reported build
  (heartpost `agent_build`: commit, modified flag, heartpost version) with the Monitor's own
  build commit and shows same / different / unknown. Agents on a different build, and agents
  whose build is unknown (an old agent that does not report it, or no report yet), are named
  above the table. Values from agents are shape-checked before they are shown.

## [0.3.9] - 2026-12-02

### Added

- Security updates: the monitor counts the pending updates whose suite ends in
  `-security` (Ubuntu's security pocket, including the ESM `*-infra-security` /
  `*-apps-security`) from the agent's `update_list`, and the Vendor Console
  "サーバー健全性" card shows that count under the update count. Older agents work
  unchanged; the count comes from the list they already send.
- Alert rules `security_updates_pending` (once each time the set of pending security
  updates changes), `reboot_required` (once per newly installed kernel that is not
  running) and `updates_collection_failed` (the agent could not read the update list;
  once a day per reason). All disabled by default. Like the inventory rules, they read
  the stored agent reports, so they work from the scheduler process.
- Vendor Console card "CVE で当たる台を調べる": enter a CVE ID and each VPS is judged
  against Canonical's Ubuntu OSV record (fetched by CVE ID only; nothing about the hosts
  is sent) using the source package names and versions in the agent's inventory
  (heartpost `inventory_package_sources = true`). Results: vulnerable without a fix,
  fix available, fix installed but the old kernel still running, fixed, not affected,
  or unknown. A missing, stale or incomplete inventory, or an unreachable or missing
  record, is shown as unknown, never as not affected. The running kernel is judged by
  the packages of the kernel that is running; a fix that exists only in Ubuntu Pro
  counts as no fix. Debian version comparison uses `github.com/knqyf263/go-deb-version`
  (MIT).

### Fixed

- Vendor Console "サーバー健全性": a server without update data, or whose agent could not
  read the update list (heartpost `update_list_status: error`), no longer shows a green
  "0 件". It shows "-" or "取れなかった".

## [0.3.8] - 2026-11-24

### Added

- Inventory history and freshness: the monitor stores the agent's opt-in configuration
  snapshot (heartpost `inventory`), keeps a bounded history, and marks stale or
  partially collected snapshots. Alert rules `inventory_changed`, `inventory_stale` and
  `inventory_collection_failed` (all disabled by default).
- `nc_mass_delete` alert rule (disabled by default): counts file deletions per user in
  the Nextcloud audit log over 60 minutes (default threshold 300, cooldown 3h).
  Deletions never feed the access rules; service accounts are excluded.
- Nextcloud new-user alerts show how the user was created (occ, web/API or unknown)
  and first-login alerts show the client (first 100 characters of the User-Agent).
- `httpclassification`: the operations heartpost 0.3.4 adds for uploads, deletes and
  lookups, each bound to the methods it uses. A 499 is excused only when the producer's
  own receipt for the same request says it cancelled the call; a 499 without that
  receipt keeps scoring. `fetch_file` 423 (locked) is an integration error.

### Fixed

- Nextcloud user notifications are deduplicated.
- Storage monitoring distinguishes a zero quota from an unlimited one and keeps the
  local agent in the storage forecast.

### Changed

- Resource history scans read less data per request.

## [0.3.7] - 2026-10-30

### Added

- `httpclassification` package: matches nginx request events with trusted
  `http_outcome` receipts from the agent (operation ID, method, exact path hash,
  status, 5 minute window, one to one). Only known internal operations are
  excused from the threat score; unmatched, duplicate, late or malformed receipts,
  401/403 and unknown operations keep scoring.
- `integration_http_error` alert rule (disabled by default) for failed integration
  file fetches, with persistent pending items and recovery on a matching success.
- Excused and integration-error counts are written to a sidecar CSV next to the
  threat score; the existing score CSV format is unchanged.
## [0.3.6] - 2026-10-30

### Fixed

- Agent reports no longer re-read the whole per-agent event JSONL to check for
  duplicates. The monitor keeps the dedupe keys in memory per file, loads only the
  last 48 hours from the end of the file on first use (bounded to 128MiB), and
  serializes writes to the same file. Previously each report scanned the entire
  file, so a large event log made report handling slower than the agent's request
  timeout; agent retries then stacked concurrent full scans until the monitor ran
  out of memory.
- The dedupe index is rebuilt from the file after a failed write or when the file
  has been removed or moved away. Events older than the window are kept with their
  receive time so a resent backlog is still rejected.

## [0.3.5] - 2026-10-26

### Fixed

- Embedding applications can reuse the standalone manual alert CLI through the
  importable `alertscli` runner, with independent input/output paths and test-mail
  identity. The standard CLI uses the same runner and retains its existing
  defaults, flags, nested state, evaluation order and best-effort delivery behavior.
- Per-runner clock, file, command and mail dependencies support synthetic
  compatibility checks without host operations or notification delivery. The
  compatibility CLI remains separate from the scheduler's richer alert evaluator.

## [0.3.4] - 2026-10-26

### Fixed

- Embedded applications can supply per-configuration default service accounts
  for Nextcloud file-access alert classification. The fallback applies only when
  the optional JSON list is absent or null; explicit empty and custom lists keep
  their meaning. Standalone defaults remain empty, and configuration copies own
  their slices without introducing shared mutable classification state.
- Embedded applications can explicitly import known display preferences from a
  previous storage namespace. Existing current values win, malformed old values
  are ignored, and old keys remain untouched. Refreshing an aliased card also
  clears its saved collapsed state consistently across reloads.
- Regression coverage preserves recipient-specific rule settings, rejects
  malformed recipient data without changing it, and checks empty bulk targets
  and automatic-update arguments without running host operations.

## [0.3.3] - 2026-10-26

### Fixed

- Event alerts retain their retry state when every attempted notification path
  fails. Account lockout and user lifecycle events preserve unread offsets and
  pending users; file access alerts retain cooldown eligibility and subjects
  included in a failed overflow summary. Any successful delivery still commits
  the event, and unconfigured notification paths keep their existing behavior.
- Regression coverage now also checks that reports without an agent type retain
  the stored type while later explicit reports can update it.

## [0.3.2] - 2026-10-26

### Fixed

- The legacy R2 metrics query now applies the same card and component access
  checks as the API endpoint. Existing query URLs, metric payloads, agent tenant
  boundaries, local requests and method/CSRF behavior are preserved.

## [0.3.1] - 2026-10-26

### Fixed

- Monitor overview pages, sidebars and APIs now use the receiving Monitor's
  effective configuration instead of the default tenant's inventory. Historical
  reports no longer recreate removed registrations; configured aggregate senders
  remain visible, and tenant access restrictions are preserved.
- Agents without a received report display an unreported age instead of zero
  minutes ago, consistently across server lists and status cards.

## [0.3.0] - 2026-10-25

### Added

- Public embedding helpers for screen authorization, action errors, download
  headers, safe CSV output, integer parameters and presentation timestamps.
- Pure validation of configured shared, customer and legacy card identities,
  without starting a runtime or opening databases.
- Public `httpx` facade sharing the existing bounded HTTP client, TLS transports,
  request headers and cancellation behavior with customer integrations.

## [0.2.3] - 2026-10-25

### Fixed

- Failure to create the optional access-event directory no longer aborts primary
  Nextcloud event extraction, checkpoint updates or its heartbeat. Configured
  output paths remain honored, and primary source errors remain fatal.

## [0.2.2] - 2026-10-25

### Fixed

- Embedding applications can supply a startup-fixed authentication identity for
  login titles, subtitles, the Nextcloud session entry, challenge cookies, TOTP
  issuer and the unregistered-account message. Standard defaults are unchanged.
  Entry paths and cookie names are validated before runtime initialization.
- Logout invalidates the server session using the configured cookie name, so a
  previously issued token cannot be replayed after an embedded application's logout.
- Startup identities preserve existing monitor wire/export names, browser preferences,
  script metadata, lock namespaces and trusted audit principals without copying runners.
- Card aliases retain existing policy modes across all policy layers without rewriting
  files on read. API/export aliases enforce both their own and built-in target gates.
- Nextcloud extraction honors configured output directories shared by score readers,
  including its checkpoint and heartbeat files.

## [0.2.1] - 2026-10-25

### Fixed

- Extension routes can register an exact root and its trailing-slash subtree
  together, such as `/example` and `/example/`. Actual subtree overlaps,
  duplicate patterns and routes that shadow standard handlers remain rejected.

## [0.2.0] - 2026-10-25

### Added

- Public `app` package for embedding the Monitor and scheduler. The standard commands
  use the same runtime. Configuration, roots, routing, branding, cookies and signing
  material can be supplied in memory.
- Registration of application cards, GET/HEAD APIs, POST actions, exports, protected
  routes, templates, assets, jobs, notifiers and report hooks. The shared permission,
  tenant, component and CSRF checks also apply to extensions. Conflicting names and
  assets fail initialization.
- Explicit preparation and shutdown: handlers return 503 until durable security state
  is restored, and shutdown waits for active requests and jobs before closing stores.
  The runtime supports one initialization per process lifetime.
- Startup-fixed token identities, offline filename extensions and action-policy key
  mappings preserve an embedding application's existing authorization and wire formats.

### Fixed

- Aggregate report authentication reads signing keys from the aggregate tenant while
  retaining sender IP, configured-agent and license checks.
- Missing managed-IP ledgers no longer authorize removal of existing fail2ban entries.
- Event-driven scoring avoids unnecessary privileged resource collection.
- Notification results distinguish no attempted delivery, failed deliveries and at
  least one successful delivery, preserving retries after complete failure.
- Embedding preserves process user-store paths and valid routes below a path prefix;
  renamed built-in jobs cannot be overwritten by extensions. Report observers receive
  private configuration and collector payload snapshots.

### Notes

- License cryptography and file locking delegate to the public heartpost v0.2.0
  packages. Existing linker variables, token identities and offline wire bytes
  remain supported by thin compatibility wrappers.
- Source release only; operator-supplied license signing material is still required.
- Local synthetic tests cover the public API, authentication failures, lifecycle,
  extension boundaries and the existing JSONL report fallback. This release does not
  migrate report persistence to SQLite. Production deployment remains a separate check.

## [0.1.0] - 2026-10-21

First release, as a pre-release. heartdesk is the dashboard side of a small monitoring pair: it receives
signed reports from [heartpost](https://github.com/ishizakahiroshi/heartpost) agents and shows them in one place.
It was split out of an internal server-monitoring tool; see the Status section of `README.md`.

### Added

- Monitor web UI with per-server cards: resources, services, logs, SSL, fail2ban, backups and more
- Scheduler (`heartdesk-scheduler`) that collects metrics and runs periodic jobs
- Authentication: password login, TOTP two-factor authentication, account lockout, CSRF protection and trusted-proxy handling
- Role-based access to screens, cards and actions
- Alerting by email, with a registration hook for additional notifiers
- Tenant management and a Vendor Console for tenants, agents and licenses
- Receiver for HMAC-signed agent reports (`POST /api/agent/report`)
- `GET /healthz` for uptime monitors
- `heartdesk-doctor`, a check that the templates, the JavaScript files and the configuration agree

### Notes

- Source release only. The server refuses to start unless you inject your own `vendorSecret` at build time
  (see "Build" in `README.md`), so there are no prebuilt binaries.
- Everything heartdesk itself writes lives under `HEARTDESK_BASE_DIR`.
- Checked so far, on Windows and on Ubuntu (WSL) with synthetic data only: start-up, login, account lockout, the
  main screens in the dark and light themes, signed agent reports, alert mail through a local test SMTP server,
  GeoIP lookups with a synthetic database, the Nextcloud login button, and the refusal of host-changing operations
  for remote agents; plus the build, vet and tests on Ubuntu and Windows in CI.
- Found and fixed during that review, before this release: the account lockout never triggered; a mismatch between
  the configured and the reported agent type gave inconsistent screens and alert thresholds; saving alert rules in
  the UI erased the SMTP settings; a failed alert mail was never retried; disabled alert recipients still received
  mail; failed fail2ban / apt operations were reported as successful; the GeoIP database was never reloaded after
  an update.
- Not checked yet: host-changing operations on a real host (apt, systemd, fail2ban), the Nextcloud login against a
  real Nextcloud, lookups with a real GeoIP database or the IPinfo API, and mail through a real mail server.
- Known limitations are listed in `README.md`.
