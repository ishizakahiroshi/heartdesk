# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

### Added

- `[agent."<agent_id>"] intermittent = true` for a machine that is normally switched off, such
  as a desktop PC. While it is silent the wall shows "停止中" instead of an error. A machine
  that never reported is still shown as an error. The `agent_silent` alert skips such a machine.
- Reports from a Windows PC, whose drives arrive as `C:`, `D:`, ... The wall shows the fullest
  drive in the disk meter and lists the free space of every drive in the detail sheet.

### Changed

- The wall shows a stopped machine in grey and counts it apart from the healthy ones
  ("正常 2 台・停止 2 台"). It was green and counted as healthy. `wall_summary` returns
  the status `stopped` and `counts.stopped`; `counts.ok` no longer includes such machines.
  Every status line starts with a dot in the colour of the status.
- The wall view has a new layout. The headline says how many servers need
  attention, every server card shows its full status reason and CPU, memory and
  disk meters, and the latest events are listed in words above the timeline. The
  layout follows the pane width by itself, so the layout button is gone. Settings
  are split into two tabs, deleting a known device takes two presses, and the
  detail sheet no longer blinks or loses its scroll position on refresh.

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
