# Changelog

## Unreleased

## 0.11.3 — 2026-12-16

0.11.2 was tagged but never published to npm. Its changes, listed under 0.11.2 below, ship in this release.

iOS Simulator hardening: fixes from a second audit of app-only capture, certificates, routing and evidence.

- **App capture ends cleanly.** When its duration runs out, Mac routing is restored, the app gateway stops, and other agents' routing claims work again. Before, the capture stayed half alive and every `set_proxy_routing` and `start_proxy` failed with `APP_CAPTURE_ACTIVE` until the whole proxy was stopped.
- **New `stop_app_capture` tool.** It ends app capture without stopping the shared proxy, reverse proxies or other agents' work. `finish_capture_task` also ends an app capture its own task started. `proxyfan setup` no longer stops the shared proxy before app capture.
- **Your capture is yours.** Another agent can no longer end your app capture with `stop_proxy`, `stop_app_capture` or `toggle_recording` unless it passes `force: true`.
- **WebSockets belong to their agent.** WebSocket connections captured through app capture are attributed to the capturing agent and Simulator, so default `scope: "mine"` reads and scoped `clear_session` include them.
- **Evidence scoping.** The default scope no longer shows another agent's earlier app-only flows from the same Simulator. App-only evidence stays readable after the capture stops and after a daemon restart, for its owner, for agents that joined, and for everyone when the capture had no owner (the setup wizard).
- **`wait_for_flow` no longer misses requests.** It always returns a `next_cursor`; passing it to the next call sees every flow recorded since.
- **No Mac-wide stall.** A slow Simulator process check (system apps such as Safari) delays only that app's own connections, and its result is reused for 5 seconds (a "not this app" result for at most 2 seconds, so a reused process id is checked again).
- **Routing survives a slow guardian.** A slow answer from the guardian's PAC host no longer breaks routing until the daemon restarts. A restore that failed halfway is completed on the next attempt, so a proxy you had turned off is not left on. Routing is restored after a cancelled or timed-out apply. Leases and claim expiry are enforced on time after the Mac wakes, and the guardian no longer counts sleep as daemon failure.
- **Certificates.** `rotate_certificate_authority` resets the CA key with the certificate, and the Simulator watcher imports the new CA on Simulators it already handled. Certificate setup, `trust_ca_on_simulators` and the watcher skip watchOS, tvOS and visionOS Simulators unless you name them, and `start_proxy` with `auto_setup` is blocked only by the Simulators you named.
- **`restart_sim_apps` needs a target.** Pass `udid`, `bundle_id` or `all: true`; an empty call no longer restarts every app on every booted Simulator. Results report shut-down, unknown and failed devices instead of claiming success.
- **Simulator state.** `setup_simulator_certificate` no longer shuts down a Simulator you are booting, and with `boot_shutdown` it needs `device_ids`. A failed app restart no longer marks an imported CA as failed.
- **Diagnosis.** During app capture, `diagnose_ios_capture` counts only the selected app's traffic. It warns that HTTPS to an IP-address host cannot be intercepted (`IP_LITERAL_HOST_NOT_INTERCEPTABLE`).
- App capture uses the daemon's configured PAC port and network service; `set_proxy_routing`'s `pac_port` is honoured; `get_proxy_status` and `get_started` see your own task lease; `test_rule` agrees with live matching for `match_scope: "mine"` rules.
- An explicit `developer_dir` accepts an `Xcode.app` path and reports an error instead of silently using another Xcode.
- Guidance and docs lead iOS work with `start_app_capture` and `stop_app_capture`, use `npx proxyfan setup`, and state that web views, background URL sessions and app extensions are not captured by app-only capture.
- `analyze-capture` accepts Proxy Mate session exports.

Second round: first run, `status` and `uninstall`, task leases, routing restores, and evidence edge cases.

- **`init` checks before it installs.** It stops at once, with the cause and the next command, when Node is older than 22 (`NODE_TOO_OLD`), the capture database driver cannot load (`SQLITE_DRIVER_UNLOADABLE`), or a port is in use (`PORT_BUSY`). A busy port names its owner and suggests another, for example `npx --yes proxyfan@latest init --proxy-port 18080`. `init` now accepts `--proxy-port`, `--pac-port` and `--control-port`. It warns when Node comes from a version manager. `install` runs the same checks.
- **No more 90-second wait on a failed start.** `init` reports the service's real startup error as soon as the service records it, and readiness waits at most 45 s.
- **Removing a Node version no longer breaks the service.** The service runs through a link in the state directory (`~/.proxyfan/bin/node` by default), and `init --upgrade` re-points it.
- **Clearer `init` reruns.** Plain `init` explains a running service it did not install, instead of failing with `ENOENT`, and gives the `init --upgrade` command. `init --upgrade` refuses a service installed with domains, a network service or trust options rather than dropping them. Re-running `init` replaces old ProxyFan client entries instead of adding a second one. A second `init` at the same time waits, then says "Another init is running." Codex errors show what Codex said. The output names the state directory.
- **`status` checks the install.** It adds pass/fail `health` checks for the service, Node, the runtime, versions, ports and each registered client, each failure with a fix command. It exits with code 1 when a check fails.
- **`uninstall` cleans up and says what it left.** It removes the ProxyFan entries this install added to Claude Code, Cursor, Claude Desktop and Codex, and leaves your own entries alone (`--keep-clients` keeps them all). It confirms each service actually stopped and reports jobs still loaded or files it could not delete. It lists what stays behind, such as captures, runtime copies and the CA in Simulators, with the command that removes each. It refuses while capture is running unless you pass `--force`. `--purge-runtime` also deletes the runtime copies.
- **Recovery messages use `npx --yes proxyfan@latest <command>`**, which works whether or not `proxyfan` is on your PATH.
- **A restarted bridge can take back its task lease.** Call `acquire_capture_lease` with the same `task_id` and `capture_lease_id`. The lease and its resources move to the new connection (`status: "adopted"`), with the task's routing claims and its access to the app capture it started or joined. This works for 24 hours after the lease expired or its connection was lost. While the old connection is still alive the call returns `CAPTURE_OWNED`. A lease that was released or finished cannot be taken back.
- **Task ids no longer leak between calls.** `get_started` with a `task_id` no longer relabels later calls, in the thin bridge and the `--in-process` bridge. The default task comes from `acquire_capture_lease` and ends with `finish_capture_task` or `release_capture_lease`. One connection can keep separate leases for several tasks.
- **A change that was made is never reported as failed.** If a mutating tool's result cannot be built or does not match its schema, the tool returns `completed: true, result_unavailable: true` with a warning, not an error that invites a retry. New routing claim states no longer break routing results.
- **Cancelling a Simulator tool is safe.** A `start_app_capture` cancelled before it changes anything leaves no routing, owner or session behind; once it has started changing things it finishes. Certificate setup stops only between Simulators and lists which were done and which were left untouched.
- **`get_proxy_status` shows your recent operations.** `recent_operations` lists the last 8 results of your long Simulator and routing tools, so after a timeout you can tell "finished later" from "failed".
- **Breakpoint lists show your pauses.** `list_pending_breakpoints` and `get_breakpoint_history` default to your own pauses and report `hidden_count`; `scope: "all"` shows everyone's with a `mine` flag. Any agent can still look up or resolve any breakpoint by ID. `get_breakpoint_history` no longer fails its output-schema check.
- **A restore that failed halfway no longer blocks capture.** `start_app_capture` and `set_proxy_routing` finish the restore first, instead of reporting your own leftover setting as `ROUTING_CONFLICT` or `ROUTING_OWNED`, or saving it as your Mac's original setting. A PAC URL set by a VPN or by you is still reported as a conflict.
- **Restores no longer get stuck on an empty PAC URL.** macOS rejects an empty PAC URL, so ProxyFan never sends one. A restore writes back your exact earlier URL and on/off setting, including an old ProxyFan URL that was switched off. When there was no earlier URL, ProxyFan switches auto-proxy off and reports `leftover_url: true`, because macOS cannot clear the URL. A restore left stuck by an earlier build is finished on the next call. A failed `networksetup` command now reports `ROUTING_RESTORE_FAILED` or `ROUTING_APPLY_FAILED` with the command, exit code and output, instead of a bare exit code such as `"4"`. `stop_app_capture` and `finish_capture_task` return `routing_cleanup_error` and a warning when the restore failed, instead of a clean result.
- **`stop_proxy` reports a failed routing restore the same way.** Its `routing_cleanup_error` is now `{ code, message }` with a warning, like `stop_app_capture` and `finish_capture_task`, instead of a bare message string.
- **Safari and web views need domain capture.** Safari loads pages through WebKit's networking process, which app-only capture cannot attribute. `start_app_capture` for Safari says so. While Safari is the captured app, `diagnose_ios_capture` adds a `WEB_CONTENT_NOT_ATTRIBUTED` warning once the app gateway has passed an unattributed connection through, and for any app when it identified WebKit's networking process as a connection's owner. Its `APP_ATTRIBUTION_DEGRADED` warning says that web content shown by an app (Safari, `WKWebView`) shows up as unattributed connections. Use `set_proxy_routing` for Safari or web views.
- **An agent that takes over a task sees its earlier evidence.** After taking a task back by its lease token, default `scope: "mine"` reads, WebSocket lists, analysis and scoped clears include the flows the task's earlier holders recorded, app-only flows too, until the lease is released or finished. Naming a `task_id` without holding its lease shows nothing.
- **Requests to a LAN IP address are not captured in the Simulator.** The Simulator sends them directly, without the proxy settings. Reach that server by a DNS name, or point the app at a `create_reverse_proxy` URL for it; the iOS setup guide and `search_docs` now say so.
- **Ending app capture waits less.** Your Mac's proxy settings are restored first, within about half a second. Idle keep-alive connections and idle HTTPS tunnels then close at once, so a stop with only Simulator traffic takes under a second. Mac apps' tunnels that are still in use (browsers, music apps) keep the grace period of up to 8 seconds, so an in-progress request is not cut off.
- **No more `MaxListenersExceededWarning` from long-lived connections.** The proxy no longer adds a listener to a connection each time it handles another layer of it, such as a CONNECT tunnel carrying plain HTTP.
- **Restores after a crash finish cleanly.** A routing lease restore no longer fails because the original apply's time budget ran out. A restore that finished just before a crash is reported as `restored`, with no further changes to your Mac. After the Mac wakes, the guardian gives the daemon time to exit instead of sending SIGKILL on its first check.
- **HTTPS to an IPv4 address works during capture.** The proxy cannot issue a certificate for an IP address, so these connections are now tunnelled without decryption instead of failing. Each is recorded as a passthrough flow (`tls: "passthrough"`, `reason: "ip_literal_unsupported"`), and `diagnose_ios_capture` explains why. Flow lists show `tls` and `reason`, `wait_for_flow` with a status filter no longer waits on these flows, and `analyze_capture`, `assert_capture` and `analyze-capture` count them as `passthrough_count` instead of failures. HTTPS to IPv6 addresses still cannot be intercepted or tunnelled.
- **Fewer Simulator process checks.** Connections that system apps such as Safari open at the same time share one process listing per Simulator.
- **Shared app-capture evidence is protected.** A joiner's or another agent's default `clear_session` or `purge_capture_session` no longer deletes the capture owner's app flows or shared app flows. Changing a session's `retention` with `update_capture_session` needs `scope: "all"` and `confirm_shared: true` unless every flow is the caller's own.
- **`wait_for_flow` edge cases.** Without a cursor it no longer fails with `FLOW_NOT_FOUND` when the newest flow is still being saved or when it reads a session that is not active. With a status filter it returns a flow whose response arrives during the wait.
- **`setup_xcode_preview_certificate` boots only named devices.** With `boot_shutdown` it needs `device_ids` (`DEVICE_IDS_REQUIRED`). `restart_sim_apps` and `start_proxy` with `auto_setup` always report `skipped` as a list, one entry per skipped Simulator with a reason. Cancelling `setup_xcode_preview_certificate` stops between devices and lists which were done.
- **Transform plugins no longer time out on a busy Mac.** The 50 ms limit (`timeoutMs`) now counts only the transform's own CPU time. A 2-second wall-clock limit (`wallTimeoutMs`) still stops a transform that stalls the proxy, and a `TRANSFORM_TIMEOUT` error says which limit fired.
- Development: `npm test` and `npm run check` run light test files in parallel, then daemon tests one at a time under a lock shared by every checkout on the Mac, with limits that scale with machine load. Tests refuse to run real `launchctl` or change the real LaunchAgents folder.
- **App capture ends on time after sleep.** A capture whose duration ran out while the Mac was asleep ends when it wakes.
- **Ending app capture no longer stops a proxy others use.** When `start_app_capture` started the proxy, `stop_app_capture`, `finish_capture_task` and expiry stop it too, but never while another live agent has routing, a task lease, a reverse proxy or has joined the capture. `stop_app_capture` reports `proxy_stopped` and `proxy_kept_reason`.
- **A restarted daemon proxy keeps its settings.** When app capture restarts a stopped daemon proxy, it keeps the daemon's body-capture mode, SOCKS, TLS passthrough, remote access and custom CA, so a metadata-only daemon never starts storing bodies.
- **`proxyfan setup` no longer ends someone else's capture** after its own app capture start fails.
- **Task clean-up is more reliable.** `finish_capture_task` always releases its lease and reports `app_capture_error` if ending the capture fails. An agent that reconnects with the same task counts as the capture's owner. A legacy client still using the capture keeps it running. A retry that omits `udid` reuses the running capture. A renewal whose routing was rolled back ends the capture cleanly instead of leaving it unrouted.
- **One agent's long Simulator tool no longer times out everyone else.** A call waiting behind another agent's certificate setup or app capture gets its full deadline once it starts. If it waits too long it fails with `CONTROL_QUEUE_TIMEOUT`, which means it never ran and is safe to retry.
- **Timeouts and cancels say whether a change may have happened.** A mutation that started before a deadline, cancel, lost connection or daemon shutdown reports `completion_unknown` and names the tool to check before resubmitting. A call that never started says it is safe to retry.
- **Version mismatches explain themselves.** `/health` reports the daemon version, argument errors list the failing fields, and an unknown tool points to a bridge/daemon version mismatch. A mutation with arguments this daemon does not know is refused instead of silently dropping them, and the bridge warns once when the daemon runs another version.
- **Agents keep their captures across Mac sleep.** After the Mac wakes or the daemon stalls, agents get a grace period to check in again before their routing claims and task leases are released.
- **`diagnose_ios_capture` explains a leftover PAC URL.** When macOS keeps ProxyFan's PAC URL after it is switched off, an `info` finding (`PAC_URL_LEFTOVER`) says it is inactive and needs no fix.
- Update `semver` to 7.8.6 (security advisory GHSA-rfgr-cjwv-66j6).

## 0.11.2 — 2026-12-14

iOS Simulator app-only capture fixes.

- **App-only flows belong to their agent.** Flows captured through the app gateway are stamped with `attribution: "app"`, the selected Simulator and the agent that started (or joined) the capture. Default `scope: "mine"` reads, `wait_for_flow`, `get_flow_detail`, `capture_to_mock` and breakpoints now include them instead of hiding them.
- **No missed requests or Mac-wide slowdown.** The app classifier decides from the executable path first. The multi-second `simctl spawn` check runs only for runtime (system) apps and reinstall candidates, so new connections are no longer held for seconds or dropped as unknown.
- **App capture works on the installed daemon.** `start_app_capture` attaches to the already-running proxy instead of failing with `CAPTURE_ALREADY_RUNNING`, and `get_started` suggests it when nothing is captured yet.
- **App routing stays in place, then ends on time.** Claim expiry, renewal, other agents' clears and presence loss no longer rewrite or clear the app-capture PAC. Guardian mode now enforces the routing duration, and a failed restore no longer leaves `*` aimed at the next proxy.
- **The guardian serves fresh PAC state.** Its PAC cache is keyed by the state files, so macOS no longer receives a stale `DIRECT` body right after routing turns on.
- **No surprise app restarts.** `setup_simulator_certificate`, `setup_xcode_preview_certificate` and `start_proxy` with `auto_setup` relaunch only the `bundle_id` you pass.
- **Clear failures.** A shut-down or unknown `device_ids` entry is reported (`skipped_shutdown`/`not_found`, `ok: false`). Results whose data reports `ok: false` are no longer summarised as successful.
- The first HTTPS request inside a CONNECT tunnel keeps its Simulator device, and later responses complete a device lookup that finished late.
- `resolve_breakpoint` and `cancel_breakpoint` no longer wait behind queued Simulator or capture mutations.
- The app gateway forwards `CONNECT host:80` to port 80, supports IPv6 literal origins, and accepts up to 1024 connections.
- Update `ws` to 8.23.2 and `cross-spawn` to 7.1.2 (security advisories).

## 0.11.1 — 2026-11-26

- Publish under the unscoped npm name `proxyfan` for shorter install commands and imports.

- Add the ProxyFan icon to the README, MCP server metadata, and operator UI. Clarify guided iOS capture and manual Android setup.

## 0.11.0 — 2026-11-22

- Rename Proxy Mate to ProxyFan. Use `@othmansh01/proxyfan` on npm, `proxyfan` for the CLI and MCP registration, and `PROXYFAN_*` for new configuration. Existing state roots, trusted certificates, managed bridges, saved sessions and legacy resource URIs can migrate in place. See [client setup](docs/CLIENT_SETUP.md#migrate-from-proxy-mate).
- Update the bundled SQLite driver to 13.1.1.

- Link directly to the scoped npm package, improve package search metadata, and document how app capture, domain routing and agent read filters differ.

## 0.10.0 — 2026-11-18

Multi-agent reliability release. Many agents can now share one daemon on a heavily loaded Mac. A slow daemon is no longer killed. Routing survives restarts. Each agent's evidence, routing, leases, rules and breakpoints are scoped to that agent by default. The root causes and load-test evidence are in `docs/RELIABILITY_AUDIT.md`.

### Upgrade notes (behaviour changes)

- **Per-agent routing claims.**
  - `set_proxy_routing` creates or updates the caller's claim. The PAC serves the union of every live claim, and system routing is cleared only when the last claim ends.
  - `clear_proxy_routing` clears only your claim; `scope: "all"` clears every claim.
  - `enable_ssl_proxying` keeps the claim's expiry.
  - Results warn owners whose claim has expired or is suspended (`routing_warning`), and status reports the union and why routing was lost.
- **Scoped evidence.**
  - Identified bridges read, export, replay and clear only their own flows and WebSocket captures by default (`scope: "mine"`). Pass `scope: "all"` for shared reads, and add `confirm_shared: true` for shared wipes and replacements.
  - Results report `scope_applied` and `hidden_count`.
  - Shared-host traffic stays visible to every agent that claims the host.
  - Legacy bridges without a client identity keep all-scope defaults.
- **Per-task leases.**
  - Leases protect individual task resources instead of a global lock, and persist across crashes in `leases.json`. Heartbeats renew them.
  - Absent owners leave visible orphan resources.
  - Breakpoint resolution is always allowed.
  - `finish_capture_task` accepts `task_id`.
- **Rule ownership.**
  - Default rule IDs are namespaced by caller, and rules persist their owner.
  - Mutating a live foreign rule needs `force: true`, and otherwise returns `RULE_CONFLICT`.
  - `clear_rules` defaults to the caller's rules and legacy rules.
  - Rules still match everyone's traffic unless `match_scope: "mine"`.
  - `mock_json_response` keeps `match_headers`.
- **Scoped breakpoints and guarded controls.**
  - New clients' breakpoints pause only their own device or unambiguous hosts (`scope: "all"` restores shared matching).
  - `stop_proxy`, `toggle_recording`, app capture and Simulator app restarts refuse with `OTHER_CLIENTS_ACTIVE` while other live agents hold claims, unless `force: true` is passed.
- **Active-session imports.** Imports cannot replace the active session (`ACTIVE_SESSION_REPLACE_FORBIDDEN`). Import into a new session instead.
- **LaunchAgents.** The daemon is installed with `ProcessType=Interactive` and the guardian with `Standard`; both were `Background`, the lowest scheduling band. The daemon's launchd `ExitTimeOut` is 30 s. Re-run `proxy-mate install` or `init --upgrade` to apply this.

### Supervision

- The guardian keeps slow daemons alive. A worker-thread liveness probe reports the main loop's heartbeat age and traffic progress. The guardian terminates only a hung or unreachable owner, after windows that scale with host load.
- Guardian termination runs across ticks:
  - shutdown intent is recorded before SIGTERM;
  - SIGKILL waits 25 s;
  - process checks scale with load;
  - every failed step is logged and journaled with its message and timing.
- Health probes are answered before control-plane rate and concurrency limits. Rate buckets are per bridge, and long calls use their own pool. Rejections are counted and exposed through an authenticated `/metrics`.
- Bridges reuse a successful readiness check for 2 s and back off during outages. Resource subscriptions poll every 3 s instead of 750 ms.

### Routing and PAC

- Durable per-client routing claims with a union PAC controller. Network command deadlines scale with host load.
- The guardian serves the PAC from claims, so the PAC URL survives daemon restarts. There is an explicit, logged in-process fallback.
- Shutdown restores system routing first, inside a 20 s budget.
- A restart, recovery or shutdown suspends routing. The daemon re-arms surviving claims only when the system auto-proxy still matches what was restored, so VPN and external changes are never overridden. A cancelled re-arm cannot start new network changes. Suspension is journaled before restoration.
- `stop_proxy` pauses claim expiry until `start_proxy`. Expired claims are never revived by heartbeats or resurrected by the PAC host.
- The daemon honours a custom `--pac-port`.
- Re-arm failures keep their reason (for example `external_change`) in runtime events and in bridge warnings.

### Presence and attribution

- Bridges send quiet heartbeats. Renewal extends only the caller's deadlines, without network changes. Absent clients' claims and leases are released while other captures are kept.
- Captured flows record the owning claim and Simulator device (`owner_client`, `owner_task`, `device_udid`, `attribution`).

### Data plane and storage

- The proxy and app gateway drain in-flight connections before stopping (`PROXY_MATE_DRAIN_MS`, default 8000). Tunnels are closed at the deadline.
- Large capture bodies are redacted and hashed in a bounded worker pool. Text is decoded once, metadata-only capture skips hashing, and overloaded processing omits bodies safely.
- Capture writes are batched, storage counts cached, and WebSocket captures appended with bounded compaction.

### Observability and robustness

- Log lines are timestamped. Aborted requests are logged with flow id, method and host, never paths or bodies.
- Progress, drop and event-loop metrics are recorded.
- Rotating append-only runtime journals; daemon process identity checked by start time and boot session; abandoned temp files swept; shutdowns, startup failures and unrecorded exits attributed, with phase timings and ports.
- Custom CA paths are validated at install and start, with coded errors and recovery hints.

### Testing and qualification

- `scripts/load-qualify.mjs` is an isolated load harness. It covers real bridges and guardian decisions, optional CPU starvation and Background-band emulation, and JSON evidence. `scripts/qualify-multi-agent.mjs` and `test/multi-agent.integration.test.mjs` add a three-bridge regression. It covers the union PAC, per-client clears, recovery after `kill -9` with re-arm, refusal to override an external VPN PAC, presence loss, scoped evidence, breakpoints, guarded controls, drain and guardian decisions.
- Test runs can never touch a real installation. Under `node --test`, each process gets a private temporary state directory, and the real `networksetup` is refused. Gated test-only fakes for networksetup, host-trust status and heartbeat timing are inert in production.

## 0.9.1 — 2026-11-16

- Wait for npm's publish-time scanning and registry availability before completing a release. Keep verification bounded and reject integrity mismatches or registry errors without retrying the upload.

## 0.9.0 — 2026-11-12

- Rename the project to Proxy Mate, the npm package to @othmansh01/proxy-mate, the CLI to proxy-mate and the GitHub repository to othmansh0/proxy-mate.
- Reuse existing state and CA certificates in place; accept legacy environment variables, cached resource URIs, runtime markers and exported data. Retire old background service labels transactionally and migrate owned agent registrations with backups. Keep proxy-mcp as a CLI compatibility alias.
- Prepare the first public npm release of @othmansh01/proxy-mate with a one-command npx setup and no package authentication for users. This is a pre-1.0 release.
- Add version-tagged GitHub releases, audited package artifacts, checksum files, clean-consumer smoke tests and tokenless npm trusted publishing with provenance. Keep prereleases on the next npm channel.
- Read the runtime version from package.json and use npm version hooks to update the changelog, package version, lockfile and annotated Git tag together.

## 0.8.3 — 2026-11-12

- Rewrite the README around a two-command private install and natural-language QA/developer workflows; move advanced operational detail into focused guides.
- Add init for stable client registration, private configuration backups, preview mode, safe service reuse and guarded idle upgrades. Support Claude Code, Codex, Cursor, Claude Desktop and manual JSON configuration.
- Package as @othmansh0/proxy-mcp on private GitHub Packages with restricted publishing and bundled audited dependencies. Add an ESM client API and TypeScript declarations that connect to an existing daemon without import-time capture/service side effects.

## 0.8.2 — 2026-11-12

- Upgrade the optional SQLite driver to 13.0.3. Preserve corruption diagnostics during fallback initialization and close failed native handles.

- Add compact canonical envelopes on refreshed bridges, with opt-in legacy aliases; smaller discovery defaults/metadata and 2 KiB body previews reduce context use. Preserve exact URLs, rule/error evidence, explicit limits and paging.
- Add bounded redacted JSON Pointer/wildcard queries for scalar values/counts and structural summaries, avoiding full body/file dumps. Expose scan/output truncation explicitly.
- Promote next actions, flag repeated unchanged reads without caching traffic, and return deterministic export-path/sensitive-scope recovery guidance. Report old/unreported bridge metadata without restarting capture.
- Track resources created under task leases and add finish_capture_task for safe one-call cleanup/release, including stopped-proxy persistence. Retain evidence, preexisting/changed fixtures and explicitly kept QA resources; preserve mock assets still referenced by another rule.


## 0.8.1 — 2026-11-11

- Batch fresh app socket ownership checks, share process verification only within a batch, refresh verified app bundle paths after reinstall, and expose attribution omissions/overload separately from persistence health.
- Reuse app capture for repeated setup and renew routing only when expired or explicitly requested. Reuse/rename active sessions; reject active-session creation before persisting an orphan and restore the selected durable session after daemon recovery.
- Export complete redacted text/JSON to private files and HAR/session archives, including spilled bodies, without sensitive access. Bound body export to 50 MiB and report binary/missing/over-budget omissions. Redact HAR redirect URLs and enforce private file permissions.
- Add bounded persistent task leases for shared capture/routing/rule mutations. Thin bridges remember an explicitly acquired lease; reads, exports and replay remain available to other agents. Keep breakpoint resolution concurrent and preserve trusted daemon shutdown/recovery.
- Improve startup guidance, distinguish slow status from an unreachable daemon, and report app attribution degradation without recommending unnecessary Mac trust in app mode. Give long diagnostics progress/deadline metadata.


## 0.8.0 — 2026-11-08 (local release)

- Give capture-owner processes a configurable 2000 ms connection-attempt window while preserving address-family selection, TLS validation and single-shot HTTP forwarding. Expose the active setting in proxy status.
- Preserve safe upstream error tags and flow-correlated diagnostics for proxy-generated 502 responses, distinguishing them from real backend responses without storing raw error content.
- Add app-first CLI/chat setup and native Simulator app attribution before inspection. Other and unknown connections bypass capture; app mode changes only the selected Simulator's trust and uses a separate gateway port for recovery isolation.
- Make Mac Keychain trust and automatic Simulator imports opt-in with `--trust-host-ca` and `--trust-simulators`; retain explicit domain and Mac-wide capture as advanced choices.
- Explain new Mac certificate trust in a native dialog before system authentication; cancel and unavailable GUI sessions leave certificate trust unchanged, and existing trust skips both prompts.
- Verify native TLS trust on booted Simulators before automatic PAC routing in both daemon and MCP startup; leave new routing disabled when certificate setup or verification fails.
- Accept repeated captured header values in MCP flow output without widening request inputs or exposing sensitive headers.
- Added a thin default MCP bridge with offline onboarding/help, server instructions, and periodic progress for long tools. In-process capture now requires `--in-process`.
- Added independent supervised recovery, bounded event journals, runtime/dependency fingerprints and transactional install rollback.
- Made system routing opt-in, scoped, leased and fail-open in PAC-aware clients; use the actual primary service, protect other proxies and roll back partial setup failures. Fixed empty/null PAC URL parsing and preserve external changes.
- Routed local reverse proxies through capture/mocks, tracked loopback sockets for bounded cleanup, and preserved healthy daemons in doctor.
- Support maintained Node 22/24/26 lines; local deployment uses Node 24 LTS.

## Earlier unreleased hardening

- Added `--require-daemon` for shared production MCP clients, a cancellable 15-second authenticated readiness wait across daemon restarts, and actionable outage results without taking capture ownership.
- Mark interrupted mutation RPCs as having an unknown outcome and unsafe to retry; covered two persistent MCP clients, owner disconnect, daemon SIGKILL recovery and a response lost after mutation acceptance.
- Refreshed the MCP SDK, Mockttp, Zod and vulnerable transitive overrides; the 7 November production dependency audit reports zero advisories. Added the current replacement-readiness assessment to the reliability audit.

- Added agent-friendly `mock_json_response`, `patch_mock_json`, captured-response JSON merge patches, and the `debug-ios-api` workflow prompt/playbook.
- Replaced reset/rebuild with atomic HTTP-rule swaps that preserve pending breakpoints and WebSocket/capture subscriptions; tested concurrent traffic during edits.
- Fixed spilled-body replay/mocking, bounded outbound previews and session hydration, added cache/queue byte budgets and sustained-memory-pressure cleanup/restart handling.
- Added durable CA transaction recovery, bounded LaunchAgent log retention, live PAC-drift diagnostics, and scheduled audit/soak CI checks.
- Fixed launchd `EPERM` startup loops for checkouts under macOS-protected folders: install an independent private runtime/dependency snapshot, serialize installs, and retain one previous snapshot. Re-run `install` after source/dependency upgrades.
- Fixed unfinished-flow MCP schema validation; added real MCP workflow, CA recovery, memory-guard, replay and retention regressions plus an isolated configurable mixed-traffic soak runner.

- Hardened daemon/stdio ownership, reconnect, shutdown, control-plane validation and LaunchAgent readiness; preserved routing ownership and failed-recovery state.
- Disabled Mockttp's unbounded raw request history, coalesced WebSocket persistence with a global message budget, and bounded asynchronous capture work.
- Validated and serialized CA lifecycle operations, preserved custom certificate files, and added native `verify_simulator_certificate` / `npm run verify:simulator` trust checks.
- Made gzip/deflate/Brotli API bodies inspectable with bounded decoding and refused omitted-body mock creation.
- Updated vulnerable production dependency pins; added regression coverage and detailed Simulator setup/reliability documentation.

- Fixed the daemon crashing on the first captured body: `proxy.mjs` called `crypto.createHash` and `crypto.X509Certificate` without importing `node:crypto`, so it resolved the Web Crypto global, which has neither. `storeCapturedBody` threw `TypeError: crypto.createHash is not a function` on the first response body and took the whole daemon down; launchd then respawned it into the same crash on the next request. `rotateCA` had the same latent failure.
- Fixed the control plane turning a serialization failure into a daemon crash. On a tool result that `JSON.stringify` refuses, the success path had already committed headers, so the `catch` called `writeHead` a second time and threw `ERR_HTTP_HEADERS_SENT` inside an async `'end'` handler where nothing could catch it. The result is now serialized before headers are committed, and the error path no longer writes to a committed response.
- Fixed every certificate tool failing on an ordinary RSA CA. `inspectCertificate` spread `publicKey.asymmetricKeyDetails` into its result, and Node reports `publicExponent` as a BigInt, which `JSON.stringify` refuses — so `setup_simulator_certificate` and its siblings failed with `Do not know how to serialize a BigInt` for the CA the server generates by default.
- Fixed host CA install and uninstall being unable to find their own certificate. The keychain lookup filtered on the common name `proxy-mate CA`, which never matched: `ensureCA` passed `commonName`/`organizationName` at the top level of `generateCACertificate`, but mockttp 4.x reads them from a nested `subject`, so the CA was issued with mockttp's default subject — `Mockttp Testing CA - DO NOT TRUST - TESTING ONLY`. `install` therefore aborted with "trust could not be verified" *after* trusting the certificate, and `uninstall` reported it "not installed" and left a trusted root behind. The CA is now generated with the intended subject, and the certificate is identified by SHA-256 fingerprint rather than by name.
- Fixed `get_flow_detail` failing MCP output validation whenever a body was captured. The flow serializers emit `null` as the explicit "absent" marker (`body_omitted: false` with `body_omission_reason: null`), but the contract declared those fields optional-only, so the SDK rejected the tool's own well-formed output with `Invalid structured content`.

## 0.7.0 - 2026-08-17

- Added bounded QuickJS-sandboxed transform plugins with source/input/output size caps, a timeout, and memory/stack limits; new plugins default disabled, and registering a live `request`/`response` rule for one — by tool call, rule import, or startup replay — requires `PROXY_MATE_ENABLE_TRANSFORM_PLUGINS=1`, enforced once at the engine's rule-registration choke point so no path can bypass it. `websocket_offline` plugins fail with `PLUGIN_STAGE_MISMATCH` before the grant is even consulted, since they are never a valid live rule stage regardless of the grant; an ungranted `request`/`response` plugin still fails with `TRANSFORM_PLUGINS_NOT_ENABLED`.
- Added `list_transform_plugins`, `get_transform_plugin`, `upsert_transform_plugin`, `remove_transform_plugin`, `set_transform_plugin_enabled`, `test_transform_plugin`, and `create_transform_plugin_rule`.
- Added five read-only capture adapters (apple-simulator, apple-device-manual, android-adb, docker, terminal-env) with safe preflight checks and inert, non-executing setup plans via `list_capture_adapters`, `get_capture_adapter`, `preflight_capture_adapter`, and `build_capture_setup_plan`.
- Added upstream HTTP(S)/SOCKS proxy chaining on `start_proxy` with credential redaction in every status and public config view.
- Added an optional, opt-in, loopback-only read-only operator dashboard (`start_operator_ui`, `stop_operator_ui`, `get_operator_ui_status`) with a per-run bearer token and no mutation endpoints.
- Added `get_extended_capabilities` and the `proxy-mate://capabilities` resource describing adapter, upstream proxy, transform sandbox, and protocol boundaries.
- Documented that live WebSocket frame mutation and injection remain unsupported by Mockttp 4.6.0's public API; only observational message events and handshake transforms are exposed.
- **Behaviour change**: rule `url` no longer treats `?` as a single-character wildcard. The first `?` in `url` is always the query separator — the query is parsed and moved into `match_query`, mirroring mockttp's own URL matching — and `'*'` remains the only glob character. Pass `url_pattern` for full control instead; it is a **regular expression**, not a glob, so translate a single-character wildcard to `.` and a multi-character one to `.*` (the glob `http://h/v?/users` becomes the pattern `^http://h/v./users$`, not the verbatim string, which would match `http://h/users`). Rule creation (`tools.mjs`) and the live proxy's URL normalization (`evaluateRule` in `proxy.mjs`) now share one implementation, `src/lib/url-match.mjs`, for splitting a `url` into its base and derived `match_query` — the part that previously drifted. The dry-run (`evaluateRule`) and live (mockttp `withQuery`) matchers still evaluate `match_query` itself with separate implementations and can differ in edge-case semantics.
- **Behaviour change**: `capture_to_mock` now anchors its rule on the captured URL and derives `match_query` from the captured query. A mock captured from `/v1/orders?page=2` answers that request only; `page=3` still reaches upstream. Previously the pattern was unanchored and host-less, so a mock of `GET /v1/users` also answered `http://any-host/x/v1/users/extra`. Pass `url_pattern` (a regular expression) to widen the mock, or re-create it with `create_map_local` and no `match_query`.
- **Behaviour change**: every `match_query` — caller-supplied or derived from a `url` query — is now validated on every registration path (tool call, `import_rules`, startup replay, `update_rule` patch). New coded, non-retryable errors: `MATCH_QUERY_INVALID` (not an object of query parameters), `MATCH_QUERY_EMPTY` (no parameters; `withQuery({})` matches every request), `MATCH_QUERY_EMPTY_VALUE` (a parameter whose value is `[]`, which lodash `isMatch` treats as a vacuous subset of the array a repeated parameter arrives as), and `QUERY_TOO_LARGE` (over 1,000 wire pairs, mockttp's own `url.parse` parser cap, or over 8,192 bytes of `key=value&` text). The size bound is new: moving the query out of `url_pattern` removed the 500-character cap it used to inherit, and rules are persisted and replayed on every start.
- **Upgrade note**: a rule persisted by 0.6.0 or earlier that carries `match_query: {}` (or a `[]` parameter value) now fails startup replay under those guards, drops out of the active rule set, and disappears from `rules.json` at the next persist. This is deliberate — such a rule matched every request on its path rather than the one query it named — and it is observable: the replay loop records a `rule-replay-failures` diagnostic (visible via `get_diagnostics`) listing the `rule_id` and the reason, `match_query has no parameters, and an empty query matcher matches every request`. Re-create the affected rule without `match_query`, or with the parameters it actually meant to constrain.
- **Behaviour change**: `match_headers` now passes the same gate as `match_query`, on the same four registration paths, because mockttp's `withHeaders` runs the same lodash `isMatch`. New coded, non-retryable errors: `MATCH_HEADERS_INVALID` (not an object of header names and values), `MATCH_HEADERS_EMPTY` (no headers; `withHeaders({})` matches every request on the path), and `MATCH_HEADERS_EMPTY_VALUE` (a header whose expected value is `[]`, which `isMatch` treats as a vacuous subset of a repeated header's values). The empty/non-object check is one shared helper (`validateMatcherObject`) used by both matchers rather than a second copy of the same logic. `match_headers` is deliberately not bounded by pair count or byte size: the pair cap exists only because mockttp's own query parser stops at 1,000 pairs, which headers have no equivalent of, and the byte cap replaced the 500-character bound the query lost when it left `url_pattern`, which `match_headers` never had.
- Fixed a `'__proto__'` key in `match_headers` being dropped by zod's `z.record` before the rule was ever built — the same hole already closed for `match_query`, with the same consequence: the surviving `match_headers` was `{}`, so a rule meant for one caller matched every request on its path. `match_headers` is now validated by hand and rebuilt onto a null-prototype object; the advertised JSON Schema (an object of strings) is unchanged.
- **Upgrade note**: a rule persisted before this release that carries `match_headers: {}` (or a `[]` header value) now fails startup replay exactly as an empty `match_query` does, with the reason recorded in the `rule-replay-failures` diagnostic. Re-create it with the headers it meant to constrain, or without `match_headers`.
- Closed the same hole in `match_json_body_including` at the top level: it now uses the null-prototype schema, so a root `__proto__` key survives, and a root `{}` or non-object is refused with `MATCH_JSON_BODY_EMPTY` / `MATCH_JSON_BODY_INVALID` instead of matching every request with a parseable JSON body. A *nested* `{}` or `[]` still matches any value at that key; tightening that needs a semantics decision at arbitrary depth and is recorded in `docs/CAPABILITIES.md`.
- Fixed a prototype-pollution edge case in derived `match_query`: a `url` containing a literal `__proto__` query key now survives as an own property instead of silently writing the object's prototype slot and collapsing the constraint to "match everything".
- Fixed `test_rule`'s dry-run evaluation to match the live proxy's URL normalization exactly (query/fragment stripped, default port dropped, path-only comparison for method-specific rules), so a dry run no longer reports matches the live proxy would miss or misses matches it would make.
- Fixed a `'__proto__'` key in `match_query` being dropped by zod's `z.record` before the rule was ever built, silently widening the rule to match every value of that parameter. `match_query` is now validated by hand and rebuilt onto a null-prototype object, so the key survives; the advertised JSON Schema and `required` list are unchanged.
- **Behaviour change**: a non-object `match_query` (a string, array, or number) reaching `ruleUrlMatchers` outside the MCP schema — `import_rules`, a hand-written `rules.json`, or a direct `registerRule` — used to spread into an index-keyed object (e.g. `{0:'a',1:'b'}`) and register as a real constraint. It now raises `MATCH_QUERY_INVALID` on every such path, matching what the MCP schema already rejected.
- Fixed `test_rule`'s dry-run query parsing to agree with the live proxy past 1,000 query parameters: it now parses the query the same way mockttp does (`url.parse(url, true)`, which stops at 1,000 pairs) instead of via `URLSearchParams`, which has no cap.
- **Behaviour change**: `capture_to_mock`'s pattern now escapes every metacharacter in the captured path, including `'*'`, instead of building it as a glob. A flow captured from `/v1/a*b` now mocks that literal path only; it previously also matched `/v1/aXXXb`.
- Corrected the `MAX_QUERY_BYTES`/`QUERY_TOO_LARGE` rationale, in code and in `docs/CAPABILITIES.md`: the 8 KiB bound is a cap on what a rule persists to `rules.json` and replays on every `start_proxy`, and nothing more. Two earlier attempts to justify the number claimed more than that — first that a longer query could not reach the proxy, then that 8 KiB sits under the request-line limits other servers enforce — and both claims are gone rather than replaced. `capture_to_mock`'s size-limit recovery hints now point at the capture (shorten it, or pass `url_pattern`) instead of a `match_query` the tool never accepts.
- Corrected the `MATCH_QUERY_EMPTY` recovery hints: they told the caller to build the object with JSON rather than a `'{}'` literal, which no caller who can see the error is able to act on — MCP arguments arrive through `JSON.parse`, `rules.json` is JSON, and `import_rules` reads JSON. Now that a `__proto__` key is never dropped, the hints name the cause that remains: a rule written, imported, or stored before the guard carrying `match_query: {}` to mean "any query".
- Corrected the `capture_to_mock` documentation example, which illustrated literal escaping with a query parameter (`/v1/orders?tag=a*b`). The splitter cuts everything from the first `?` before the pattern is built, so that `*` was never regex-matched at all; the example now uses a path metacharacter, and the captured query is described separately as `match_query` compared by exact value.
- Fixed `redactBoundaryValue` rebuilding tool results with plain key assignment, which sent a `'__proto__'` key to the result object's prototype slot instead of keeping it as an own property — a rule correctly constrained on that key was reported back without it, and an object-valued `'__proto__'` key would have reparented the result object.

## 0.6.0 - 2026-08-16

- Added MCP workflow prompts, typed high-traffic outputs, readable tool groups, and live status/flow resource subscriptions.
- Added capture analytics and CI assertions, safe cURL import, JavaScript/Python/Go/Swift request export, session updates, and bounded session-wide OpenAPI validation.
- Added durable WebSocket snapshots/transcripts, offline replay plans, GraphQL batch matching, gRPC-web metadata, descriptor caching, and local external OpenAPI references.
- Hardened breakpoint redaction, capture-time sensitive persistence, configurable secret patterns, safe regex handling, control-plane Host/Origin/rate/concurrency limits, and observable fail-closed persistence health.
- Added Dependabot coverage and documented deliberate GUI, scripting, platform, packet/DNS, HTTP/3, and live WebSocket injection boundaries.

## 0.5.0 - 2026-08-16

- Replaced whole-session JSON rewrites with private SQLite/WAL row storage, transactional v1 JSON migration, indexed flow search, corruption diagnostics, retention accounting, and a permanent 10k-flow benchmark.
- Added capture-time credential redaction, metadata-only binary storage by default, selectable body policies, sensitive-storage double opt-in, and scoped daemon control capabilities.
- Restricted LAN proxy access to explicit IP/CIDR allowlists with automatic TTL revocation and active-connection teardown.
- Added CA expiry guidance and safe stopped-proxy rotation with public-certificate archives and opt-in old-key retention.
- Upgraded MCP SDK and Mockttp, pinned patched transitive dependencies, and reached zero production npm advisories.
- Added MCP-to-daemon cancellation propagation, cancellable outbound requests, bounded persistence backpressure metrics, and Node 20/22/24 macOS CI.

## 0.4.0 - 2026-08-16

- Added durable named capture sessions, stable cursor pagination, retention controls, import/export, and live flow waiting.
- Added a versioned structured MCP response envelope, output schemas, tool annotations, resources, progress notifications, logging, and structured daemon errors.
- Expanded rules with enable/disable, update, priority/reordering, dry-run explanations, request/response transforms, directory Map Local, faults, delays, network profiles, and no-cache behavior.
- Added bounded WebSocket connection/message capture, HAR import/export improvements, GraphQL/gRPC/protobuf inspection, compose/repeat/edit/diff, Swift request export, reverse proxying, and OpenAPI flow validation.
- Added Xcode Preview certificate setup, iOS capture diagnostics, and a tokenized physical-device onboarding portal.
- Hardened sensitive-data access, filesystem authorization, CA status reads, daemon authentication, and safe `start_proxy` defaults.

## 0.3.0

- Added production-oriented control-plane, PAC-routing, certificate, Simulator, capture, rule, and diagnostic foundations.
