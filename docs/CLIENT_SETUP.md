# MCP client setup

Start with the [README quick start](../README.md). `npx --yes proxyfan@latest init --client CLIENT` installs the shared service and connects a client.

## Automatic registration

- `claude`: updates the top-level `mcpServers.proxyfan` in `~/.claude.json`. With `CLAUDE_CONFIG_DIR`, uses `.claude.json` inside that directory. This is Claude Code's user scope.
- `cursor`: updates `~/.cursor/mcp.json`.
- `claude-desktop`: updates `~/Library/Application Support/Claude/claude_desktop_config.json`.
- `codex`: runs the installed Codex CLI's `mcp add` command. The CLI manages its own TOML format and supports its normal configuration directory.
- `json`: installs/reuses the service and prints a `mcpServers` object for manual registration.

Existing JSON files are validated before service installation. Setup replaces only the `proxyfan` entry, preserves other servers/settings, follows existing configuration-file symlinks, and stores private backups under `~/.proxyfan/setup-backups`. Invalid JSON is preserved. If a client uses JSON with comments, use `--client json` and edit its configuration through that client.

Registration affects future client connections. Reconnect an existing MCP session once; setup does not kill agent processes.

## Preview

```bash
npx --yes proxyfan@latest init --client claude --dry-run
```

Preview reads service/configuration metadata but writes no service, certificate, routing or client files. It shows whether setup would install, reuse or upgrade the service and the exact local command/configuration.

## Manual clients

```bash
npx --yes proxyfan@latest init --client json
```

Copy the returned `client.config.mcpServers` into your client's MCP settings. Both the Node executable and bridge path are absolute. No GitHub token belongs in the MCP configuration: public npm packages need no registry authentication. The installed runtime works independently of the source checkout or npm cache.

`PROXYFAN_HOME` can select a separate state directory before running setup. Registration records that absolute path so the daemon and client use the same state. Each state directory has one capture owner; ordinary agents should share the default installed service.

## Existing services and updates

Plain `init` reuses a healthy service, including one running an older version, without interrupting capture. If the package is newer, it prints an update instruction. After stopping capture and finishing its task, use `init --upgrade --client CLIENT` to replace the installed runtime. The upgrade acquires a task lease, checks active capture again and refuses active routing/app capture, pauses, foreign leases or reverse listeners.

Installation can succeed while client registration fails, for example if a client config is malformed or its CLI fails. Correct the client error and rerun `init`; the healthy service is reused. Backups are retained for manual recovery and are not uploaded.

Upstream configuration references: [Claude Code MCP](https://code.claude.com/docs/en/mcp-quickstart), [Codex MCP](https://developers.openai.com/codex/mcp/).

Automatic upgrades preserve proxy/control ports, textual capture policy and TLS passthrough. Services using custom CA files, upstream chaining, raw storage or remote access require the advanced `install` command with those explicit settings; `init` refuses to reset them to defaults.

## If init fails

`init` checks Node, the capture database driver and the ports before it installs anything. A failed check stops setup with the cause and the next command:

- `NODE_TOO_OLD`: Node is older than 22. Install Node 22 or newer and run the same command again.
- `SQLITE_DRIVER_UNLOADABLE`: the capture database driver does not load on this Node. Use Node 22 or newer, which includes `node:sqlite`.
- `PORT_BUSY`: another program uses the proxy (8080), PAC (8081) or control (8082) port. The message names the program when it can. Stop it, or choose another port, for example `npx --yes proxyfan@latest init --proxy-port 18080`. `--pac-port` and `--control-port` work the same way.
- A warning, not a failure, when Node comes from a version manager (nvm, fnm, Volta, asdf, mise or a Homebrew Cellar path). The service runs through a link in the state directory (`~/.proxyfan/bin/node` by default), not the version-manager path. If you remove that Node version, run `npx --yes proxyfan@latest init --upgrade` again to re-point the link.

`install` runs the same checks. The `init` output also names the state directory it uses.

## Check the install

```bash
npx --yes proxyfan@latest status
```

`status` prints the service state and a `health` list of pass/fail checks: the LaunchAgent is loaded, the service answers, the Node binary, runtime and bridge entry exist, the versions match, the ports, and each registered client points at this state directory with a command that exists. Each failed check has a `fix` command. `status` exits with code 1 when a check fails.

## Remove ProxyFan

```bash
npx --yes proxyfan@latest uninstall
```

By default `uninstall`:

- stops and removes the daemon and guardian LaunchAgents, and confirms each one stopped;
- removes the `proxyfan` entries that this state directory added to Claude Code, Cursor, Claude Desktop and Codex, and keeps entries it did not add;
- removes the ProxyFan CA from your login keychain.

It keeps the state directory (captures, the CA key, rules and configuration backups), the installed runtime copies, and the CA in Simulators where it was installed. The result lists each item left behind, with its size where known and the command that removes it. It also reports any Mac proxy setting that still points at a ProxyFan port.

| Flag | Effect |
| --- | --- |
| `--keep-ca` | Keep the CA in the login keychain. |
| `--keep-clients` | Keep the client entries `init` added. |
| `--purge-runtime` | Also delete the installed runtime copies. Never deletes captures or the CA, and is skipped while a job is still loaded. |
| `--force` | Uninstall even while capture is running. Without it, `uninstall` refuses (`CAPTURE_BUSY`), or refuses when it cannot read the capture status (`CAPTURE_STATUS_UNKNOWN`). |

## Migrate from private GitHub Packages

For the former package name, first read [Migrate from Proxy Mate](#migrate-from-proxy-mcp).

ProxyFan installs from the public npm registry under the unscoped name `proxyfan`. If your default npm registry points elsewhere, set the public registry for this command:

```bash
npm_config_registry=https://registry.npmjs.org npx --yes proxyfan@latest init --client claude
```



<a id="migrate-from-proxy-mcp"></a>

## Migrate from Proxy Mate

For any previous release, including `@othmansh01/proxyfan`, install ProxyFan during an idle capture window.

```bash
npx --yes proxyfan@latest init --upgrade --client claude
```

Finish active capture before upgrading. Repeat plain `init --client CLIENT` for each additional client, then reconnect it. Setup replaces owned `proxy-mate` and `proxy-mcp` bridge entries with `proxyfan` and backs up the original configuration. A custom server using the former key is preserved; remove it manually if it is an obsolete installation. New installs use `~/.proxyfan`; existing installs reuse `~/.proxy-mcp` or `~/.proxy-mate` in place, preserving the CA, SQLite sessions and absolute captured-body paths. Do not move or copy a live state directory. Backups remain under the selected state directory's `setup-backups`.

Use `PROXYFAN_*` environment variables for new configuration. Every former `PROXY_MATE_*` or `PROXY_MCP_*` variable remains accepted, with the new name taking precedence when both are set. Installed service environments use the new names. `PROXYFAN_HOME` explicitly selects a different root; it does not migrate existing data. The `proxy-mate` and `proxy-mcp` executables remain aliases within the new package.

Old `proxy-mate://` and `proxy-mcp://` resource links and subscriptions still work. New links use `proxyfan://`. Session exports, plugin catalogs and WebSocket snapshots/transcripts accept both prior names and write the new format identifiers. Existing certificates retain their original subject until you explicitly rotate the CA. The daemon accepts already connected pre-rename bridges; reconnect clients to get the new branding and compact tool results.

GitHub source and releases now live at [othmansh0/proxyfan](https://github.com/othmansh0/proxyfan). Update existing clones with `git remote set-url origin https://github.com/othmansh0/proxyfan.git`. The npm package is a new identity: an old package installation will not automatically update to the new name. Maintainers must configure npm trusted publishing for repository `proxyfan` as described in [packaging](PACKAGING.md).
