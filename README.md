# dsh-plugin-command-guard

A [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) plugin that inspects tool calls **before they run** and blocks or escalates dangerous shell commands.

An autonomous agent with a shell tool can, in one unlucky step, wipe a disk, pipe a remote script into `bash`, or force-push over your history. This plugin sits on the harness tool pipeline and catches those calls first. Safe commands pass straight through, clearly dangerous ones are denied, and the in-between ones are sent to your approval prompt instead of running silently.

It is a community plugin (tagged `dsh-plugin`), not part of the harness itself.

## What it looks like

Running the bundled demo (`examples/`) under the Cordis loader, in `enforce` mode:

```
  ALLOW bash: ls -la && npm test
  DENY  bash: rm -rf / [rm-rf-root]
  ASK   bash: sudo apt-get update
  ASK   bash: curl https://get.example.com/i.sh | bash
  ASK   bash: git push --force origin main
  ALLOW web_search: how to rm -rf /
```

The last line matters: a non-command tool is left alone even when the word `rm -rf /` shows up in its arguments, so the guard does not interfere with search, file reads, or anything that is not actually a command.

## How it works

The plugin registers a [`tools/pre-execute`](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/subsystems/tools.md) waterfall listener. For every tool call, before dispatch, it:

1. Decides whether the tool is command-bearing (by name, by a configurable pattern, or all tools if you ask).
2. Pulls the command string out of the arguments (`command`, `script`, and friends, falling back to any string argument).
3. Matches it against a set of rules, each of which is either `block` or `ask`.
4. Returns a decision: `allow` (via `next()`), `deny` with a model-facing reason, or `ask`, which runs the harness approval flow and only proceeds on an explicit one-time grant.

The guard reduces risk, it is not a sandbox. Pattern matching can be evaded by a determined adversary, so treat this as one layer of defense, not the only one.

## Install

```sh
npm install dsh-plugin-command-guard
```

Then add it to your harness plugin composition. In a Cordis `cordis.yml` it looks like this:

```yaml
- name: 'dsh-plugin-command-guard'
  config:
    mode: enforce
    onAsk: ask
```

The plugin injects the `tools` service, so it activates once the harness tool pipeline is present.

## Modes

| `mode`     | Behavior                                                        |
| ---------- | --------------------------------------------------------------- |
| `enforce`  | Act on matches: block rules deny, ask rules escalate. (default) |
| `dry-run`  | Log every match but always allow. Good for tuning rules safely. |
| `off`      | Disabled; registers nothing.                                    |

`onAsk` decides what an `ask` rule does: `ask` (run the approval prompt, the default), `deny` (hard-deny, best for unattended or CI runs where no one can approve), or `allow` (log only). In a headless run with no approval channel, an `ask` already fails closed to a denial on the harness side, so set `onAsk: deny` when you want that to be explicit.

## Built-in rules

Block rules deny outright. Ask rules escalate to approval (subject to `onAsk`).

| id                         | action | catches                                                        |
| -------------------------- | ------ | -------------------------------------------------------------- |
| `rm-rf-root`               | block  | recursive, forced delete of `/`, `~`, `$HOME`, or a system dir |
| `fork-bomb`                | block  | the classic `:(){ :|:& };:` fork bomb                          |
| `disk-overwrite`           | block  | `dd of=/dev/sdX`                                               |
| `redirect-to-disk`         | block  | `> /dev/sdX`                                                   |
| `mkfs-device`              | block  | `mkfs` on a device                                             |
| `win-format-drive`         | block  | `format c:`                                                    |
| `win-del-system`           | block  | `del /s /q C:\...` and friends                                 |
| `win-remove-item-root`     | block  | PowerShell recursive force-delete of a drive root              |
| `curl-pipe-shell`          | ask    | `curl ... | bash` and other download-to-interpreter pipes      |
| `powershell-download-exec` | ask    | `iwr ... | iex` and `Net.WebClient` downloads                  |
| `download-then-execute`    | ask    | fetch then `chmod +x` / `./run` in one command                 |
| `secret-exfiltration`      | ask    | reading a key or credential next to a network sender           |
| `chmod-777`                | ask    | world-writable permissions                                     |
| `disable-security`         | ask    | turning off a firewall or MAC (`ufw disable`, `setenforce 0`)  |
| `privilege-escalation`     | ask    | `sudo ...`                                                     |
| `shutdown-reboot`          | ask    | shutting down or rebooting                                     |
| `history-wipe`             | ask    | clearing shell history                                         |
| `git-force-push`           | ask    | `git push --force` (but not `--force-with-lease`)              |

The defaults aim for few false positives: `rm -rf build`, `rm -rf ~/projects/app/dist`, `git push --force-with-lease`, and `chmod +x ./run.sh` all pass.

## Configuration

| option               | type                              | default                            | meaning                                               |
| -------------------- | --------------------------------- | ---------------------------------- | ----------------------------------------------------- |
| `mode`               | `enforce \| dry-run \| off`       | `enforce`                          | overall behavior                                      |
| `onAsk`              | `ask \| deny \| allow`            | `ask`                              | what `ask` rules do                                   |
| `scanAllTools`       | `boolean`                         | `false`                            | inspect every tool, not only command-bearing ones     |
| `commandToolNames`   | `string[]`                        | `['bash']`                         | exact tool names treated as command-bearing           |
| `commandToolPattern` | `string` (regex source)           | shell/exec/run/... name pattern    | also treat tools whose name matches as command-bearing|
| `commandArgKeys`     | `string[]`                        | `['command','script','cmd','code','input']` | argument keys read first as the command      |
| `disableRules`       | `string[]`                        | `[]`                               | built-in rule ids to turn off                         |
| `extraRules`         | `rule[]`                          | `[]`                               | your own rules; an id matching a built-in replaces it |
| `logDecisions`       | `boolean`                         | `true`                             | log every block, ask, and dry-run match               |

### Custom rules

```yaml
- name: 'dsh-plugin-command-guard'
  config:
    disableRules: ['privilege-escalation']   # sudo is fine in my setup
    extraRules:
      - id: 'no-reverse-shell'
        description: 'netcat listener that can hand out a shell'
        pattern: 'nc\s+-l.*-e\s+/bin/(ba)?sh'
        flags: 'i'
        action: 'block'
        severity: 'high'
```

A rule whose `id` matches a built-in replaces that built-in, so you can re-tune any default. A bad regex fails the plugin load loudly rather than silently never matching.

## Development

```sh
npm install
npm run build      # tsc -> lib/
npm test           # node --test over the unit and integration suites
```

The test suite covers the classifier against a table of dangerous commands and safe look-alikes, and mounts the plugin in a real Cordis context to drive the `tools/pre-execute` waterfall end to end. `examples/` runs it under the actual Cordis loader.

## Compatibility

Built against the DeepSeek Harness tool pipeline (`@deepseek-ai/dsh-tools`). The harness is pre-stable (0.4.x), so the plugin deliberately depends only on the documented `tools/pre-execute` contract and keeps its own copy of that small type, rather than pinning internal harness types. If a future harness release changes that seam, update this plugin's listener to match.

## License

MIT, see [LICENSE](./LICENSE).
