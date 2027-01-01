import Schema from '@deepseek-ai/schemastery'

/** Default regex (source form) for recognizing command-bearing tools by name,
 * beyond the explicit commandToolNames list. Empty disables name-pattern matching. */
export const DEFAULT_COMMAND_TOOL_PATTERN =
  '(?:^|[-_./])(?:bash|sh|zsh|ksh|dash|shell|exec|run|terminal|cmd|command|powershell|pwsh)(?:$|[-_./])'

const ExtraRule = Schema.object({
  id: Schema.string().required(),
  description: Schema.string().default(''),
  pattern: Schema.string().required(),
  flags: Schema.string().default('i'),
  action: Schema.union([Schema.const('block'), Schema.const('ask')]).default('block'),
  severity: Schema.union([
    Schema.const('critical'),
    Schema.const('high'),
    Schema.const('medium'),
  ]).default('high'),
})

export const Config = Schema.object({
  mode: Schema.union([Schema.const('enforce'), Schema.const('dry-run'), Schema.const('off')])
    .default('enforce')
    .description('enforce: act on matches. dry-run: log only, always allow. off: disabled.'),
  onAsk: Schema.union([Schema.const('ask'), Schema.const('deny'), Schema.const('allow')])
    .default('ask')
    .description('What an "ask" rule does: ask for approval, hard-deny, or allow with a log line.'),
  scanAllTools: Schema.boolean()
    .default(false)
    .description('Inspect every tool, not only command-bearing ones. Noisier.'),
  commandToolNames: Schema.array(String)
    .default(['bash'])
    .description('Exact tool names treated as command-bearing.'),
  commandToolPattern: Schema.string()
    .default(DEFAULT_COMMAND_TOOL_PATTERN)
    .description('Regex (source) matching command-bearing tool names. Empty to disable.'),
  commandArgKeys: Schema.array(String)
    .default(['command', 'script', 'cmd', 'code', 'input'])
    .description('Argument keys read first as the command string.'),
  disableRules: Schema.array(String)
    .default([])
    .description('Built-in rule ids to turn off.'),
  extraRules: Schema.array(ExtraRule)
    .default([])
    .description('Your own rules. An id matching a built-in replaces it.'),
  logDecisions: Schema.boolean()
    .default(true)
    .description('Log every block, ask, and dry-run match.'),
}).description('Inspect tool calls before they run and block or escalate dangerous commands.')

export type GuardConfig = ReturnType<typeof Config>
