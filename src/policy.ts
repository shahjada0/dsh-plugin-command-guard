import type { ClassifyInput, ClassifyOptions, GuardMatch, GuardRule } from './types.js'
import { actionRank, SEVERITY_RANK } from './rules.js'

const MAX_SCAN_DEPTH = 4
const MAX_SAMPLE_LENGTH = 200

/** Is this tool one whose arguments carry a shell command? */
function isCommandTool(toolName: string, options: ClassifyOptions): boolean {
  if (options.scanAllTools) return true
  if (options.commandToolNames.has(toolName)) return true
  if (options.commandToolPattern && options.commandToolPattern.test(toolName)) return true
  return false
}

/** Pull candidate command strings out of the tool arguments. Prefer the declared
 * command keys; fall back to every string in the argument tree so a guard still
 * sees the command when a tool names its field something unexpected. */
export function collectCommandStrings(args: unknown, commandArgKeys: readonly string[]): string[] {
  const found: string[] = []
  const seen = new Set<string>()
  const push = (value: string): void => {
    const trimmed = value.trim()
    if (trimmed.length === 0 || seen.has(trimmed)) return
    seen.add(trimmed)
    found.push(trimmed)
  }

  if (args !== null && typeof args === 'object' && !Array.isArray(args)) {
    const record = args as Record<string, unknown>
    for (const key of commandArgKeys) {
      const value = record[key]
      if (typeof value === 'string') push(value)
    }
  }

  const walk = (value: unknown, depth: number): void => {
    if (depth > MAX_SCAN_DEPTH) return
    if (typeof value === 'string') {
      push(value)
      return
    }
    if (Array.isArray(value)) {
      for (const item of value) walk(item, depth + 1)
      return
    }
    if (value !== null && typeof value === 'object') {
      for (const item of Object.values(value as Record<string, unknown>)) walk(item, depth + 1)
    }
  }
  walk(args, 0)

  return found
}

function stronger(candidate: GuardMatch, current: GuardMatch | undefined): boolean {
  if (current === undefined) return true
  const byAction = actionRank(candidate.action) - actionRank(current.action)
  if (byAction !== 0) return byAction > 0
  return SEVERITY_RANK[candidate.rule.severity] > SEVERITY_RANK[current.rule.severity]
}

function sampleOf(command: string): string {
  const oneLine = command.replace(/\s+/g, ' ').trim()
  return oneLine.length > MAX_SAMPLE_LENGTH ? `${oneLine.slice(0, MAX_SAMPLE_LENGTH)}...` : oneLine
}

/**
 * Decide whether a pending tool call is dangerous. Returns the strongest match
 * (block beats ask, then higher severity) or undefined when nothing fires.
 * Pure: no IO, no dependence on anything outside its inputs.
 */
export function classify(input: ClassifyInput, options: ClassifyOptions): GuardMatch | undefined {
  if (!isCommandTool(input.toolName, options)) return undefined

  const commands = collectCommandStrings(input.args, options.commandArgKeys)
  if (commands.length === 0) return undefined

  let best: GuardMatch | undefined
  for (const command of commands) {
    for (const rule of options.rules) {
      if (!safeTest(rule, command)) continue
      const candidate: GuardMatch = { action: rule.action, rule, sample: sampleOf(command) }
      if (stronger(candidate, best)) best = candidate
    }
  }
  return best
}

/** A rule's matcher must never crash the pipeline. A throwing rule is treated as
 * "did not match" so a bad extra regex cannot take the harness down. */
function safeTest(rule: GuardRule, command: string): boolean {
  try {
    return rule.test(command)
  } catch {
    return false
  }
}
