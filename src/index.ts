import type { Context } from '@deepseek-ai/cordis'
import { Config, type GuardConfig } from './config.js'
import { buildRuleset } from './rules.js'
import { classify } from './policy.js'
import type { ClassifyOptions, GuardMatch } from './types.js'

/** Local mirror of the harness `tools/pre-execute` contract
 * (docs/subsystems/tools.md). Kept self-contained so the plugin does not pin
 * itself to the internal types of a pre-stable harness package. */
interface PendingToolCall {
  readonly name: string
  readonly arguments: unknown
}
interface ToolErrorInfo {
  readonly code: string
  readonly [key: string]: unknown
}
type PreToolDecision =
  | { readonly kind: 'allow' }
  | { readonly kind: 'deny'; readonly reason: string; readonly info?: ToolErrorInfo }
  | { readonly kind: 'cancel' }
  | {
      readonly kind: 'ask'
      readonly reason?: string
      readonly displayReason?: { readonly en: string; readonly [locale: string]: string }
    }

declare module '@deepseek-ai/cordis' {
  interface Events {
    'tools/pre-execute'(
      exec: PendingToolCall,
      next: () => Promise<PreToolDecision>,
    ): Promise<PreToolDecision>
  }
}

export const name = 'command-guard'
export const inject = ['tools']
export { Config }
export type { GuardConfig }

export function apply(ctx: Context, config: GuardConfig): void {
  if (config.mode === 'off') return

  const rules = buildRuleset({
    disableRuleIds: config.disableRules,
    extraRules: config.extraRules,
  })
  const options: ClassifyOptions = {
    rules,
    commandToolNames: new Set(config.commandToolNames),
    commandToolPattern: compilePattern(config.commandToolPattern),
    scanAllTools: config.scanAllTools,
    commandArgKeys: config.commandArgKeys,
  }
  const log = config.logDecisions ? getLogger(ctx) : undefined

  ctx.on('tools/pre-execute', async (exec, next) => {
    const match = classify({ toolName: exec.name, args: exec.arguments }, options)
    if (match === undefined) return next()

    if (config.mode === 'dry-run') {
      log?.(`dry-run would ${match.action} ${summarize(exec.name, match)}`)
      return next()
    }

    const outcome = match.action === 'ask' ? config.onAsk : 'deny'

    if (outcome === 'allow') {
      log?.(`allowed (ask downgraded) ${summarize(exec.name, match)}`)
      return next()
    }
    if (outcome === 'deny') {
      log?.(`denied ${summarize(exec.name, match)}`)
      return {
        kind: 'deny',
        reason: denyReason(exec.name, match),
        info: { code: 'COMMAND_GUARD_BLOCKED', ruleId: match.rule.id, severity: match.rule.severity },
      }
    }
    log?.(`asking approval for ${summarize(exec.name, match)}`)
    const prompt = askReason(exec.name, match)
    return { kind: 'ask', reason: prompt, displayReason: { en: prompt } }
  })
}

function compilePattern(source: string): RegExp | undefined {
  if (source.length === 0) return undefined
  // A bad pattern throws here, failing the load loudly rather than silently never matching.
  return new RegExp(source, 'i')
}

type LogFn = (message: string) => void

function getLogger(ctx: Context): LogFn | undefined {
  const factory = (ctx as unknown as { logger?: (scope: string) => { warn?: (message: string) => void } }).logger
  if (typeof factory !== 'function') return undefined
  try {
    const logger = factory('command-guard')
    if (logger && typeof logger.warn === 'function') {
      const warn = logger.warn.bind(logger)
      return (message: string) => warn(message)
    }
  } catch {
    // No logger service in this composition; stay quiet.
  }
  return undefined
}

function summarize(toolName: string, match: GuardMatch): string {
  return `${toolName} call (rule ${match.rule.id}, ${match.rule.severity}): ${match.sample}`
}

function denyReason(toolName: string, match: GuardMatch): string {
  return `Blocked by command-guard rule '${match.rule.id}': ${match.rule.description}. The ${toolName} call was not run.`
}

function askReason(toolName: string, match: GuardMatch): string {
  return `command-guard needs approval for this ${toolName} call. Rule '${match.rule.id}': ${match.rule.description}.`
}
