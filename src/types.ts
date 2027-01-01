/** Shared vocabulary for the command guard. */

/** What the guard does when a rule fires. */
export type RuleAction = 'block' | 'ask'

/** Rough danger tier, used only for ordering and messages. */
export type RuleSeverity = 'critical' | 'high' | 'medium'

/** One danger pattern the guard looks for in a command string. */
export interface GuardRule {
  readonly id: string
  readonly description: string
  readonly action: RuleAction
  readonly severity: RuleSeverity
  /** True when this rule considers the command dangerous. */
  readonly test: (command: string) => boolean
}

/** The rule that fired for a tool call, plus the offending command text. */
export interface GuardMatch {
  readonly action: RuleAction
  readonly rule: GuardRule
  /** The command string that matched, trimmed for display. */
  readonly sample: string
}

/** Everything the classifier needs about one pending tool call. */
export interface ClassifyInput {
  readonly toolName: string
  readonly args: unknown
}

/** Tunables the classifier reads. Built once from the plugin config. */
export interface ClassifyOptions {
  readonly rules: readonly GuardRule[]
  readonly commandToolNames: ReadonlySet<string>
  readonly commandToolPattern: RegExp | undefined
  readonly scanAllTools: boolean
  readonly commandArgKeys: readonly string[]
}
