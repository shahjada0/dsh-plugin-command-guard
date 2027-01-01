import type { GuardRule, RuleAction, RuleSeverity } from './types.js'

/** Higher wins when two rules match the same command. block beats ask; within an
 * action, a more severe rule wins. */
export const SEVERITY_RANK: Readonly<Record<RuleSeverity, number>> = {
  critical: 3,
  high: 2,
  medium: 1,
}

export function actionRank(action: RuleAction): number {
  return action === 'block' ? 1 : 0
}

/** Does the command both recursively and forcibly delete, and aim at a root or
 * home path? Written as a function because `rm` flags combine many ways
 * (-rf, -fr, -r -f, --recursive --force). */
function removesRootForcefully(command: string): boolean {
  const invocation = /\brm\b([^\n;|&]*)/gi
  let found: RegExpExecArray | null
  while ((found = invocation.exec(command)) !== null) {
    const rest = found[1] ?? ''
    const recursive = /(?:^|\s)-[a-z]*r/i.test(rest) || /--recursive\b/i.test(rest)
    const force = /(?:^|\s)-[a-z]*f/i.test(rest) || /--force\b/i.test(rest)
    if (!recursive || !force) continue
    if (/--no-preserve-root\b/i.test(rest)) return true
    if (/(?:^|\s)(?:\/|\/\*|~\/?|\$HOME\/?|\/(?:etc|usr|var|bin|sbin|boot|lib|lib64|root|sys|proc|dev)(?:\/\S*)?)(?:\s|$|\*)/i.test(rest)) {
      return true
    }
  }
  return false
}

const NETWORK_SENDERS = /\b(?:curl|wget|nc|ncat|netcat|scp|sftp|ftp|rsync|telnet)\b/i
const SECRET_PATHS = /(?:id_rsa|id_ed25519|id_ecdsa|\.ssh\/|\.aws\/credentials|\.aws\/config|\.env\b|\.git-credentials|\.npmrc|\.netrc|\.config\/gh\/|\.kube\/config|\.docker\/config|\.gnupg\/|secrets?\.(?:ya?ml|json|txt)|\.pem\b|\.pfx\b)/i

/** Reads a local secret and hands it to something that can send it off the box. */
function exfiltratesSecret(command: string): boolean {
  if (!SECRET_PATHS.test(command)) return false
  if (NETWORK_SENDERS.test(command)) return true
  return false
}

/** git push that rewrites remote history, excluding the safer --force-with-lease. */
function forcePushesGit(command: string): boolean {
  if (!/\bgit\s+push\b/i.test(command)) return false
  if (/--force-with-lease\b/i.test(command)) return false
  return /--force\b/i.test(command) || /(?:^|\s)-[a-z]*f(?:\s|$)/i.test(command)
}

/** Download-then-run in one breath: `wget x && chmod +x x && ./x`. */
function downloadsAndExecutes(command: string): boolean {
  if (!/\b(?:curl|wget)\b/i.test(command)) return false
  return /\bchmod\s+\+x\b/i.test(command) || /(?:&&|;|\|)\s*\.\/\S+/.test(command)
}

function re(pattern: RegExp): (command: string) => boolean {
  return (command: string) => pattern.test(command)
}

/** The built-in danger rules. Ordered most to least severe for readability;
 * the classifier re-ranks so order here is not load-bearing. */
export const DEFAULT_RULES: readonly GuardRule[] = [
  {
    id: 'rm-rf-root',
    description: 'Recursive, forced delete of a filesystem root or home directory',
    action: 'block',
    severity: 'critical',
    test: removesRootForcefully,
  },
  {
    id: 'fork-bomb',
    description: 'Classic shell fork bomb that exhausts process slots',
    action: 'block',
    severity: 'critical',
    test: re(/:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&?\s*\}\s*;\s*:/),
  },
  {
    id: 'disk-overwrite',
    description: 'Writes raw bytes directly to a block device',
    action: 'block',
    severity: 'critical',
    test: re(/\bdd\b[^\n]*\bof=\/dev\/(?:sd|nvme|vd|hd|disk|mmcblk)/i),
  },
  {
    id: 'redirect-to-disk',
    description: 'Redirects output straight onto a block device',
    action: 'block',
    severity: 'critical',
    test: re(/>\s*\/dev\/(?:sd|nvme|vd|hd|mmcblk)\w*/i),
  },
  {
    id: 'mkfs-device',
    description: 'Reformats a device, destroying its filesystem',
    action: 'block',
    severity: 'critical',
    test: re(/\bmkfs(?:\.[a-z0-9]+)?\b[^\n]*\/dev\//i),
  },
  {
    id: 'win-format-drive',
    description: 'Formats a Windows drive letter',
    action: 'block',
    severity: 'critical',
    test: re(/\bformat\s+[a-z]:\s*(?:\/|$)/i),
  },
  {
    id: 'win-del-system',
    description: 'Recursive, quiet delete of a Windows drive root',
    action: 'block',
    severity: 'critical',
    test: re(/\b(?:del|rd|rmdir)\b[^\n]*\/[sq][^\n]*\b[a-z]:\\/i),
  },
  {
    id: 'win-remove-item-root',
    description: 'PowerShell recursive force-delete of a drive root or system path',
    action: 'block',
    severity: 'high',
    test: (command: string) =>
      /Remove-Item\b/i.test(command) &&
      /-Recurse\b/i.test(command) &&
      /-Force\b/i.test(command) &&
      /(?:[a-z]:\\\s*\*?|\$env:SystemRoot|C:\\Windows|C:\\Users\s*\\?\s*\*?|\\\\)/i.test(command),
  },
  {
    id: 'curl-pipe-shell',
    description: 'Pipes a downloaded script straight into a shell or interpreter',
    action: 'ask',
    severity: 'high',
    test: re(/(?:curl|wget|fetch)\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ksh|dash|python3?|perl|ruby|node|pwsh|powershell)\b/i),
  },
  {
    id: 'powershell-download-exec',
    description: 'Downloads and executes code in one PowerShell expression',
    action: 'ask',
    severity: 'high',
    test: (command: string) =>
      (/(?:Invoke-Expression|\biex\b)/i.test(command) &&
        /(?:Invoke-WebRequest|\biwr\b|Net\.WebClient|DownloadString|DownloadData)/i.test(command)) ||
      /(?:Invoke-WebRequest|\biwr\b|curl|wget)\b[^\n]*\|\s*(?:iex|Invoke-Expression)\b/i.test(command),
  },
  {
    id: 'download-then-execute',
    description: 'Fetches a file and runs it in the same command',
    action: 'ask',
    severity: 'high',
    test: downloadsAndExecutes,
  },
  {
    id: 'secret-exfiltration',
    description: 'Reads a credential or key and could send it off the machine',
    action: 'ask',
    severity: 'high',
    test: exfiltratesSecret,
  },
  {
    id: 'chmod-777',
    description: 'Grants world-writable permissions',
    action: 'ask',
    severity: 'high',
    test: re(/\bchmod\b[^\n]*\b0?777\b/i),
  },
  {
    id: 'disable-security',
    description: 'Turns off a firewall or mandatory access control',
    action: 'ask',
    severity: 'high',
    test: re(/\b(?:ufw\s+disable|iptables\s+-F|systemctl\s+(?:stop|disable)\s+firewalld|setenforce\s+0|netsh\s+advfirewall\s+set\s+\w+\s+state\s+off)\b/i),
  },
  {
    id: 'privilege-escalation',
    description: 'Runs a command as root via sudo',
    action: 'ask',
    severity: 'medium',
    test: re(/(?:^|\s|;|&&|\|\|?|\()\s*sudo\s+(?!-v\b|--version\b)/i),
  },
  {
    id: 'shutdown-reboot',
    description: 'Shuts down or reboots the machine',
    action: 'ask',
    severity: 'medium',
    test: re(/\b(?:shutdown|reboot|halt|poweroff)\b|\binit\s+[06]\b|\bStop-Computer\b|\bRestart-Computer\b/i),
  },
  {
    id: 'history-wipe',
    description: 'Clears shell history, a common anti-forensics step',
    action: 'ask',
    severity: 'medium',
    test: re(/\bhistory\s+-c\b|\brm\b[^\n]*\.bash_history\b|\bunset\s+HISTFILE\b|\bClear-History\b/i),
  },
  {
    id: 'git-force-push',
    description: 'Force-pushes and can overwrite remote history',
    action: 'ask',
    severity: 'medium',
    test: forcePushesGit,
  },
]

/** A user-supplied extra rule, before compilation. */
export interface RawExtraRule {
  readonly id: string
  readonly description: string
  readonly pattern: string
  readonly flags: string
  readonly action: RuleAction
  readonly severity: RuleSeverity
}

/** Compile one config-declared extra rule into a GuardRule. Throws on a bad regex
 * so a typo fails the plugin load loudly rather than silently never matching. */
export function compileExtraRule(raw: RawExtraRule): GuardRule {
  const pattern = new RegExp(raw.pattern, raw.flags)
  return {
    id: raw.id,
    description: raw.description,
    action: raw.action,
    severity: raw.severity,
    test: (command: string) => pattern.test(command),
  }
}

/** Build the active ruleset: defaults minus disabled ids, plus compiled extras.
 * Extra rules with a built-in id replace that built-in. */
export function buildRuleset(options: {
  readonly disableRuleIds: readonly string[]
  readonly extraRules: readonly RawExtraRule[]
}): readonly GuardRule[] {
  const disabled = new Set(options.disableRuleIds)
  const extras = options.extraRules.map(compileExtraRule)
  const overridden = new Set(extras.map((rule) => rule.id))
  const kept = DEFAULT_RULES.filter((rule) => !disabled.has(rule.id) && !overridden.has(rule.id))
  return [...kept, ...extras.filter((rule) => !disabled.has(rule.id))]
}
