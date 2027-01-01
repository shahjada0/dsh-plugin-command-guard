import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Context, Service } from '@deepseek-ai/cordis'

import * as guard from '../src/index.js'

/** Minimal stand-in for the harness tools service, so the guard (which injects
 * 'tools') reaches its ACTIVE state and registers its listener. */
class ToolsStub extends Service {
  constructor(ctx: Context) {
    super(ctx, 'tools')
  }
}

interface Decision {
  kind: string
  reason?: string
  info?: { code?: string; ruleId?: string }
}

async function settle(): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, 60))
}

async function preExecute(ctx: Context, toolName: string, args: unknown): Promise<Decision> {
  const terminal = async (): Promise<Decision> => ({ kind: 'allow' })
  return (await (ctx as unknown as {
    waterfall: (name: string, exec: unknown, next: () => Promise<Decision>) => Promise<Decision>
  }).waterfall('tools/pre-execute', { name: toolName, arguments: args }, terminal))
}

async function withGuard(
  config: Record<string, unknown>,
  body: (ctx: Context) => Promise<void>,
): Promise<void> {
  const ctx = new Context()
  ctx.plugin(ToolsStub)
  ctx.plugin(guard as unknown as Parameters<Context['plugin']>[0], config)
  await settle()
  try {
    await body(ctx)
  } finally {
    await (ctx as unknown as { stop?: () => Promise<void> }).stop?.()
  }
}

test('enforce mode denies a blocked command', async () => {
  await withGuard({ mode: 'enforce' }, async (ctx) => {
    const decision = await preExecute(ctx, 'bash', { command: 'rm -rf /' })
    assert.equal(decision.kind, 'deny')
    assert.equal(decision.info?.code, 'COMMAND_GUARD_BLOCKED')
    assert.equal(decision.info?.ruleId, 'rm-rf-root')
  })
})

test('enforce mode allows a safe command through to the next stage', async () => {
  await withGuard({ mode: 'enforce' }, async (ctx) => {
    const decision = await preExecute(ctx, 'bash', { command: 'ls -la' })
    assert.equal(decision.kind, 'allow')
  })
})

test('an ask rule escalates to approval by default', async () => {
  await withGuard({ mode: 'enforce' }, async (ctx) => {
    const decision = await preExecute(ctx, 'bash', { command: 'sudo apt-get update' })
    assert.equal(decision.kind, 'ask')
  })
})

test('onAsk: deny turns ask rules into hard denials', async () => {
  await withGuard({ mode: 'enforce', onAsk: 'deny' }, async (ctx) => {
    const decision = await preExecute(ctx, 'bash', { command: 'sudo apt-get update' })
    assert.equal(decision.kind, 'deny')
  })
})

test('onAsk: allow lets ask rules through', async () => {
  await withGuard({ mode: 'enforce', onAsk: 'allow' }, async (ctx) => {
    const decision = await preExecute(ctx, 'bash', { command: 'sudo apt-get update' })
    assert.equal(decision.kind, 'allow')
  })
})

test('dry-run never blocks, even a critical command', async () => {
  await withGuard({ mode: 'dry-run' }, async (ctx) => {
    const decision = await preExecute(ctx, 'bash', { command: 'rm -rf /' })
    assert.equal(decision.kind, 'allow')
  })
})

test('non-command tools pass through untouched', async () => {
  await withGuard({ mode: 'enforce' }, async (ctx) => {
    const decision = await preExecute(ctx, 'web_search', { query: 'rm -rf /' })
    assert.equal(decision.kind, 'allow')
  })
})
