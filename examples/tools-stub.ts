import { Service, type Context } from '@deepseek-ai/cordis'
class Tools extends Service {
  constructor(ctx: Context) { super(ctx, 'tools') }
}
export const name = 'tools-stub'
export function apply(ctx: Context) { ctx.plugin(Tools) }
