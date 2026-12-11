import type { Register } from 'claude-code'

// Only inside Goose (Goose launches Claude Code through ACP): in the terminal
// the usage-bar status line already shows the same numbers.
export const register: Register = on => {
  let inGoose: boolean | null = null
  let before: number | null = null
  let lastCost: number | null = null
  let tok: number | null = null

  const short = (n: number) =>
    n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1000 ? `${Math.round(n / 1000)}k` : `${n}`
  const bar = (p: number) => {
    const f = Math.max(0, Math.min(10, Math.round(p / 10)))
    return '█'.repeat(f) + '░'.repeat(10 - f)
  }

  on('turn.complete', async ($, e, next) => {
    if (!e.agentId && e.usage) {
      const u = e.usage
      tok = u.input_tokens + u.cache_read_input_tokens + u.cache_creation_input_tokens + u.output_tokens
    }
    return next(e)
  })

  on('session.measure', async ($, e, next) => {
    const w = e.rateLimits.find(r => r.kind === 'five_hour')
    if (w) await $.store.set('five_hour', { percentUsed: w.percentUsed, resetsAt: w.resetsAt ?? null })
    return next(e)
  })

  on('prompt.submit', async ($, e, next) => {
    if (e.isMeta || e.command) return next(e)
    if (inGoose === null) inGoose = (await $.env.get('GOOSE_SERVER__SECRET_KEY')) !== undefined
    if (!inGoose) return next(e)
    const u = await $.session.usage()
    let w: { percentUsed: number; resetsAt?: string } | undefined =
      u.rateLimits.find(r => r.kind === 'five_hour')
    if (w) {
      await $.store.set('five_hour', { percentUsed: w.percentUsed, resetsAt: w.resetsAt ?? null })
    } else {
      // no reading yet in this session: last known value, 0% once that window has reset
      const saved = (await $.store.get('five_hour')) as { percentUsed: number; resetsAt: string | null } | undefined
      if (saved) {
        const reset = saved.resetsAt !== null && Date.parse(saved.resetsAt) <= Date.now()
        w = { percentUsed: reset ? 0 : saved.percentUsed }
      }
    }
    const total = u.cost?.usd ?? 0
    if (before !== null) lastCost = Math.max(0, total - before)
    before = total
    const p = w ? `${Math.round(w.percentUsed)}% ${bar(w.percentUsed)}` : '—'
    const c = lastCost === null ? '—' : `$${lastCost.toFixed(3)}`
    const k = tok === null ? '—' : `${short(tok)} ток`
    const line = `5ч ${p}  · ${c} · ${k}`
    const note =
      'Usage line for the Goose UI. End your final answer with this exact line, ' +
      'alone on the last line, wrapped in backticks, without comment:\n' + line
    return next({ ...e, context: [...(e.context ?? []), note] })
  })
}
