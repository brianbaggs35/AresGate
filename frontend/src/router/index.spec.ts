import { createMemoryHistory } from 'vue-router'

import { buildRouter, pageTitle, routes } from '@/router'

async function visit(path: string) {
  const router = buildRouter(createMemoryHistory())
  await router.push(path)
  return router.currentRoute.value
}

describe('router', () => {
  it('shows the dashboard at the root and titles the page', async () => {
    expect((await visit('/')).name).toBe('home')
    expect(document.title).toBe('Dashboard · AresGate')
  })

  it('shows the not-found page for any other address', async () => {
    expect((await visit('/no/such/page')).name).toBe('not-found')
    expect(document.title).toBe('Page not found · AresGate')
  })

  it('falls back to the bare name for a route without a title', async () => {
    const router = buildRouter(createMemoryHistory())
    router.addRoute({ path: '/untitled', component: { render: () => null } })
    await router.push('/untitled')
    expect(document.title).toBe('AresGate')
  })

  it("gives a page's title, if it has one", async () => {
    expect(pageTitle(await visit('/'))).toBe('Dashboard')
    expect(pageTitle({ meta: {} })).toBeUndefined()
  })

  it('shows the integrations, and each one’s page, under one title', async () => {
    const list = await visit('/integrations')
    expect(list.name).toBe('integrations')
    expect(pageTitle(list)).toBe('Integrations')
    const one = await visit('/integrations/opnsense')
    expect(one.name).toBe('integration')
    expect(one.params.key).toBe('opnsense')
    expect(document.title).toBe('Integrations · AresGate')
  })

  it('shows the incidents, and each one’s page, under one title', async () => {
    const list = await visit('/incidents')
    expect(list.name).toBe('incidents')
    expect(pageTitle(list)).toBe('Incidents')
    const one = await visit('/incidents/12')
    expect(one.name).toBe('incident')
    expect(one.params.id).toBe('12')
    expect(document.title).toBe('Incidents · AresGate')
  })

  it('shows the threats, the kinds of incident and each kind’s page, under one title', async () => {
    const list = await visit('/threats')
    expect(list.name).toBe('threats')
    expect((await visit('/threats/kinds')).name).toBe('kinds')
    expect((await visit('/threats/scanners')).name).toBe('scanners')
    const chain = await visit('/threats/chains/4')
    expect(chain.name).toBe('chain')
    expect(chain.params.id).toBe('4')
    expect((await visit('/threats/chains/four')).name).toBe('not-found')
    const one = await visit('/threats/kinds/12')
    expect(one.name).toBe('family')
    expect(one.params.id).toBe('12')
    expect(document.title).toBe('Threats · AresGate')
    expect((await visit('/threats/kinds/twelve')).name).toBe('not-found')
  })

  it('shows the threat detection settings as a page of Settings', async () => {
    expect((await visit('/settings/threat-detection')).name).toBe('settings-threat-detection')
  })

  it('shows what the AI cleared under its own title', async () => {
    const page = await visit('/cleared')
    expect(page.name).toBe('cleared')
    expect(pageTitle(page)).toBe('Cleared by the AI')
  })

  it('shows an address that is not a number as a page that is not there', async () => {
    expect((await visit('/incidents/twelve')).name).toBe('not-found')
  })

  it('lazy-loads every view module', async () => {
    const records = routes.flatMap((route) => [route, ...(route.children ?? [])])
    const loaders = records
      .map((route) => route.component)
      .filter((component): component is () => Promise<unknown> => typeof component === 'function')
    // A route shows a view, goes on to one that does, or only groups others under one address.
    const grouping = (route: (typeof records)[number]) => route.children && !route.component
    expect(loaders).toHaveLength(
      records.filter((route) => !route.redirect && !grouping(route)).length,
    )
    const modules = await Promise.all(loaders.map((load) => load()))
    for (const module of modules) expect(module).toHaveProperty('default')
  })

  it('shows the status page under its own title', async () => {
    const page = await visit('/status')
    expect(page.name).toBe('status')
    expect(pageTitle(page)).toBe('Status')
    expect(document.title).toBe('Status · AresGate')
  })

  it('shows the AI usage page, which is not a page of Settings, under its own title', async () => {
    const page = await visit('/ai-usage')
    expect(page.name).toBe('ai-usage')
    expect(pageTitle(page)).toBe('AI usage')
    expect(document.title).toBe('AI usage · AresGate')
  })

  it('shows the Trust page and each decision under the one title', async () => {
    const list = await visit('/trust')
    expect(list.name).toBe('trust')
    expect(document.title).toBe('Trust · AresGate')

    const decision = await visit('/trust/4')
    expect(decision.name).toBe('trust-decision')
    expect(decision.params).toEqual({ id: '4' })
    expect(document.title).toBe('Trust · AresGate')
  })

  it('does not take a decision that has no number for one', async () => {
    expect((await visit('/trust/new')).name).not.toBe('trust-decision')
  })

  it('sends the old address of the AI usage page, from before it left Settings, to the new one', async () => {
    expect((await visit('/settings/ai-usage')).name).toBe('ai-usage')
  })

  it('keeps what an old AI usage address asked for', async () => {
    const page = await visit('/settings/ai-usage?x=1#top')
    expect(page.name).toBe('ai-usage')
    expect(page.fullPath).toBe('/ai-usage?x=1#top')
  })

  it('shows the settings pages under one title', async () => {
    for (const [path, name] of [
      ['/settings/account', 'settings-account'],
      ['/settings/sign-ins', 'settings-sign-ins'],
      ['/settings/activity', 'settings-activity'],
      ['/settings/verdicts', 'settings-verdicts'],
      ['/settings/ai', 'settings-ai'],
      ['/settings/data', 'settings-data'],
      ['/settings/retention', 'settings-retention'],
    ] as const) {
      const page = await visit(path)
      expect(page.name).toBe(name)
      expect(pageTitle(page)).toBe('Settings')
    }
    expect(document.title).toBe('Settings · AresGate')
  })

  it('opens the account settings from the settings address, and from the old security one', async () => {
    expect((await visit('/settings')).name).toBe('settings-account')
    expect((await visit('/security')).name).toBe('settings-account')
  })
})
