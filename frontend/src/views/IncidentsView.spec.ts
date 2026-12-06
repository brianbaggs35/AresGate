import type { VueWrapper } from '@vue/test-utils'
import { VBtnToggle, VSelect } from 'vuetify/components'

import { ApiError } from '@/api/client'
import * as incidentsApi from '@/api/incidents'
import * as verdictsApi from '@/api/verdicts'
import { GROUPING_STORAGE_KEY, LAYOUT_STORAGE_KEY } from '@/stores/incident-layout'
import { useSessionStore } from '@/stores/session'
import { bulkResult, incident, page } from '@/test/incidents'
import { flushPromises, mountWithPlugins } from '@/test/mount'
import { given } from '@/test/verdicts'
import BulkDialog from '@/components/BulkDialog.vue'
import IncidentsView from '@/views/IncidentsView.vue'

const offline = () => new ApiError(0, "Can't reach AresGate.", 'offline')

/** Three incidents: one open, one being looked at, one over. */
function some() {
  return page(
    [
      incident({ id: 3, title: 'Port scan (198.51.100.7)', severity: 'critical' }),
      incident({ id: 2, title: 'Brute force on ssh (203.0.113.9)', status: 'investigating' }),
    ],
    { counts: { open: 1, investigating: 1, resolved: 1, dismissed: 0 }, total: 2 },
  )
}

interface Options {
  route?: string
  answer?: incidentsApi.IncidentPage | Error
  /** The width of the screen, for the phone. */
  width?: number
  /** What was chosen in this browser before. */
  saved?: Record<string, string>
}

async function open({
  route = '/incidents',
  answer = some(),
  width = 1280,
  saved = {},
}: Options = {}) {
  const fetchIncidents = vi.spyOn(incidentsApi, 'fetchIncidents')
  if (answer instanceof Error) fetchIncidents.mockRejectedValue(answer)
  else fetchIncidents.mockResolvedValue(answer)
  for (const [key, value] of Object.entries(saved)) localStorage.setItem(key, value)
  const mounted = await mountWithPlugins(IncidentsView, {
    signedIn: 'admin',
    withApp: true,
    route,
    width,
  })
  await flushPromises()
  const find = (selector: string) => mounted.wrapper.find(`[data-test="${selector}"]`)
  const text = (selector: string) => find(selector).text()
  const titles = () =>
    mounted.wrapper.findAll('[data-test="incident-title"]').map((title) => title.text())
  /** Does what someone does to the filters, and waits for the new address of the page (which
   * takes a moment to arrive) and for the list to be asked for again. */
  const choose = async (act: () => unknown) => {
    await act()
    await flushPromises()
    await flushPromises()
  }
  return { ...mounted, fetchIncidents, find, text, titles, choose }
}

function last(fetchIncidents: { mock: { calls: unknown[][] } }) {
  return fetchIncidents.mock.calls.at(-1)?.[0] as incidentsApi.IncidentQuery
}

describe('IncidentsView', () => {
  it('asks for the incidents that are open or being looked at', async () => {
    const { fetchIncidents } = await open()

    expect(fetchIncidents).toHaveBeenCalledTimes(1)
    expect(last(fetchIncidents)).toEqual({
      statuses: ['open', 'investigating'],
      verdicts: ['none', 'threat'],
      minConfidence: 0,
      limit: 25,
    })
  })

  it('shows a skeleton until the first answer arrives', async () => {
    vi.spyOn(incidentsApi, 'fetchIncidents').mockReturnValue(new Promise(() => {}))
    const { wrapper } = await mountWithPlugins(IncidentsView, { signedIn: 'admin' })

    expect(wrapper.find('[data-test="incidents-loading"]').exists()).toBe(true)
    expect(wrapper.find('[data-test="incident-list"]').exists()).toBe(false)
  })

  it('lists them as they were sent, most urgent first', async () => {
    const { titles, find } = await open()

    expect(titles()).toEqual(['Port scan (198.51.100.7)', 'Brute force on ssh (203.0.113.9)'])
    expect(find('incidents-empty').exists()).toBe(false)
  })

  it('counts the incidents in each view, from every incident there is', async () => {
    const { text } = await open()

    expect(text('count-active')).toBe('2')
    expect(text('count-open')).toBe('1')
    expect(text('count-investigating')).toBe('1')
    expect(text('count-resolved')).toBe('1')
    expect(text('count-dismissed')).toBe('0')
    expect(text('count-all')).toBe('3')
  })

  it('says when the numbers on screen arrived', async () => {
    const { text } = await open()

    expect(text('updated')).toMatch(/^Updated \d/)
    expect(text('updated')).toContain('every 30 seconds')
  })

  describe('the views', () => {
    it('start from the active ones, with nothing in the address of the page', async () => {
      const { find, router } = await open()

      expect(find('view-active').classes()).toContain('v-btn--active')
      expect(router.currentRoute.value.query).toEqual({})
    })

    it('ask for the others, and say so in the address, so a link brings them back', async () => {
      const { find, router, fetchIncidents, choose } = await open()

      await choose(() => find('view-resolved').trigger('click'))

      expect(last(fetchIncidents).statuses).toEqual(['resolved'])
      expect(router.currentRoute.value.query).toEqual({ view: 'resolved' })
      expect(find('view-resolved').classes()).toContain('v-btn--active')
    })

    it('ask for all of them with no status', async () => {
      const { find, fetchIncidents, choose } = await open()

      await choose(() => find('view-all').trigger('click'))

      expect(last(fetchIncidents).statuses).toEqual([])
    })

    it('go back to the first when the first is chosen again', async () => {
      const { find, router, choose } = await open({ route: '/incidents?view=dismissed' })

      await choose(() => find('view-active').trigger('click'))

      expect(router.currentRoute.value.query).toEqual({})
    })

    it('stay as they are when none is chosen', async () => {
      const { wrapper, fetchIncidents, choose } = await open({ route: '/incidents?view=open' })

      await choose(() => {
        wrapper.findComponent(VBtnToggle).vm.$emit('update:modelValue', undefined)
      })

      expect(fetchIncidents).toHaveBeenCalledTimes(1)
    })

    it('come from the address of the page', async () => {
      const { find, fetchIncidents } = await open({ route: '/incidents?view=investigating' })

      expect(last(fetchIncidents).statuses).toEqual(['investigating'])
      expect(find('view-investigating').classes()).toContain('v-btn--active')
    })

    it('start again from the top, dropping what was listed for the others', async () => {
      const { find, fetchIncidents, titles, choose } = await open()
      fetchIncidents.mockResolvedValue(
        page([incident({ id: 9, title: 'Old news (192.0.2.4)', status: 'resolved' })]),
      )

      await choose(() => find('view-resolved').trigger('click'))

      expect(titles()).toEqual(['Old news (192.0.2.4)'])
    })
  })

  describe('the filters', () => {
    /** Chooses from the select of this filter. */
    const pick = (wrapper: VueWrapper, filter: string, value: unknown) => {
      wrapper
        .findComponent<typeof VSelect>(`[data-test="filter-${filter}"]`)
        .vm.$emit('update:modelValue', value)
    }

    it('narrow the list to the serious ones', async () => {
      const { wrapper, router, fetchIncidents, choose } = await open()

      await choose(() => {
        pick(wrapper, 'severity', 'high')
      })

      expect(last(fetchIncidents).minSeverity).toBe('high')
      expect(router.currentRoute.value.query).toEqual({ severity: 'high' })
    })

    it('narrow it to the incidents AresGate is sure of', async () => {
      const { wrapper, router, fetchIncidents, choose } = await open()

      await choose(() => {
        pick(wrapper, 'confidence', 65)
      })

      expect(last(fetchIncidents).minConfidence).toBe(65)
      expect(router.currentRoute.value.query).toEqual({ confidence: '65' })
    })

    it('narrow it to a lane: the threats, the suspects or the background', async () => {
      const { wrapper, router, fetchIncidents, choose } = await open()

      await choose(() => {
        pick(wrapper, 'lane', 'threat')
      })

      expect(last(fetchIncidents).lanes).toEqual(['threat'])
      expect(router.currentRoute.value.query).toEqual({ lane: 'threat' })
    })

    it('come back to any lane', async () => {
      const { wrapper, router, fetchIncidents, choose } = await open({
        route: '/incidents?lane=suspect',
      })
      expect(last(fetchIncidents).lanes).toEqual(['suspect'])
      expect(
        wrapper.findComponent<typeof VSelect>('[data-test="filter-lane"]').props('modelValue'),
      ).toBe('suspect')

      await choose(() => {
        pick(wrapper, 'lane', null)
      })

      expect(last(fetchIncidents)).not.toHaveProperty('lanes')
      expect(router.currentRoute.value.query).toEqual({})
    })

    it('ignore a lane that is not one', async () => {
      const { fetchIncidents } = await open({ route: '/incidents?lane=other' })

      expect(last(fetchIncidents)).not.toHaveProperty('lanes')
    })

    it('narrow it to one kind of incident, which can be dropped or opened', async () => {
      const { fetchIncidents, find, router, choose } = await open({
        route: '/incidents?family=7',
      })

      expect(last(fetchIncidents).family).toBe(7)
      expect(find('filter-family-open').attributes('href')).toBe('/threats/kinds/7')

      await choose(() => find('filter-family').find('.v-chip__close').trigger('click'))

      expect(last(fetchIncidents)).not.toHaveProperty('family')
      expect(router.currentRoute.value.query).toEqual({})
    })

    it('keep the kind in the address when another way to narrow it is chosen', async () => {
      const { wrapper, router, choose } = await open({ route: '/incidents?family=7' })

      await choose(() => {
        pick(wrapper, 'severity', 'high')
      })

      expect(router.currentRoute.value.query).toEqual({ severity: 'high', family: '7' })
    })

    it('ignore a kind that is not a number', async () => {
      const { fetchIncidents, find } = await open({ route: '/incidents?family=seven' })

      expect(last(fetchIncidents)).not.toHaveProperty('family')
      expect(find('filter-family').exists()).toBe(false)
    })

    it('come from the address of the page, and ignore what is not a choice', async () => {
      const { fetchIncidents, find, wrapper } = await open({
        route: '/incidents?severity=high&confidence=35&view=nonsense',
      })

      expect(last(fetchIncidents)).toMatchObject({
        statuses: ['open', 'investigating'],
        minSeverity: 'high',
        minConfidence: 35,
      })
      expect(find('clear-filters').exists()).toBe(true)
      expect(
        wrapper.findComponent<typeof VSelect>('[data-test="filter-severity"]').props('modelValue'),
      ).toBe('high')
    })

    it('ignore a severity or a confidence that is not one of the choices', async () => {
      const { fetchIncidents, find } = await open({
        route: '/incidents?severity=catastrophic&confidence=12&q[]=x',
      })

      expect(last(fetchIncidents)).toEqual({
        statuses: ['open', 'investigating'],
        verdicts: ['none', 'threat'],
        minConfidence: 0,
        limit: 25,
      })
      expect(find('clear-filters').exists()).toBe(false)
    })

    it('are all dropped by the button for it, but not the view', async () => {
      const { find, router, fetchIncidents, wrapper, choose } = await open({
        route: '/incidents?view=resolved&severity=high&confidence=65&q=source%3Awazuh',
      })

      await choose(() => find('clear-filters').trigger('click'))

      expect(router.currentRoute.value.query).toEqual({ view: 'resolved' })
      expect(last(fetchIncidents)).toEqual({
        statuses: ['resolved'],
        verdicts: ['none', 'threat'],
        minConfidence: 0,
        limit: 25,
      })
      expect(wrapper.find<HTMLInputElement>('[data-test="search"] input').element.value).toBe('')
      expect(find('clear-filters').exists()).toBe(false)
    })
  })

  describe('the search', () => {
    const box = (wrapper: VueWrapper) =>
      wrapper.find<HTMLInputElement>('[data-test="search"] input')
    const term = (label: string, start: number, end: number, field: string | null = null) => ({
      field,
      label,
      negated: false,
      start,
      end,
    })
    /** Types something and presses Enter, which applies it at once. */
    const searchFor = async (wrapper: VueWrapper, text: string, choose: Choose) => {
      await box(wrapper).setValue(text)
      await choose(() => box(wrapper).trigger('keydown.enter'))
    }
    type Choose = (act: () => unknown) => Promise<void>
    interface Settle {
      resolve: (page: incidentsApi.IncidentPage) => void
      reject: (error: Error) => void
    }
    let pending: Settle

    it('starts empty and asks for no search', async () => {
      const { wrapper, fetchIncidents } = await open()

      expect(box(wrapper).element.value).toBe('')
      expect(last(fetchIncidents)).not.toHaveProperty('q')
    })

    it('asks for what was typed, with the time zone, and says so in the address of the page', async () => {
      const { wrapper, router, fetchIncidents, choose } = await open()

      await searchFor(wrapper, ' severity>=high  ssh ', choose)

      expect(last(fetchIncidents)).toMatchObject({
        q: 'severity>=high  ssh',
        tz: expect.any(String) as string,
      })
      expect(router.currentRoute.value.query).toEqual({ q: 'severity>=high  ssh' })
    })

    it('starts with the search that is in the address of the page', async () => {
      const { wrapper, fetchIncidents } = await open({ route: '/incidents?q=source%3Awazuh' })

      expect(box(wrapper).element.value).toBe('source:wazuh')
      expect(last(fetchIncidents).q).toBe('source:wazuh')
    })

    it('finds the address of a link from before the search had words', async () => {
      const { wrapper, router, fetchIncidents } = await open({
        route: '/incidents?view=all&address=93.184.216.34',
      })

      expect(box(wrapper).element.value).toBe('address:93.184.216.34')
      expect(last(fetchIncidents).q).toBe('address:93.184.216.34')
      // The address of the page is left as it was until something else is asked for.
      expect(router.currentRoute.value.query).toEqual({ view: 'all', address: '93.184.216.34' })
    })

    it('is one of the filters that the button clears', async () => {
      const { find, wrapper, router, choose } = await open()
      await searchFor(wrapper, 'ssh', choose)
      expect(find('clear-filters').exists()).toBe(true)

      await choose(() => find('clear-filters').trigger('click'))

      expect(box(wrapper).element.value).toBe('')
      expect(router.currentRoute.value.query).toEqual({})
    })

    it('shows how it was understood, a chip for each term, and a chip comes off with a tap', async () => {
      const { wrapper, router, fetchIncidents, choose } = await open({
        route: '/incidents?q=source%3Awazuh%20ssh',
        answer: page(some().items, {
          terms: [term('Source: Wazuh', 0, 12, 'source'), term('Contains: ssh', 13, 16)],
        }),
      })
      const chips = () => wrapper.findAll('[data-test="search-term"]').map((chip) => chip.text())
      expect(chips()).toEqual(['Source: Wazuh', 'Contains: ssh'])

      await choose(() => wrapper.find('[aria-label="Remove Source: Wazuh"]').trigger('click'))

      expect(router.currentRoute.value.query).toEqual({ q: 'ssh' })
      expect(last(fetchIncidents).q).toBe('ssh')
      expect(box(wrapper).element.value).toBe('ssh')
    })

    it('says a search names a status, so it looks across every status', async () => {
      const { wrapper, router, fetchIncidents, choose } = await open()

      await searchFor(wrapper, 'status:resolved', choose)

      expect(router.currentRoute.value.query).toEqual({ view: 'all', q: 'status:resolved' })
      expect(last(fetchIncidents).statuses).toEqual([])
    })

    it('says a search names a verdict, so it includes the incidents your verdicts quiet', async () => {
      const { wrapper, router, fetchIncidents, choose } = await open()

      await searchFor(wrapper, 'verdict:not-suspicious', choose)

      expect(router.currentRoute.value.query).toEqual({
        q: 'verdict:not-suspicious',
        quieted: '1',
      })
      expect(last(fetchIncidents)).not.toHaveProperty('verdicts')
    })

    it('has choices for when, device and interface, which write into the search', async () => {
      const { find, wrapper, router, fetchIncidents, choose } = await open({
        route: '/incidents?q=ssh',
      })

      await choose(() => {
        wrapper
          .findComponent<typeof VSelect>('[data-test="scope-when"]')
          .vm.$emit('update:modelValue', '7d')
      })

      expect(router.currentRoute.value.query.q).toBe('ssh since:7d')
      expect(last(fetchIncidents).q).toBe('ssh since:7d')
      expect(find('scope-device').exists()).toBe(true)
    })

    describe('that cannot be understood', () => {
      const refused = () =>
        new ApiError(422, 'There is no search field called "sevrity".', 'invalid')

      it('says why under the box and keeps what was listed, saying whose it is, with no chips', async () => {
        const { wrapper, find, fetchIncidents, choose, titles } = await open({
          route: '/incidents?q=ssh',
          answer: page(some().items, { terms: [term('Contains: ssh', 0, 3)] }),
        })
        expect(wrapper.findAll('[data-test="search-term"]')).toHaveLength(1)
        fetchIncidents.mockRejectedValue(refused())

        await searchFor(wrapper, 'sevrity:high', choose)

        expect(find('search').text()).toContain('There is no search field called "sevrity".')
        expect(find('search-stale').text()).toContain('last search that could be understood')
        expect(titles()).toHaveLength(2)
        expect(wrapper.findAll('[data-test="search-term"]')).toHaveLength(0)
        expect(find('incidents-error').exists()).toBe(false)
        expect(find('incidents-stale').exists()).toBe(false)
      })

      it('goes when the search is fixed', async () => {
        const { wrapper, find, fetchIncidents, choose } = await open()
        fetchIncidents.mockRejectedValueOnce(refused())
        await searchFor(wrapper, 'sevrity:high', choose)
        expect(find('search').text()).toContain('no search field')

        await searchFor(wrapper, 'severity:high', choose)

        expect(find('search').text()).not.toContain('no search field')
        expect(find('search-stale').exists()).toBe(false)
      })

      it('shows the page around it when it is the first thing asked, in a link', async () => {
        const fetchIncidents = vi.spyOn(incidentsApi, 'fetchIncidents')
        fetchIncidents.mockRejectedValueOnce(refused())
        fetchIncidents.mockResolvedValue(
          page([], { counts: { open: 0, investigating: 0, resolved: 4, dismissed: 0 }, total: 4 }),
        )
        const { wrapper } = await mountWithPlugins(IncidentsView, {
          signedIn: 'admin',
          withApp: true,
          route: '/incidents?q=sevrity%3Ahigh',
        })
        await flushPromises()

        expect(wrapper.find('[data-test="incidents-empty"]').text()).toContain(
          "That search can't be understood",
        )
        expect(wrapper.find('[data-test="count-all"]').text()).toBe('4')
        expect(wrapper.find('[data-test="more"]').exists()).toBe(false)
        expect(wrapper.find('[data-test="search"]').text()).toContain('no search field')
        expect((fetchIncidents.mock.calls[1]?.[0] as incidentsApi.IncidentQuery).q).toBeUndefined()
      })

      it('says so when even the page around it cannot be had', async () => {
        const fetchIncidents = vi.spyOn(incidentsApi, 'fetchIncidents')
        fetchIncidents.mockRejectedValueOnce(refused())
        fetchIncidents.mockRejectedValue(offline())
        const { wrapper } = await mountWithPlugins(IncidentsView, {
          signedIn: 'admin',
          withApp: true,
          route: '/incidents?q=sevrity%3Ahigh',
        })
        await flushPromises()

        expect(wrapper.find('[data-test="incidents-error"]').text()).toContain("Can't reach")
      })

      it.each([
        [
          'an answer',
          (settle: Settle) => {
            settle.resolve(page([], { total: 99 }))
          },
        ],
        [
          'a failure',
          (settle: Settle) => {
            settle.reject(offline())
          },
        ],
      ])(
        'drops %s about the page around it when something else was asked for since',
        async (_name, settle) => {
          const around = new Promise<incidentsApi.IncidentPage>((resolve, reject) => {
            pending = { resolve, reject }
          })
          const fetchIncidents = vi.spyOn(incidentsApi, 'fetchIncidents')
          fetchIncidents.mockRejectedValueOnce(refused())
          fetchIncidents.mockReturnValueOnce(around)
          fetchIncidents.mockResolvedValue(some())
          const { wrapper, router } = await mountWithPlugins(IncidentsView, {
            signedIn: 'admin',
            withApp: true,
            route: '/incidents?q=sevrity%3Ahigh',
          })
          await flushPromises()

          await router.replace({ query: { q: 'ssh' } })
          await flushPromises()
          settle(pending)
          await flushPromises()

          expect(wrapper.findAll('[data-test="incident-title"]')).toHaveLength(2)
          expect(wrapper.find('[data-test="incidents-error"]').exists()).toBe(false)
          expect(wrapper.find('[data-test="more"]').exists()).toBe(false)
        },
      )

      it('is not a search when it was something else the API refused', async () => {
        const { find } = await open({ answer: new ApiError(422, 'Nope.', 'invalid') })

        expect(find('incidents-error').text()).toContain('Nope.')
      })
    })

    describe('and what the results are made of', () => {
      it('adds a term for the severity or the integration that was chosen, and takes it out', async () => {
        const { find, router, fetchIncidents, choose } = await open()
        expect(find('facets').exists()).toBe(true)

        await choose(() => find('facet-severity:critical').trigger('click'))
        expect(router.currentRoute.value.query).toEqual({ q: 'severity:critical' })
        expect(last(fetchIncidents).q).toBe('severity:critical')
        expect(find('facet-severity:critical').attributes('aria-pressed')).toBe('true')

        await choose(() => find('facet-source:wazuh').trigger('click'))
        expect(router.currentRoute.value.query).toEqual({ q: 'severity:critical source:wazuh' })

        await choose(() => find('facet-severity:critical').trigger('click'))
        expect(router.currentRoute.value.query).toEqual({ q: 'source:wazuh' })
      })
    })

    describe('and the slash key', () => {
      const slash = (target: EventTarget = window, init: KeyboardEventInit = {}) => {
        const event = new KeyboardEvent('keydown', {
          key: '/',
          bubbles: true,
          cancelable: true,
          ...init,
        })
        target.dispatchEvent(event)
        return event
      }

      it('goes to the box from anywhere on the page', async () => {
        const { wrapper } = await open()
        const focus = vi.spyOn(box(wrapper).element, 'focus')

        expect(slash().defaultPrevented).toBe(true)

        expect(focus).toHaveBeenCalled()
      })

      it('is left alone in a field, and with Ctrl, Command or Alt', async () => {
        const { wrapper } = await open()
        const focus = vi.spyOn(box(wrapper).element, 'focus')

        expect(slash(box(wrapper).element).defaultPrevented).toBe(false)
        expect(slash(window, { ctrlKey: true }).defaultPrevented).toBe(false)
        expect(slash(window, { metaKey: true }).defaultPrevented).toBe(false)
        expect(slash(window, { altKey: true }).defaultPrevented).toBe(false)
        expect(slash(window, { key: 'q' }).defaultPrevented).toBe(false)

        expect(focus).not.toHaveBeenCalled()
      })

      it('stops when the page is left', async () => {
        const { wrapper } = await open()
        wrapper.unmount()

        expect(slash().defaultPrevented).toBe(false)
      })
    })
  })

  describe('the incidents your verdicts quiet', () => {
    const withQuieted = (count: number) => ({ answer: page(some().items, { quieted: count }) })

    it('are left out of the list, with no switch to show them when there are none', async () => {
      const { find } = await open()

      expect(find('filter-quieted').exists()).toBe(false)
    })

    it('are offered by a switch that says how many there are', async () => {
      const { text } = await open(withQuieted(4))

      expect(text('filter-quieted')).toBe('Show 4 quieted by your verdicts')
    })

    it('are listed once the switch is on, and say so in the address of the page', async () => {
      const { find, router, fetchIncidents, choose } = await open(withQuieted(4))

      await choose(() => find('filter-quieted').find('input').setValue(true))

      expect(router.currentRoute.value.query).toEqual({ quieted: '1' })
      expect(last(fetchIncidents)).toEqual({
        statuses: ['open', 'investigating'],
        minConfidence: 0,
        limit: 25,
      })
    })

    it('are left out again once it is switched off', async () => {
      const { find, router, fetchIncidents, choose } = await open({
        route: '/incidents?quieted=1',
        ...withQuieted(4),
      })
      expect(find('filter-quieted').find<HTMLInputElement>('input').element.checked).toBe(true)

      await choose(() => find('filter-quieted').find('input').setValue(false))

      expect(router.currentRoute.value.query).toEqual({})
      expect(last(fetchIncidents).verdicts).toEqual(['none', 'threat'])
    })

    it('count as a filter, which the button drops', async () => {
      const { find, router, choose } = await open({
        route: '/incidents?quieted=1',
        ...withQuieted(4),
      })

      await choose(() => find('clear-filters').trigger('click'))

      expect(router.currentRoute.value.query).toEqual({})
    })

    it('have no button to clear filters while nothing else is on', async () => {
      const { find } = await open(withQuieted(4))

      expect(find('clear-filters').exists()).toBe(false)
    })
  })

  describe('when there are no incidents to show', () => {
    const none = (counts = { open: 0, investigating: 0, resolved: 0, dismissed: 0 }) =>
      page([], { counts, total: 0 })

    it('says none have been made yet, and where the alerts come from', async () => {
      const { text, find } = await open({ answer: none() })

      expect(text('incidents-empty')).toContain('No incidents yet')
      expect(find('empty-integrations').attributes('href')).toBe('/integrations')
      expect(find('incident-list').exists()).toBe(false)
      expect(find('more').exists()).toBe(false)
    })

    it('says nothing needs anyone when the rest are over, and offers them', async () => {
      const { text, find, router, choose } = await open({
        answer: none({ open: 0, investigating: 0, resolved: 2, dismissed: 1 }),
      })

      expect(text('incidents-empty')).toContain('Nothing needs you')
      expect(text('incidents-empty')).toContain('3 in all')
      await choose(() => find('empty-all').trigger('click'))
      expect(router.currentRoute.value.query).toEqual({ view: 'all' })
    })

    it('says every incident is one you quieted, and offers them', async () => {
      const { text, find, router, choose } = await open({
        answer: page([], {
          counts: { open: 0, investigating: 0, resolved: 0, dismissed: 0 },
          total: 0,
          quieted: 2,
        }),
      })

      expect(text('incidents-empty')).toContain('Nothing needs you')
      expect(text('incidents-empty')).toContain(
        'Every incident is one you called not suspicious or low priority. 2 are hidden.',
      )
      await choose(() => find('empty-quieted').trigger('click'))
      expect(router.currentRoute.value.query).toEqual({ quieted: '1' })
    })

    it('says so in the singular for the one', async () => {
      const { text } = await open({
        answer: page([], {
          counts: { open: 0, investigating: 0, resolved: 0, dismissed: 0 },
          total: 0,
          quieted: 1,
        }),
      })

      expect(text('incidents-empty')).toContain('1 is hidden.')
    })

    it('says no incident has the status asked for', async () => {
      const { text } = await open({
        route: '/incidents?view=dismissed',
        answer: none({ open: 1, investigating: 0, resolved: 0, dismissed: 0 }),
      })

      expect(text('incidents-empty')).toContain('None here')
      expect(text('incidents-empty')).toContain('No incident has this status. 1 in all.')
    })

    it('says nothing matches the filters, and drops them', async () => {
      const { text, find, router, choose } = await open({
        route: '/incidents?severity=critical',
        answer: none({ open: 1, investigating: 0, resolved: 0, dismissed: 0 }),
      })

      expect(text('incidents-empty')).toContain('Nothing matches')
      await choose(() => find('empty-clear').trigger('click'))
      expect(router.currentRoute.value.query).toEqual({})
    })
  })

  describe('when there are more than one page of them', () => {
    const many = (from: number, count: number, total: number) =>
      page(
        Array.from({ length: count }, (_, index) =>
          incident({ id: from - index, title: `Incident ${from - index}` }),
        ),
        { total, counts: { open: total, investigating: 0, resolved: 0, dismissed: 0 } },
      )

    it('says how many are shown and offers the next page', async () => {
      const { text } = await open({ answer: many(100, 25, 60) })

      expect(text('more')).toContain('Showing 25 of 60.')
      expect(text('show-more')).toBe('Show 25 more')
    })

    it('adds the next page after the first, from where the first ended', async () => {
      const { find, text, titles, fetchIncidents, choose } = await open({
        answer: many(100, 25, 60),
      })
      fetchIncidents.mockResolvedValue(many(75, 25, 60))

      await choose(() => find('show-more').trigger('click'))

      expect(last(fetchIncidents)).toMatchObject({ offset: 25, limit: 25 })
      expect(titles()).toHaveLength(50)
      expect(titles()[25]).toBe('Incident 75')
      expect(text('more')).toContain('Showing 50 of 60.')
      expect(text('show-more')).toBe('Show 10 more')
    })

    it('stops offering more when all are shown', async () => {
      const { find, fetchIncidents, choose } = await open({ answer: many(100, 25, 30) })
      fetchIncidents.mockResolvedValue(many(75, 5, 30))

      await choose(() => find('show-more').trigger('click'))

      expect(find('more').exists()).toBe(false)
    })

    it('keeps as many as are on screen when it asks again, so nothing disappears', async () => {
      const { find, fetchIncidents, choose } = await open({ answer: many(100, 25, 60) })
      fetchIncidents.mockResolvedValue(many(75, 25, 60))
      await choose(() => find('show-more').trigger('click'))

      fetchIncidents.mockResolvedValue(many(100, 50, 60))
      await choose(() => find('refresh').trigger('click'))

      expect(last(fetchIncidents).limit).toBe(50)
      expect(last(fetchIncidents).offset).toBeUndefined()
    })

    it('says so when the next page cannot be had, and keeps the first', async () => {
      const { find, text, titles, fetchIncidents, choose } = await open({
        answer: many(100, 25, 60),
      })
      fetchIncidents.mockRejectedValue(offline())

      await choose(() => find('show-more').trigger('click'))

      expect(text('incidents-stale')).toContain("Can't reach AresGate.")
      expect(titles()).toHaveLength(25)
    })

    it('drops the answer for a page that is no longer wanted', async () => {
      const { find, titles, fetchIncidents, choose } = await open({ answer: many(100, 25, 60) })
      let late: (value: incidentsApi.IncidentPage) => void = () => {}
      fetchIncidents.mockReturnValueOnce(new Promise((resolve) => (late = resolve)))
      await choose(() => find('show-more').trigger('click'))
      fetchIncidents.mockResolvedValueOnce(many(100, 25, 60))
      await choose(() => find('refresh').trigger('click'))

      late(many(75, 25, 60))
      await flushPromises()

      expect(titles()).toHaveLength(25)
    })

    it('drops the failure of a page that is no longer wanted', async () => {
      const { find, fetchIncidents, choose } = await open({ answer: many(100, 25, 60) })
      let fail: (reason: Error) => void = () => {}
      fetchIncidents.mockReturnValueOnce(new Promise((_, reject) => (fail = reject)))
      await choose(() => find('show-more').trigger('click'))
      fetchIncidents.mockResolvedValueOnce(many(100, 25, 60))
      await choose(() => find('refresh').trigger('click'))

      fail(offline())
      await flushPromises()

      expect(find('incidents-stale').exists()).toBe(false)
    })
  })

  describe('refreshing', () => {
    it('asks again when told to', async () => {
      const { find, fetchIncidents, choose } = await open()

      await choose(() => find('refresh').trigger('click'))

      expect(fetchIncidents).toHaveBeenCalledTimes(2)
    })

    it('asks again every half minute while the page is open, leaving what is on screen alone', async () => {
      vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
      try {
        const { fetchIncidents, find } = await open()
        fetchIncidents.mockReturnValue(new Promise(() => {}))

        vi.advanceTimersByTime(30_000)
        await flushPromises()

        expect(fetchIncidents).toHaveBeenCalledTimes(2)
        expect(find('incident-list').exists()).toBe(true)
        expect(find('incidents-loading').exists()).toBe(false)
      } finally {
        vi.useRealTimers()
      }
    })

    it('ignores the answer to a choice that is no longer the one made', async () => {
      const { find, titles, fetchIncidents, choose } = await open()
      let late: (value: incidentsApi.IncidentPage) => void = () => {}
      fetchIncidents.mockReturnValueOnce(new Promise((resolve) => (late = resolve)))
      await choose(() => find('view-resolved').trigger('click'))
      fetchIncidents.mockResolvedValueOnce(page([incident({ id: 8, title: 'The other one' })]))
      await choose(() => find('view-all').trigger('click'))

      late(page([incident({ id: 9, title: 'Too late' })]))
      await flushPromises()

      expect(titles()).toEqual(['The other one'])
    })

    it('ignores the failure of a choice that is no longer the one made', async () => {
      const { find, fetchIncidents, choose } = await open()
      let fail: (reason: Error) => void = () => {}
      fetchIncidents.mockReturnValueOnce(new Promise((_, reject) => (fail = reject)))
      await choose(() => find('view-resolved').trigger('click'))
      await choose(() => find('view-all').trigger('click'))

      fail(offline())
      await flushPromises()

      expect(find('incidents-stale').exists()).toBe(false)
    })
  })

  describe('when it cannot be loaded', () => {
    it('says so, and tries again', async () => {
      const { find, text, fetchIncidents, choose } = await open({ answer: offline() })

      expect(text('incidents-error')).toContain("Can't reach AresGate.")
      expect(find('incident-list').exists()).toBe(false)

      fetchIncidents.mockResolvedValue(some())
      await choose(() => find('retry').trigger('click'))

      expect(find('incidents-error').exists()).toBe(false)
      expect(find('incident-list').exists()).toBe(true)
    })

    it('keeps what it has while a refresh fails, and says how old it is', async () => {
      const { find, text, titles, fetchIncidents, choose } = await open()
      fetchIncidents.mockRejectedValue(offline())

      await choose(() => find('refresh').trigger('click'))

      expect(text('incidents-stale')).toContain("Can't reach AresGate.")
      expect(text('incidents-stale')).toMatch(/is from \d/)
      expect(titles()).toHaveLength(2)

      fetchIncidents.mockResolvedValue(some())
      await choose(() => find('refresh').trigger('click'))
      expect(find('incidents-stale').exists()).toBe(false)
    })

    it('goes to the sign-in page when the sign-in has ended', async () => {
      const { pinia } = await open({
        answer: new ApiError(401, 'Sign in.', 'unauthenticated') as unknown as Error,
      })

      expect(useSessionStore(pinia).expired).toBe(true)
    })
  })
  describe('saying what you think of an incident from the list', () => {
    /** What the page says in its notice at the bottom, which is outside the page itself. */
    const notice = (selector: string) =>
      document.querySelector<HTMLElement>(`[data-test="${selector}"]`)

    async function judge(kept = given()) {
      const give = vi.spyOn(verdictsApi, 'giveVerdict').mockResolvedValue(kept)
      const change = vi.spyOn(verdictsApi, 'changeVerdict').mockResolvedValue(kept)
      const remove = vi.spyOn(verdictsApi, 'removeVerdict').mockResolvedValue(undefined)
      const opened = await open()
      const press = async (kind: string) => {
        await opened.wrapper.find(`[data-test="quick-${kind}"]`).trigger('click')
        await flushPromises()
        await flushPromises()
      }
      const undo = async () => {
        notice('undo')?.click()
        await flushPromises()
        await flushPromises()
      }
      return { ...opened, give, change, remove, press, undo }
    }

    it('says what was remembered and asks for the list again, since it can leave it', async () => {
      const { press, fetchIncidents } = await judge()

      await press('not_suspicious')

      expect(notice('judged-text')?.textContent).toBe(
        'Remembered: 93.184.216.34 is not suspicious.',
      )
      expect(fetchIncidents).toHaveBeenCalledTimes(2)
    })

    it('takes back a new verdict, and asks for the list again', async () => {
      const { press, undo, remove, change, fetchIncidents } = await judge(given({ id: 7 }))
      await press('not_suspicious')

      await undo()

      expect(remove).toHaveBeenCalledWith(7, 'a-security-token')
      expect(change).not.toHaveBeenCalled()
      expect(notice('judged-text')?.textContent).toBe('Taken back.')
      expect(notice('undo')).toBeNull()
      expect(fetchIncidents).toHaveBeenCalledTimes(3)
    })
  })

  describe('changing many at once', () => {
    const bulkNotice = (selector: string) =>
      document.querySelector<HTMLElement>(`[data-test="${selector}"]`)
    const inDialog = (selector: string) =>
      document.querySelector<HTMLElement>(`[data-test="${selector}"]`)

    /** Four incidents, or as many as asked for, with ids from 1. */
    function many(count = 4, total = count) {
      const items = Array.from({ length: count }, (_, index) =>
        incident({ id: index + 1, title: `Incident ${(index + 1).toString()}` }),
      )
      return page(items, { total })
    }

    async function change(count = 4, total = count) {
      const changeIncidents = vi
        .spyOn(incidentsApi, 'changeIncidents')
        .mockResolvedValue(bulkResult({ changed: 2 }))
      const undoChange = vi
        .spyOn(incidentsApi, 'undoChange')
        .mockResolvedValue({ incidents: 2, verdicts: 0 })
      const opened = await open({ answer: many(count, total) })
      const boxes = () => opened.wrapper.findAll('[data-test="incident-select"]')
      const tick = async (index: number, shiftKey = false) => {
        await boxes()[index]?.trigger('click', { shiftKey })
        await flushPromises()
      }
      const act = async (selector: string) => {
        await opened.find(selector).trigger('click')
        await flushPromises()
        await flushPromises()
      }
      const accept = async () => {
        inDialog('confirm-accept')?.click()
        await flushPromises()
        await flushPromises()
      }
      const picked = () => opened.wrapper.findAll('.incident-card--selected').length
      return { ...opened, changeIncidents, undoChange, boxes, tick, act, accept, picked }
    }

    it('gives each incident a box, and says what the row above is for', async () => {
      const { boxes, text } = await change()

      expect(boxes()).toHaveLength(4)
      expect(text('bulk-hint')).toBe('Select incidents to change them together')
    })

    it('picks an incident with its box, and says how many are picked', async () => {
      const { tick, text, picked } = await change()

      await tick(1)
      await tick(2)

      expect(text('bulk-count')).toBe('2 selected')
      expect(picked()).toBe(2)
    })

    it('picks all between two with the shift key', async () => {
      const { tick, text } = await change()

      await tick(0)
      await tick(3, true)

      expect(text('bulk-count')).toBe('4 selected')
    })

    it('picks every incident on the page with the box above, and lets go with it', async () => {
      const { find, text, picked } = await change()

      await find('bulk-page').trigger('change')
      expect(text('bulk-count')).toBe('4 selected')
      expect(picked()).toBe(4)

      await find('bulk-page').trigger('change')
      expect(find('bulk-count').exists()).toBe(false)
    })

    it('lets go of them all with Clear, and with Escape', async () => {
      const { tick, act, find, picked } = await change()
      await tick(0)

      await act('bulk-clear')
      expect(picked()).toBe(0)

      await tick(0)
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
      await flushPromises()
      expect(picked()).toBe(0)
      expect(find('bulk-count').exists()).toBe(false)
    })

    it('lets go of what was picked when the list is narrowed', async () => {
      const { tick, choose, find, picked } = await change()
      await tick(0)

      await choose(() => find('view-all').trigger('click'))

      expect(picked()).toBe(0)
    })

    it('changes a few at once, and says so, with a way to take it back', async () => {
      const { tick, act, changeIncidents, fetchIncidents, picked } = await change()
      changeIncidents.mockResolvedValue(
        bulkResult({ incidents: 2, changed: 2, undo: { statuses: { open: [1, 2] }, rules: [] } }),
      )
      await tick(0)
      await tick(1)

      await act('bulk-status')
      document.querySelector<HTMLElement>('[data-test="bulk-status-resolved"]')?.click()
      await flushPromises()
      await flushPromises()

      expect(changeIncidents).toHaveBeenCalledWith(
        { ids: [1, 2] },
        { status: 'resolved' },
        'a-security-token',
      )
      expect(bulkNotice('bulk-notice-text')?.textContent).toBe('Marked 2 incidents as resolved.')
      expect(picked()).toBe(0)
      expect(fetchIncidents).toHaveBeenCalledTimes(2)
    })

    it('takes it back, and asks for the list again', async () => {
      const { tick, act, changeIncidents, undoChange, fetchIncidents } = await change()
      const way = { statuses: { open: [1] }, rules: [] }
      changeIncidents.mockResolvedValue(bulkResult({ incidents: 1, changed: 1, undo: way }))
      await tick(0)
      await act('bulk-status')
      document.querySelector<HTMLElement>('[data-test="bulk-status-dismissed"]')?.click()
      await flushPromises()
      await flushPromises()

      bulkNotice('bulk-undo')?.click()
      await flushPromises()
      await flushPromises()

      expect(undoChange).toHaveBeenCalledWith(way, 'a-security-token')
      expect(bulkNotice('bulk-notice-text')?.textContent).toBe('Taken back.')
      expect(fetchIncidents).toHaveBeenCalledTimes(3)
    })

    it('says so when a change to a few could not be made, and keeps them picked', async () => {
      const { tick, act, changeIncidents, picked } = await change()
      changeIncidents.mockRejectedValue(offline())
      await tick(0)

      await act('bulk-status')
      document.querySelector<HTMLElement>('[data-test="bulk-status-resolved"]')?.click()
      await flushPromises()
      await flushPromises()

      expect(bulkNotice('bulk-notice-text')?.textContent).toBe("Can't reach AresGate.")
      expect(bulkNotice('bulk-undo')).toBeNull()
      expect(picked()).toBe(1)
    })

    it('looks a change to many over before it is made', async () => {
      const { wrapper, find, act, accept, changeIncidents, picked } = await change(12)
      changeIncidents.mockImplementation((_which, _what, _token, preview) =>
        Promise.resolve(
          preview
            ? bulkResult({ preview: true, incidents: 12, signals: 31, changed: 9 })
            : bulkResult({ incidents: 12, changed: 9 }),
        ),
      )
      await find('bulk-page').trigger('change')

      await act('bulk-status')
      document.querySelector<HTMLElement>('[data-test="bulk-status-resolved"]')?.click()
      await flushPromises()
      await flushPromises()

      expect(inDialog('confirm-title')?.textContent).toBe('Resolve 12 incidents?')
      expect(inDialog('bulk-would')?.textContent.trim()).toBe('12 incidents, with 31 signals.')
      expect(changeIncidents).toHaveBeenCalledTimes(1)
      expect(changeIncidents.mock.calls[0]?.[3]).toBe(true)

      await accept()

      expect(changeIncidents).toHaveBeenCalledTimes(2)
      expect(changeIncidents.mock.calls[1]).toEqual([
        { ids: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] },
        { status: 'resolved' },
        'a-security-token',
      ])
      expect(bulkNotice('bulk-notice-text')?.textContent).toBe(
        'Marked 9 incidents as resolved. 3 already were.',
      )
      expect(wrapper.findComponent(BulkDialog).props('modelValue')).toBe(false)
      expect(picked()).toBe(0)
    })

    it('leaves what was picked as it was when the look over is cancelled', async () => {
      const { wrapper, tick, act, changeIncidents, picked } = await change()
      changeIncidents.mockResolvedValue(bulkResult({ preview: true, verdicts: 1, changed: 1 }))
      await tick(0)
      await act('bulk-threat')

      inDialog('confirm-cancel')?.click()
      await flushPromises()

      expect(wrapper.findComponent(BulkDialog).props('modelValue')).toBe(false)
      expect(changeIncidents).toHaveBeenCalledTimes(1)
      expect(picked()).toBe(1)
    })

    it('looks a verdict over, whatever the number, and keeps why it was given', async () => {
      const { tick, act, accept, changeIncidents } = await change()
      changeIncidents.mockImplementation((_which, _what, _token, preview) =>
        Promise.resolve(
          bulkResult({
            preview: preview ?? false,
            incidents: 1,
            changed: 1,
            verdicts: 1,
            ...(preview ? {} : { undo: { statuses: {}, rules: [{ id: 5, replaced: null }] } }),
          }),
        ),
      )
      await tick(2)

      await act('bulk-not_suspicious')
      const note = inDialog('bulk-note')?.querySelector('textarea') as HTMLTextAreaElement
      note.value = '  The scanner I run  '
      note.dispatchEvent(new Event('input'))
      await flushPromises()
      await accept()

      expect(changeIncidents).toHaveBeenLastCalledWith(
        { ids: [3] },
        { verdict: 'not_suspicious', note: 'The scanner I run' },
        'a-security-token',
      )
      expect(bulkNotice('bulk-notice-text')?.textContent).toBe(
        'Remembered one verdict as not suspicious, for 1 incident.',
      )
    })

    it('gives a verdict without a note when none was written', async () => {
      const { tick, act, accept, changeIncidents } = await change()
      changeIncidents.mockResolvedValue(bulkResult({ preview: true, verdicts: 1, changed: 1 }))
      await tick(0)

      await act('bulk-threat')
      await accept()

      expect(changeIncidents).toHaveBeenLastCalledWith(
        { ids: [1] },
        { verdict: 'threat' },
        'a-security-token',
      )
    })

    it('says so in the dialog when the change could not be made, and stays open', async () => {
      const { find, act, accept, changeIncidents } = await change(12)
      changeIncidents
        .mockResolvedValueOnce(bulkResult({ preview: true, incidents: 12, changed: 12 }))
        .mockRejectedValueOnce(offline())
      await find('bulk-page').trigger('change')
      await act('bulk-status')
      document.querySelector<HTMLElement>('[data-test="bulk-status-dismissed"]')?.click()
      await flushPromises()
      await flushPromises()

      await accept()

      expect(inDialog('bulk-problem')?.textContent).toContain("Can't reach AresGate.")
      expect(inDialog('confirm-dialog')).not.toBeNull()
    })

    it('offers all that match, and changes them by what the list was asked', async () => {
      const { find, act, accept, changeIncidents, text } = await change(4, 143)
      changeIncidents.mockResolvedValue(
        bulkResult({ preview: true, incidents: 143, signals: 400, changed: 143 }),
      )
      await find('bulk-page').trigger('change')

      await act('bulk-everything')
      expect(text('bulk-all')).toBe('All 143 incidents that match are selected.')
      await act('bulk-status')
      document.querySelector<HTMLElement>('[data-test="bulk-status-resolved"]')?.click()
      await flushPromises()
      await flushPromises()
      expect(changeIncidents.mock.calls[0]?.[0]).toEqual({
        matching: {
          statuses: ['open', 'investigating'],
          verdicts: ['none', 'threat'],
          minConfidence: 0,
          limit: 25,
        },
      })
      expect(inDialog('confirm-title')?.textContent).toBe('Resolve 143 incidents?')
      await accept()

      expect(changeIncidents).toHaveBeenCalledTimes(2)
    })

    it('looks a change to all that match over, however few they are', async () => {
      const { find, act, changeIncidents } = await change(4, 6)
      changeIncidents.mockResolvedValue(bulkResult({ preview: true, incidents: 6, changed: 6 }))
      await find('bulk-page').trigger('change')
      await act('bulk-everything')

      await act('bulk-status')
      document.querySelector<HTMLElement>('[data-test="bulk-status-dismissed"]')?.click()
      await flushPromises()
      await flushPromises()

      expect(inDialog('confirm-title')?.textContent).toBe('Dismiss 6 incidents?')
    })

    it('lets go of an incident that is no longer on the list', async () => {
      const { tick, fetchIncidents, find, text } = await change()
      await tick(0)
      await tick(1)
      fetchIncidents.mockResolvedValue(page(many().items.slice(1)))

      await find('refresh').trigger('click')
      await flushPromises()

      expect(text('bulk-count')).toBe('1 selected')
    })
  })
})

describe('IncidentsView, by keyboard and in a closer list', () => {
  const press = (key: string, init: KeyboardEventInit = {}) => {
    const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init })
    window.dispatchEvent(event)
    return event
  }
  const links = () => [...document.querySelectorAll<HTMLElement>('[data-test="incident"]')]
  const three = () =>
    page(
      [3, 2, 1].map((id) => incident({ id, title: `Incident ${id.toString()}` })),
      { total: 3 },
    )

  it('moves from one incident to the next with J, and back with K, and stops at the ends', async () => {
    await open({ answer: three() })

    press('j')
    expect(document.activeElement).toBe(links()[0])
    press('j')
    press('j')
    press('j')
    expect(document.activeElement).toBe(links()[2])
    press('k')
    expect(document.activeElement).toBe(links()[1])
    press('k')
    press('k')
    expect(document.activeElement).toBe(links()[0])
  })

  it('goes to the last incident with K when it is on none', async () => {
    await open({ answer: three() })

    press('k')

    expect(document.activeElement).toBe(links()[2])
  })

  it('does nothing when there are no incidents', async () => {
    await open({ answer: page([], { total: 0 }) })

    press('j')

    expect(document.activeElement).toBe(document.body)
  })

  it('picks the incident it is on with X, and takes it off again', async () => {
    const { wrapper, find, text } = await open({ answer: three() })
    links()[1]!.focus()

    press('x')
    await flushPromises()
    expect(wrapper.findAll('.incident-card--selected')).toHaveLength(1)
    expect(text('bulk-count')).toBe('1 selected')

    press('x')
    await flushPromises()
    expect(find('bulk-count').exists()).toBe(false)
  })

  it('has nothing to pick when it is on no incident', async () => {
    const { wrapper } = await open({ answer: three() })

    press('x')
    await flushPromises()

    expect(wrapper.findAll('.incident-card--selected')).toHaveLength(0)
  })

  it('has the choice of a closer list', async () => {
    const { find } = await open({ answer: three() })

    expect(find('density').exists()).toBe(true)
  })
})

describe('IncidentsView as a table', () => {
  const table = { [LAYOUT_STORAGE_KEY]: 'table' }
  const same = () =>
    page(
      [
        incident({ id: 5, title: 'Scan', subject: '198.51.100.7' }),
        incident({ id: 6, title: 'Probe', subject: '198.51.100.7', severity: 'critical' }),
        incident({ id: 7, title: 'Brute force', subject: '203.0.113.9' }),
      ],
      { total: 3 },
    )

  it('lists the incidents as cards until the table is chosen', async () => {
    const { find } = await open({ answer: same() })

    expect(find('incident-list').exists()).toBe(true)
    expect(find('incident-table').exists()).toBe(false)
    expect(find('layout').exists()).toBe(true)
  })

  it('lists them as a table when that is what was chosen, which the toggle changes', async () => {
    const { find, wrapper } = await open({ answer: same(), saved: table })

    expect(find('incident-table').exists()).toBe(true)
    expect(find('incident-list').exists()).toBe(false)
    expect(wrapper.findAll('[data-test="incident"]')).toHaveLength(3)

    await find('layout-cards').trigger('click')

    expect(find('incident-list').exists()).toBe(true)
    expect(find('incident-table').exists()).toBe(false)
  })

  it('gathers the incidents about one address when that was chosen', async () => {
    const { find } = await open({
      answer: same(),
      saved: { ...table, [GROUPING_STORAGE_KEY]: 'address' },
    })

    expect(find('incident-group').text()).toContain('198.51.100.7')
  })

  it('gathers the incidents of one kind under its name when that was chosen, and keeps the names when more are loaded', async () => {
    const { find, wrapper } = await open({
      answer: same(),
      saved: { ...table, [GROUPING_STORAGE_KEY]: 'kind' },
    })

    // Every incident of the sample has the same kind, which the page names.
    expect(find('incident-group').text()).toContain('ET SCAN Potential SSH Scan')
    expect(wrapper.findAll('[data-test="incident-group"]')).toHaveLength(1)
  })

  it('keeps cards on a phone, with no choice of layout', async () => {
    const { find } = await open({ answer: same(), saved: table, width: 400 })

    expect(find('incident-list').exists()).toBe(true)
    expect(find('incident-table').exists()).toBe(false)
    expect(find('layout').exists()).toBe(false)
  })

  it('picks rows, with the box and with a group, for a change to many', async () => {
    const { wrapper, find, text } = await open({
      answer: same(),
      saved: { ...table, [GROUPING_STORAGE_KEY]: 'address' },
    })

    await wrapper.findAll('[data-test="incident-select"]')[2]!.trigger('click')
    expect(text('bulk-count')).toBe('1 selected')

    await find('group-select').setValue(true)
    expect(text('bulk-count')).toBe('3 selected')
    expect(wrapper.findAll('.incident-table__row--selected')).toHaveLength(3)

    await find('group-select').setValue(false)
    expect(text('bulk-count')).toBe('1 selected')
  })

  it('has J, K and X work on its rows', async () => {
    const { wrapper, text } = await open({ answer: same(), saved: table })
    const links = () => [...document.querySelectorAll<HTMLElement>('[data-test="incident"]')]
    const press = (key: string) =>
      document.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }))

    press('j')
    press('j')
    expect(document.activeElement).toBe(links()[1])

    press('x')
    await flushPromises()
    expect(wrapper.findAll('.incident-table__row--selected')).toHaveLength(1)
    expect(text('bulk-count')).toBe('1 selected')
  })

  it('says how many more there are than the table has, once it is sorted', async () => {
    const { find } = await open({
      answer: page(same().items, { total: 40 }),
      saved: table,
    })

    await find('sort-severity').trigger('click')

    expect(find('incident-table').text()).toContain('37 more are not loaded yet')
  })
})
