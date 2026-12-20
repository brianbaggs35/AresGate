import * as client from '@/api/client'
import * as probesApi from '@/api/probes'
import { flushPromises, mountWithPlugins } from '@/test/mount'
import { probe, probePage } from '@/test/probes'
import ScannersView from '@/views/ScannersView.vue'

const offline = () => new client.ApiError(0, "Can't reach AresGate.", 'offline')

async function open(first: probesApi.ProbePage | Error = probePage()) {
  const fetchIt = vi.spyOn(probesApi, 'fetchProbes')
  if (first instanceof Error) fetchIt.mockRejectedValue(first)
  else fetchIt.mockResolvedValue(first)
  const call = vi.spyOn(probesApi, 'callProbe').mockResolvedValue(probe({ owner_call: 'scanner' }))
  const mounted = await mountWithPlugins(ScannersView, {
    signedIn: 'admin',
    withApp: true,
    route: '/threats/scanners',
  })
  await flushPromises()
  const find = (selector: string) => mounted.wrapper.find(`[data-test="${selector}"]`)
  const rows = () => mounted.wrapper.findAll('[data-test="scanner-status"]')
  return { ...mounted, fetchIt, call, find, rows }
}

const two = () =>
  probePage({
    total: 2,
    counts: { watching: 0, scanner: 1, turned: 1, loud: 0 },
    items: [
      probe({ address: '45.33.32.157', status: 'turned', escalations: 1, others: 1 }),
      probe(),
    ],
  })

describe('ScannersView', () => {
  it('shows a placeholder while it asks, and says when it could not', async () => {
    vi.spyOn(probesApi, 'fetchProbes').mockReturnValue(new Promise(() => {}))
    const loading = await mountWithPlugins(ScannersView, { signedIn: 'admin' })
    expect(loading.wrapper.find('[data-test="scanners-loading"]').exists()).toBe(true)

    const failed = await open(offline())
    expect(failed.find('scanners-error').text()).toContain("Can't reach AresGate.")
  })

  it('tries again from the error', async () => {
    const { find, fetchIt, rows } = await open(offline())
    fetchIt.mockResolvedValue(probePage())

    await find('retry').trigger('click')
    await flushPromises()

    expect(find('scanners-error').exists()).toBe(false)
    expect(rows()).toHaveLength(1)
  })

  it('lists the addresses with what is known of each, and how many incidents are set aside', async () => {
    const { find, rows, wrapper } = await open(two())

    expect(rows().map((row) => row.text())).toEqual(['Scanned, then attacked', 'Scanner'])
    expect(find('scanners-set-aside').text()).toBe(
      '3 incidents that are going on are set aside as a known scanner’s scanning.',
    )
    expect(wrapper.find('[data-test="scanners-list-turned"]').text()).toBe(
      'Scanned, then attacked 1',
    )
    expect(wrapper.find('[data-test="scanners-list-scanner"]').text()).toBe('Scanner 1')
    expect(wrapper.find('[data-test="scanner-45.33.32.156"]').text()).toContain(
      '7 incidents of only scanning on 4 days, across 33 ports',
    )
    expect(find('scanner-incidents').attributes('href')).toBe('/incidents?q=45.33.32.157')
  })

  it('says it in the singular, and what else is known', async () => {
    const { find } = await open(
      probePage({
        set_aside: 1,
        items: [probe({ internet_scanner: true, owner_call: 'scanner' })],
      }),
    )

    expect(find('scanners-set-aside').text()).toBe(
      '1 incident that is going on is set aside as a known scanner’s scanning.',
    )
    expect(find('scanner-summary').text()).toContain(
      'GreyNoise has seen it scan the whole internet.',
    )
    expect(find('scanner-summary').text()).toContain('You said it is a scanner.')
  })

  it('shows only one standing when asked to', async () => {
    const { find, fetchIt, wrapper } = await open(two())

    await wrapper.find('[data-test="scanners-list-turned"]').trigger('click')
    await flushPromises()

    expect(fetchIt).toHaveBeenLastCalledWith({ status: 'turned', q: undefined, limit: 25 })
    expect(find('scanners-items').exists()).toBe(true)
  })

  it('looks for what is typed once the typing stops', async () => {
    const { fetchIt, wrapper } = await open(two())
    vi.useFakeTimers()
    try {
      const input = wrapper.find('[data-test="scanners-search"] input')

      await input.setValue('45.33.32.15')
      await input.setValue('45.33.32.157 ')
      expect(fetchIt).toHaveBeenCalledTimes(1)
      await vi.advanceTimersByTimeAsync(400)

      expect(fetchIt).toHaveBeenCalledTimes(2)
      expect(fetchIt).toHaveBeenLastCalledWith({ status: undefined, q: '45.33.32.157', limit: 25 })
    } finally {
      vi.useRealTimers()
    }
  })

  it('says what an empty list means, and when nothing matches what was typed', async () => {
    const { find, wrapper } = await open(probePage({ total: 0, items: [] }))
    expect(find('scanners-empty').text()).toContain('No address has been seen scanning yet')
    vi.useFakeTimers()
    try {
      await wrapper.find('[data-test="scanners-search"] input').setValue('9.9.9.9')
      await vi.advanceTimersByTimeAsync(400)

      expect(find('scanners-empty').text()).toContain('No address matches what you typed.')
    } finally {
      vi.useRealTimers()
    }
  })

  it('shows more, a page at a time', async () => {
    const { find, fetchIt, rows } = await open(probePage({ total: 30, items: [probe()] }))
    expect(find('scanners-more').text()).toBe('Show 25 more (29 left)')
    fetchIt.mockResolvedValue(probePage({ total: 30, items: [probe({ address: '45.33.32.200' })] }))

    await find('scanners-more').trigger('click')
    await flushPromises()

    expect(fetchIt).toHaveBeenLastCalledWith({
      status: undefined,
      q: undefined,
      limit: 25,
      offset: 1,
    })
    expect(rows()).toHaveLength(2)
  })

  it('says when it could not show more', async () => {
    const { find, fetchIt } = await open(probePage({ total: 30 }))
    fetchIt.mockRejectedValue(offline())

    await find('scanners-more').trigger('click')
    await flushPromises()

    expect(find('scanners-failure').text()).toContain("Can't reach AresGate.")
  })

  it('takes the owner’s word on an address and asks again', async () => {
    const { find, call, fetchIt } = await open()

    await find('scanner-call-loud').trigger('click')
    await flushPromises()
    expect(call).toHaveBeenLastCalledWith('45.33.32.156', 'loud', 'a-security-token')
    expect(fetchIt).toHaveBeenCalledTimes(2)

    await find('scanner-call-scanner').trigger('click')
    await flushPromises()
    expect(call).toHaveBeenLastCalledWith('45.33.32.156', 'scanner', 'a-security-token')
  })

  it('takes a word back, and says when it could not', async () => {
    const { find, call } = await open(probePage({ items: [probe({ owner_call: 'scanner' })] }))
    expect(find('scanner-call-scanner').exists()).toBe(false)

    call.mockRejectedValue(offline())
    await find('scanner-take-back').trigger('click')
    await flushPromises()

    expect(call).toHaveBeenCalledWith('45.33.32.156', null, 'a-security-token')
    expect(find('scanners-failure').text()).toContain("Can't reach AresGate.")
  })

  it('keeps what is shown when a later look fails', async () => {
    const { find, fetchIt, call } = await open()
    fetchIt.mockRejectedValue(offline())

    await find('scanner-call-loud').trigger('click')
    await flushPromises()
    expect(call).toHaveBeenCalled()

    expect(find('scanners-stale').text()).toContain('What is shown is from earlier.')
    expect(find('scanners-items').exists()).toBe(true)
  })

  it('asks again every minute, keeping what it shows and how much of it', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    try {
      const { fetchIt, rows } = await open()
      fetchIt.mockClear()

      vi.advanceTimersByTime(60_000)
      await flushPromises()

      expect(fetchIt).toHaveBeenCalledWith({ status: undefined, q: undefined, limit: 25 })
      expect(rows()).toHaveLength(1)
    } finally {
      vi.useRealTimers()
    }
  })

  it('shows more of what was asked for, as it was asked for', async () => {
    const { find, fetchIt, wrapper } = await open(probePage({ total: 60 }))
    await wrapper.find('[data-test="scanners-list-scanner"]').trigger('click')
    await flushPromises()

    await find('scanners-more').trigger('click')
    await flushPromises()

    expect(fetchIt).toHaveBeenLastCalledWith({
      status: 'scanner',
      q: undefined,
      limit: 25,
      offset: 1,
    })
  })

  it('drops the answer to a question that was asked before another', async () => {
    const { fetchIt, wrapper, rows } = await open()
    let late: (page: probesApi.ProbePage) => void = () => {}
    fetchIt.mockReturnValueOnce(
      new Promise((resolve) => {
        late = resolve
      }),
    )
    fetchIt.mockResolvedValue(probePage({ total: 0, items: [] }))

    await wrapper.find('[data-test="scanners-list-scanner"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-test="scanners-list-turned"]').trigger('click')
    await flushPromises()
    late(two())
    await flushPromises()

    expect(rows()).toHaveLength(0)
  })

  it('drops the failure of a question that was asked before another', async () => {
    const { fetchIt, wrapper, find } = await open()
    let late: (error: Error) => void = () => {}
    fetchIt.mockReturnValueOnce(
      new Promise((_, reject) => {
        late = reject
      }),
    )
    fetchIt.mockResolvedValue(probePage({ total: 0, items: [] }))

    await wrapper.find('[data-test="scanners-list-scanner"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-test="scanners-list-turned"]').trigger('click')
    await flushPromises()
    late(offline())
    await flushPromises()

    expect(find('scanners-stale').exists()).toBe(false)
  })
})
