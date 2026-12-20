import * as client from '@/api/client'
import * as probesApi from '@/api/probes'
import ProbeHistory from '@/components/ProbeHistory.vue'
import { flushPromises, mountWithPlugins } from '@/test/mount'
import { probe } from '@/test/probes'

async function open(changes: Partial<probesApi.Probe> = {}) {
  const call = vi.spyOn(probesApi, 'callProbe').mockResolvedValue(probe({ owner_call: 'scanner' }))
  const mounted = await mountWithPlugins(ProbeHistory, {
    signedIn: 'admin',
    props: { probe: probe(changes) },
  })
  const find = (selector: string) => mounted.wrapper.find(`[data-test="${selector}"]`)
  return { ...mounted, call, find }
}

describe('ProbeHistory', () => {
  it('says where the address stands, why, and what it did', async () => {
    const { find } = await open()

    expect(find('probe-status').text()).toBe('Scanner')
    expect(find('probe-reason').text()).toContain('only ever scanned')
    expect(find('probe-summary').text()).toBe(
      '7 incidents of only scanning on 4 days, across 33 ports.',
    )
    expect(find('probe-seen').text()).toContain('First seen scanning')
    expect(find('probe-greynoise').exists()).toBe(false)
    expect(find('probe-ai').exists()).toBe(false)
    expect(find('probe-turned').exists()).toBe(false)
    expect(find('probe-owner').exists()).toBe(false)
    expect(find('probe-take-back').exists()).toBe(false)
  })

  it('says what else is known of it', async () => {
    const { find } = await open({
      status: 'turned',
      internet_scanner: true,
      ai_probe: true,
      escalated_at: new Date().toISOString(),
      owner_call: 'loud',
    })

    expect(find('probe-greynoise').text()).toContain('GreyNoise')
    expect(find('probe-ai').text()).toContain('probe or noise')
    expect(find('probe-turned').text()).toContain('beyond scanning')
    expect(find('probe-owner').text()).toBe('You said to keep its alerts loud.')
    expect(find('probe-loud').exists()).toBe(false)
    expect(find('probe-scanner').exists()).toBe(true)
  })

  it('takes the owner’s word that it is a scanner, and reports the new standing', async () => {
    const { find, call, wrapper } = await open()

    await find('probe-scanner').trigger('click')
    await flushPromises()

    expect(call).toHaveBeenCalledWith('45.33.32.156', 'scanner', 'a-security-token')
    expect(wrapper.emitted('changed')).toEqual([[probe({ owner_call: 'scanner' })]])
  })

  it('takes the owner’s word to keep it loud, and takes a word back', async () => {
    const { find, call } = await open()
    await find('probe-loud').trigger('click')
    await flushPromises()
    expect(call).toHaveBeenLastCalledWith('45.33.32.156', 'loud', 'a-security-token')

    const said = await open({ owner_call: 'scanner' })
    expect(said.find('probe-scanner').exists()).toBe(false)
    await said.find('probe-take-back').trigger('click')
    await flushPromises()
    expect(said.call).toHaveBeenCalledWith('45.33.32.156', null, 'a-security-token')
  })

  it('says when it could not', async () => {
    const { find, call, wrapper } = await open()
    call.mockRejectedValue(new client.ApiError(0, "Can't reach AresGate.", 'offline'))

    await find('probe-loud').trigger('click')
    await flushPromises()

    expect(find('probe-failure').text()).toContain("Can't reach AresGate.")
    expect(wrapper.emitted('changed')).toBeUndefined()
  })
})
