import { VSwitch } from 'vuetify/components'

import * as autopilotApi from '@/api/autopilot'
import { ApiError } from '@/api/client'
import { flushPromises, mountWithPlugins } from '@/test/mount'
import AutopilotView from '@/views/AutopilotView.vue'

function action(changes: Partial<autopilotApi.AutopilotAction> = {}): autopilotApi.AutopilotAction {
  return {
    id: 1,
    kind: 'stale',
    title: 'Closed 1 incident nothing had touched for days',
    detail: 'No new signal for 3 days, and none was serious.',
    incidents: [4],
    created_at: '2026-12-22T10:00:00Z',
    undone_at: null,
    ...changes,
  }
}

function autopilot(changes: Partial<autopilotApi.Autopilot> = {}): autopilotApi.Autopilot {
  return { enabled: false, ai: true, reads: true, updated_at: null, actions: [], ...changes }
}

async function open(kept: autopilotApi.Autopilot | Error = autopilot()) {
  const fetchIt = vi.spyOn(autopilotApi, 'fetchAutopilot')
  if (kept instanceof Error) fetchIt.mockRejectedValue(kept)
  else fetchIt.mockResolvedValue(kept)
  const mounted = await mountWithPlugins(AutopilotView, { signedIn: 'admin', withApp: true })
  await flushPromises()
  const find = (selector: string) => mounted.wrapper.find(`[data-test="${selector}"]`)
  const flip = async (on: boolean) => {
    mounted.wrapper.findComponent(VSwitch).vm.$emit('update:modelValue', on)
    await flushPromises()
  }
  return { ...mounted, fetchIt, find, flip }
}

describe('AutopilotView', () => {
  it('shows a placeholder while it asks, and says when it could not', async () => {
    vi.spyOn(autopilotApi, 'fetchAutopilot').mockReturnValue(new Promise(() => {}))
    const loading = await mountWithPlugins(AutopilotView, { signedIn: 'admin' })
    expect(loading.wrapper.find('[data-test="autopilot-loading"]').exists()).toBe(true)

    const failed = await open(new ApiError(0, "Can't reach AresGate.", 'offline'))
    expect(failed.find('autopilot-error').text()).toContain("Can't reach AresGate.")
    failed.fetchIt.mockResolvedValue(autopilot())
    await failed.find('retry').trigger('click')
    await flushPromises()
    expect(failed.find('autopilot-card').exists()).toBe(true)
  })

  it('says what it does, and is off with nothing tidied', async () => {
    const { find } = await open(autopilot({ ai: false }))

    expect(find('autopilot-switch').text()).toContain('Autopilot is off')
    expect(find('autopilot-does').text()).toContain('count without waiting for you')
    expect(find('autopilot-none').text()).toBe('Nothing yet.')
    expect(find('autopilot-no-ai').exists()).toBe(false)
  })

  it('is turned on at once, and says what is missing for the AI to do its part', async () => {
    const save = vi
      .spyOn(autopilotApi, 'saveAutopilot')
      .mockResolvedValue(autopilot({ enabled: true, ai: false }))
    const { find, flip } = await open()

    await flip(true)

    expect(save).toHaveBeenCalledWith(true, 'a-security-token')
    expect(find('autopilot-switch').text()).toContain('Autopilot is on')
    expect(find('autopilot-no-ai').find('a').attributes('href')).toBe('/settings/ai')
  })

  it('says when the usage level has the AI read nothing by itself', async () => {
    const { find } = await open(autopilot({ enabled: true, reads: false }))

    expect(find('autopilot-no-reads').find('a').attributes('href')).toBe('/ai-usage')
  })

  it('says when the switch could not be saved', async () => {
    vi.spyOn(autopilotApi, 'saveAutopilot').mockRejectedValue(
      new ApiError(500, 'Something went wrong.', 'error'),
    )
    const { find, flip } = await open()

    await flip(true)

    expect(find('autopilot-failure').text()).toBe('Something went wrong.')
    expect(find('autopilot-switch').text()).toContain('Autopilot is off')
  })

  it('lists what it tidied, and takes one back', async () => {
    const many = action({ id: 2, incidents: [1, 2, 3, 4, 5, 6, 7, 8] })
    const takeBack = vi
      .spyOn(autopilotApi, 'undoAutopilot')
      .mockResolvedValue(action({ undone_at: '2026-12-22T11:00:00Z' }))
    const { wrapper, find } = await open(autopilot({ enabled: true, actions: [action(), many] }))

    const [first, second] = wrapper.findAll('[data-test="autopilot-action"]')
    expect(first?.find('a').attributes('href')).toBe('/incidents/4')
    expect(second?.findAll('a')).toHaveLength(6)
    expect(second?.text()).toContain('and 2 more')

    await first?.find('[data-test="autopilot-undo"]').trigger('click')
    await flushPromises()

    expect(takeBack).toHaveBeenCalledWith(1, 'a-security-token')
    expect(find('autopilot-undone').text()).toBe('Taken back')
    expect(wrapper.findAll('[data-test="autopilot-undo"]')).toHaveLength(1)
  })

  it('says when something could not be taken back', async () => {
    vi.spyOn(autopilotApi, 'undoAutopilot').mockRejectedValue(
      new ApiError(409, 'This has already been taken back.', 'conflict'),
    )
    const { find } = await open(autopilot({ actions: [action()] }))

    await find('autopilot-undo').trigger('click')
    await flushPromises()

    expect(find('autopilot-failure').text()).toBe('This has already been taken back.')
  })
})
