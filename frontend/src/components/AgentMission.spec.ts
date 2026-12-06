import * as agentsApi from '@/api/agents'
import { ApiError } from '@/api/client'
import AgentMission from '@/components/AgentMission.vue'
import { agent, attention, briefing } from '@/test/agents'
import { flushPromises, mountWithPlugins } from '@/test/mount'

async function show(props: Partial<InstanceType<typeof AgentMission>['$props']> = {}) {
  const mounted = await mountWithPlugins(AgentMission, {
    props: { agents: [agent()], attention: [], total: 0, briefing: null, ...props },
    signedIn: 'admin',
    withApp: true,
  })
  const find = (selector: string) => mounted.wrapper.find(`[data-test="${selector}"]`)
  return { ...mounted, find }
}

describe('AgentMission', () => {
  it('says all is quiet when nothing needs the owner', async () => {
    const { find } = await show()

    expect(find('mission-line').text()).toBe('All quiet: nothing needs you')
    expect(find('mission-needs').exists()).toBe(false)
    expect(find('mission-briefing').exists()).toBe(false)
    expect(find('mission-more').exists()).toBe(false)
  })

  it('says how many agents are at work when nothing needs the owner but they are going', async () => {
    const { find } = await show({
      agents: [agent({ state: 'running' }), agent({ state: 'queued' })],
    })

    expect(find('mission-line').text()).toBe('2 agents at work')
  })

  it('says one agent in the singular', async () => {
    const { find } = await show({ agents: [agent({ state: 'running' })] })

    expect(find('mission-line').text()).toBe('1 agent at work')
  })

  it('names what needs the owner, with the agent, how serious and where to look', async () => {
    const { wrapper, find } = await show({
      attention: [
        attention(),
        attention({
          title: 'Odd logins',
          status: 'ongoing',
          severity: 'medium',
          agent_id: 5,
          action: '',
        }),
      ],
      total: 2,
      agents: [agent({ state: 'running' })],
    })

    expect(find('mission-line').text()).toBe('2 things need you · 1 agent at work')
    const needs = wrapper.findAll('[data-test="mission-need"]')
    expect(needs).toHaveLength(2)
    expect(needs[0]!.text()).toContain('A scan got further than usual')
    expect(needs[0]!.text()).toContain('Night watch')
    expect(needs[0]!.text()).not.toContain('still open')
    expect(needs[0]!.find('[data-test="mission-action"]').text()).toBe(
      'Close port 22 on the router.',
    )
    expect(needs[1]!.find('[data-test="mission-action"]').exists()).toBe(false)
    expect(needs[0]!.attributes('href')).toBe('/agents/3')
    expect(needs[1]!.text()).toContain('still open')
    expect(needs[1]!.attributes('href')).toBe('/agents/5')
  })

  it('says one thing in the singular and how many more there are than shown', async () => {
    const { find } = await show({ attention: [attention()], total: 4 })

    expect(find('mission-line').text()).toBe('4 things need you')
    expect(find('mission-more').text()).toBe("And 3 more in the agents' latest runs.")
    const single = await show({ attention: [attention()], total: 1 })
    expect(single.find('mission-line').text()).toBe('1 thing needs you')
  })

  it('shows the latest briefing and where it came from', async () => {
    const { find } = await show({ briefing: briefing() })

    expect(find('briefing-text').text()).toContain('Nothing needs you today.')
    expect(find('briefing-link').text()).toBe('Morning briefing')
    expect(find('briefing-link').attributes('href')).toBe('/agents/4')
  })

  describe('clearing a finding', () => {
    const incidents = [
      { kind: 'incident', key: '4', label: 'Incident 4' },
      { kind: 'incident', key: '5', label: 'Incident 5' },
      { kind: 'device', key: '9', label: 'Cam' },
    ]
    const inDialog = (selector: string) => document.querySelector<HTMLElement>(selector)

    function review(result: Partial<agentsApi.Reviewed> = {}) {
      return vi
        .spyOn(agentsApi, 'reviewFinding')
        .mockResolvedValue({ decision: 'safe', incidents: 0, verdicts: 0, ...result })
    }

    it('verifies a finding and tells whoever shows it', async () => {
      const call = review({ decision: 'verified' })
      const { wrapper, find } = await show({ attention: [attention()], total: 1 })

      await find('mission-verify').trigger('click')
      await flushPromises()

      expect(call).toHaveBeenCalledWith(
        3,
        'A scan got further than usual',
        'verified',
        false,
        expect.any(String),
      )
      await vi.waitFor(() => {
        expect(wrapper.findComponent(AgentMission).emitted('reviewed')).toBeDefined()
      })
      expect(wrapper.findComponent(AgentMission).emitted('reviewed')).toEqual([
        ['"A scan got further than usual" is cleared as verified.'],
      ])
    })

    it('marks a finding that names no incident safe at once', async () => {
      const call = review()
      const { wrapper, find } = await show({
        attention: [attention({ cites: [incidents[2]!] })],
        total: 1,
      })

      await find('mission-safe').trigger('click')
      await flushPromises()

      expect(call).toHaveBeenCalledWith(
        3,
        'A scan got further than usual',
        'safe',
        false,
        expect.any(String),
      )
      expect(inDialog('[data-test="confirm-dialog"]')).toBeNull()
      await vi.waitFor(() => {
        expect(wrapper.findComponent(AgentMission).emitted('reviewed')).toHaveLength(1)
      })
    })

    it('asks first when the finding names incidents, and marks only it safe by default', async () => {
      const call = review()
      const { find } = await show({ attention: [attention({ cites: incidents })], total: 1 })

      await find('mission-safe').trigger('click')
      await flushPromises()

      expect(inDialog('[data-test="confirm-dialog"]')).not.toBeNull()
      expect(inDialog('[data-test="mission-safe-about"]')?.textContent).toContain(
        'A scan got further than usual',
      )
      expect(inDialog('.v-checkbox')?.textContent).toContain('the 2 incidents it names')
      expect(call).not.toHaveBeenCalled()
      inDialog('[data-test="confirm-accept"]')?.click()
      await flushPromises()

      expect(call).toHaveBeenCalledWith(
        3,
        'A scan got further than usual',
        'safe',
        false,
        expect.any(String),
      )
    })

    it('marks what the finding names safe too when that is chosen, and says how many', async () => {
      const call = review({ incidents: 2, verdicts: 2 })
      const { wrapper, find } = await show({
        attention: [attention({ cites: incidents })],
        total: 1,
      })

      await find('mission-safe').trigger('click')
      await flushPromises()
      inDialog('[data-test="mission-related"] input')?.click()
      await flushPromises()
      inDialog('[data-test="confirm-accept"]')?.click()
      await flushPromises()

      expect(call).toHaveBeenCalledWith(
        3,
        'A scan got further than usual',
        'safe',
        true,
        expect.any(String),
      )
      await vi.waitFor(() => {
        expect(wrapper.findComponent(AgentMission).emitted('reviewed')).toBeDefined()
      })
      expect(wrapper.findComponent(AgentMission).emitted('reviewed')).toEqual([
        [
          '"A scan got further than usual" is cleared as safe. 2 incidents were marked not suspicious.',
        ],
      ])
    })

    it('says one incident in the singular', async () => {
      review({ incidents: 1, verdicts: 1 })
      const { wrapper, find } = await show({
        attention: [attention({ cites: [incidents[0]!] })],
        total: 1,
      })

      await find('mission-safe').trigger('click')
      await flushPromises()
      expect(inDialog('.v-checkbox')?.textContent).toContain('the incident it names')
      inDialog('[data-test="confirm-accept"]')?.click()
      await flushPromises()

      await vi.waitFor(() => {
        expect(wrapper.findComponent(AgentMission).emitted('reviewed')).toBeDefined()
      })
      expect(wrapper.findComponent(AgentMission).emitted('reviewed')?.[0]?.[0]).toContain(
        '1 incident was marked',
      )
    })

    it('leaves the finding and says why when it could not be cleared', async () => {
      vi.spyOn(agentsApi, 'reviewFinding').mockRejectedValue(
        new ApiError(404, 'That finding is no longer reported.', 'not_found'),
      )
      const { wrapper, find } = await show({ attention: [attention()], total: 1 })

      await find('mission-verify').trigger('click')
      await flushPromises()

      expect(find('mission-problem').text()).toContain('no longer reported')
      expect(wrapper.findComponent(AgentMission).emitted('reviewed')).toBeUndefined()
    })
  })
})
