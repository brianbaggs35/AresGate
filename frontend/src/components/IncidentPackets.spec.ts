import * as incidentsApi from '@/api/incidents'
import { ApiError } from '@/api/client'
import IncidentPackets from '@/components/IncidentPackets.vue'
import { incidentCapture } from '@/test/captures'
import { flushPromises, mountWithPlugins } from '@/test/mount'

async function open(found: incidentsApi.IncidentCapture[] | Error) {
  const fetch = vi.spyOn(incidentsApi, 'fetchIncidentPackets')
  if (found instanceof Error) fetch.mockRejectedValue(found)
  else fetch.mockResolvedValue(found)
  const mounted = await mountWithPlugins(IncidentPackets, {
    props: { incidentId: 12 },
    signedIn: 'admin',
    withApp: true,
  })
  await flushPromises()
  return { ...mounted, fetch }
}

describe('IncidentPackets', () => {
  it('shows the packets caught for the incident, with the latest capture open', async () => {
    const { wrapper, fetch } = await open([
      incidentCapture({ id: 2, taken_at: '2026-11-14T10:25:00Z' }),
      incidentCapture({ id: 1 }),
    ])

    expect(fetch).toHaveBeenCalledWith(12)
    expect(wrapper.findAll('[data-test="packets-capture"]')).toHaveLength(2)
    expect(wrapper.findAll('[data-test="capture-summary"]')).toHaveLength(1)
    expect(wrapper.find('[data-test="capture-summary"]').text()).toContain('45.33.1.7')
    expect(wrapper.findAll('[data-test="capture-packet"]')).toHaveLength(3)
  })

  it('says how many packets a capture held', async () => {
    const { wrapper } = await open([incidentCapture({ total: 1 })])

    expect(wrapper.find('[data-test="packets-capture"]').text()).toContain('1 packet')
  })

  it('shows nothing for an incident that was not captured', async () => {
    const { wrapper } = await open([])

    expect(wrapper.find('[data-test="packets-card"]').exists()).toBe(false)
  })

  it('leaves the page as it was when it cannot ask', async () => {
    const { wrapper } = await open(new ApiError(0, "Can't reach AresGate.", 'offline'))

    expect(wrapper.find('[data-test="packets-card"]').exists()).toBe(false)
  })
})
