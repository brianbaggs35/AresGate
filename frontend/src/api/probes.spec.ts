import * as client from '@/api/client'
import { callProbe, fetchProbes } from '@/api/probes'
import { probe, probePage } from '@/test/probes'

describe('scanners API', () => {
  it('asks for a page of addresses, with what to look for', async () => {
    const answer = probePage()
    const get = vi.spyOn(client, 'apiGet').mockResolvedValue(answer)

    await expect(fetchProbes()).resolves.toBe(answer)
    await fetchProbes({ status: 'turned', q: '45.33.', limit: 5, offset: 10 })

    expect(get).toHaveBeenNthCalledWith(1, '/probes?limit=25&offset=0')
    expect(get).toHaveBeenNthCalledWith(2, '/probes?status=turned&q=45.33.&limit=5&offset=10')
  })

  it('says what is made of an address, or takes it back', async () => {
    const answer = probe({ owner_call: 'loud' })
    const put = vi.spyOn(client, 'apiPut').mockResolvedValue(answer)

    await expect(callProbe('2001:db8::1', 'loud', 'a-token')).resolves.toBe(answer)
    await callProbe('45.33.32.156', null, 'a-token')

    expect(put).toHaveBeenNthCalledWith(
      1,
      '/probes/2001%3Adb8%3A%3A1/call',
      { call: 'loud' },
      'a-token',
    )
    expect(put).toHaveBeenNthCalledWith(2, '/probes/45.33.32.156/call', { call: null }, 'a-token')
  })
})
