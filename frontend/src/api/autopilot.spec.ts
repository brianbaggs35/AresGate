import { fetchAutopilot, saveAutopilot, undoAutopilot } from '@/api/autopilot'
import * as client from '@/api/client'

describe('autopilot api', () => {
  it('asks whether it is on and what it has done', async () => {
    const get = vi.spyOn(client, 'apiGet').mockResolvedValue({ enabled: false })

    await expect(fetchAutopilot()).resolves.toEqual({ enabled: false })
    expect(get).toHaveBeenCalledWith('/autopilot')
  })

  it('turns it on with the sign-in token', async () => {
    const put = vi.spyOn(client, 'apiPut').mockResolvedValue({ enabled: true })

    await saveAutopilot(true, 'a-token')

    expect(put).toHaveBeenCalledWith('/autopilot', { enabled: true }, 'a-token')
  })

  it('takes one thing back', async () => {
    const post = vi.spyOn(client, 'apiPost').mockResolvedValue({ id: 3 })

    await undoAutopilot(3, 'a-token')

    expect(post).toHaveBeenCalledWith('/autopilot/actions/3/undo', undefined, 'a-token')
  })
})
