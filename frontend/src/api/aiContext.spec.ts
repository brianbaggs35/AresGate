import * as client from '@/api/client'
import { fetchNetworkContext, previewNetworkContext, saveNetworkContext } from '@/api/aiContext'

describe('the network context API', () => {
  it('reads, keeps and previews the notes', async () => {
    const get = vi.spyOn(client, 'apiGet').mockResolvedValue({})
    const put = vi.spyOn(client, 'apiPut').mockResolvedValue({})
    const post = vi.spyOn(client, 'apiPost').mockResolvedValue({})

    await fetchNetworkContext()
    await saveNetworkContext('The NAS backs up.', 'token')
    await previewNetworkContext('The NAS backs up.', 'token')

    expect(get).toHaveBeenCalledWith('/ai/network-context')
    expect(put).toHaveBeenCalledWith('/ai/network-context', { text: 'The NAS backs up.' }, 'token')
    expect(post).toHaveBeenCalledWith(
      '/ai/network-context/preview',
      { text: 'The NAS backs up.' },
      'token',
    )
  })
})
