import { VChip, VTextarea } from 'vuetify/components'

import * as api from '@/api/aiContext'
import { ApiError } from '@/api/client'
import NetworkContextCard from '@/components/NetworkContextCard.vue'
import { flushPromises, mountWithPlugins } from '@/test/mount'

const offline = () => new ApiError(0, "Can't reach AresGate.", 'offline')
const kept = (text = ''): api.NetworkContext => ({ text, max_length: 4000, updated_at: null })

async function open(answer: api.NetworkContext | Error = kept()) {
  const fetchIt = vi.spyOn(api, 'fetchNetworkContext')
  if (answer instanceof Error) fetchIt.mockRejectedValueOnce(answer).mockResolvedValue(kept())
  else fetchIt.mockResolvedValue(answer)
  const save = vi
    .spyOn(api, 'saveNetworkContext')
    .mockImplementation((text) => Promise.resolve(kept(text.trim())))
  const preview = vi.spyOn(api, 'previewNetworkContext')
  const mounted = await mountWithPlugins(NetworkContextCard, { signedIn: 'admin' })
  await flushPromises()
  const find = (selector: string) => mounted.wrapper.find(`[data-test="${selector}"]`)
  const area = () => mounted.wrapper.findComponent(VTextarea)
  const type = async (text: string) => {
    area().vm.$emit('update:modelValue', text)
    await flushPromises()
  }
  const press = async (selector: string) => {
    await find(selector).trigger('click')
    await flushPromises()
  }
  const submit = async () => {
    await mounted.wrapper.find('form').trigger('submit')
    await flushPromises()
  }
  return { ...mounted, fetchIt, save, preview, find, area, type, press, submit }
}

describe('NetworkContextCard', () => {
  it('shows what is kept, with nothing to save', async () => {
    const { area, find } = await open(kept('The NAS backs up.'))

    expect(area().props('modelValue')).toBe('The NAS backs up.')
    expect(find('network-context-save').attributes('disabled')).toBeDefined()
    expect(find('network-context-discard').exists()).toBe(false)
  })

  it('says why it could not be loaded, and tries again', async () => {
    const { find, area, press } = await open(offline())

    expect(find('network-context-error').text()).toContain("Can't reach AresGate.")
    await press('retry')

    expect(area().exists()).toBe(true)
  })

  it('saves what was typed, and says so until it is changed again', async () => {
    const { type, submit, save, find, area } = await open()

    await type('Cameras are on VLAN 30.  ')
    await submit()

    expect(save).toHaveBeenCalledWith('Cameras are on VLAN 30.  ', 'a-security-token')
    expect(area().props('modelValue')).toBe('Cameras are on VLAN 30.')
    expect(find('network-context-saved').text()).toBe(
      'Saved. It is used from the next question on.',
    )

    await type('Other words.')
    expect(find('network-context-saved').text()).toBe('')
  })

  it('says why it could not be saved, and keeps what was typed', async () => {
    const { type, submit, save, find, area } = await open()
    save.mockRejectedValue(offline())

    await type('Something.')
    await submit()

    expect(find('network-context-failure').text()).toBe("Can't reach AresGate.")
    expect(area().props('modelValue')).toBe('Something.')
  })

  it('goes back to what is kept', async () => {
    const { type, press, area } = await open(kept('Kept.'))

    await type('Typed.')
    await press('network-context-discard')

    expect(area().props('modelValue')).toBe('Kept.')
  })

  it('starts a topic below what is already written', async () => {
    const { wrapper, area } = await open()
    const chips = () => wrapper.findAllComponents(VChip)

    await chips()[0]?.trigger('click')
    expect(area().props('modelValue')).toBe('Devices:\n- The NAS runs the backups.')

    await chips()[1]?.trigger('click')
    expect(area().props('modelValue')).toContain('backups.\n\nExpected:\n- ')
  })

  it('shows what the provider would read, until the words change', async () => {
    const { type, press, preview, find } = await open()
    preview.mockResolvedValue({ text: 'HOST_1 is the NAS.', level: 'balanced', provider: 'OpenAI' })

    await type('192.168.1.5 is the NAS.')
    await press('network-context-show')

    expect(preview).toHaveBeenCalledWith('192.168.1.5 is the NAS.', 'a-security-token')
    expect(find('network-context-preview').text()).toContain('As OpenAI would read it (Balanced):')
    expect(find('network-context-preview').find('pre').text()).toBe('HOST_1 is the NAS.')

    await type('Changed.')
    expect(find('network-context-preview').exists()).toBe(false)
  })

  it('speaks of a hosted provider when none is chosen, and of nothing when nothing is left', async () => {
    const { type, press, preview, find } = await open()
    preview.mockResolvedValueOnce({ text: 'x', level: 'strict', provider: null })
    preview.mockResolvedValueOnce({ text: '', level: 'strict', provider: null })

    await type('x')
    await press('network-context-show')
    expect(find('network-context-preview').text()).toContain(
      'As a hosted provider would read it (Strict):',
    )

    await press('network-context-show')
    expect(find('network-context-preview').text()).toBe('Nothing would be sent.')
  })

  it('drops a preview of words that have changed since it was asked for', async () => {
    const { type, press, preview, find } = await open()
    let answer: (value: api.NetworkContextPreview) => void = () => {}
    preview.mockReturnValue(new Promise((resolve) => (answer = resolve)))

    await type('One.')
    await press('network-context-show')
    await type('Two.')
    answer({ text: 'One.', level: 'balanced', provider: null })
    await flushPromises()

    expect(find('network-context-preview').exists()).toBe(false)
  })

  it('says why there is no preview', async () => {
    const { type, press, preview, find } = await open()
    preview.mockRejectedValue(offline())

    await type('x')
    await press('network-context-show')

    expect(find('network-context-failure').text()).toBe("Can't reach AresGate.")
  })
})
