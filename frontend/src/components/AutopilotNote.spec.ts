import AutopilotNote from '@/components/AutopilotNote.vue'
import { mountWithPlugins } from '@/test/mount'

describe('AutopilotNote', () => {
  it('says what is overridden and leads to Autopilot', async () => {
    const { wrapper } = await mountWithPlugins(AutopilotNote, {
      props: { words: 'nothing waits for you.' },
    })

    expect(wrapper.text()).toContain('Autopilot is on, so nothing waits for you.')
    expect(wrapper.find('a').attributes('href')).toBe('/settings/autopilot')
  })
})
