import { describe, expect, it } from 'vitest'
import { VSwitch } from 'vuetify/components'

import ThreatNoiseCard from '@/components/ThreatNoiseCard.vue'
import { mountWithPlugins } from '@/test/mount'

describe('ThreatNoiseCard', () => {
  it('shows whether knocking is set aside and says when it is changed', async () => {
    const { wrapper } = await mountWithPlugins(ThreatNoiseCard, { props: { modelValue: true } })
    const toggle = wrapper.findComponent(VSwitch)

    expect(toggle.props('modelValue')).toBe(true)
    toggle.vm.$emit('update:modelValue', false)

    expect(wrapper.emitted('update:modelValue')).toEqual([[false]])
  })
})
