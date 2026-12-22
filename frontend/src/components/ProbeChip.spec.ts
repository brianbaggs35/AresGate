import ProbeChip from '@/components/ProbeChip.vue'
import { mountWithPlugins } from '@/test/mount'

describe('ProbeChip', () => {
  it('says it is a scanner, in a word and with what it means', async () => {
    const { wrapper } = await mountWithPlugins(ProbeChip, { props: { nature: 'scanner' } })

    const chip = wrapper.find('[data-test="nature-chip-scanner"]')
    expect(chip.text()).toBe('Scanner')
    expect(chip.attributes('title')).toContain('set aside as background')
  })

  it('says it is an attack', async () => {
    const { wrapper } = await mountWithPlugins(ProbeChip, { props: { nature: 'attack' } })

    expect(wrapper.find('[data-test="nature-chip-attack"]').text()).toBe('Attack')
  })

  it('says it is an attack by an address that scanned first', async () => {
    const { wrapper } = await mountWithPlugins(ProbeChip, { props: { nature: 'turned' } })

    expect(wrapper.find('[data-test="nature-chip-turned"]').text()).toBe('Scanned, then attacked')
  })

  it('says when an incident only knocked', async () => {
    const { wrapper } = await mountWithPlugins(ProbeChip, { props: { nature: 'knocking' } })

    expect(wrapper.find('[data-test="nature-chip-knocking"]').text()).toBe('Knocking only')
  })
})
