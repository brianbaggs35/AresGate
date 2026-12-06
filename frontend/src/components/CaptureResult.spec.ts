import CaptureResult from '@/components/CaptureResult.vue'
import { capture } from '@/test/captures'
import { mountWithPlugins } from '@/test/mount'

describe('CaptureResult', () => {
  it('says what a capture held, and what it left out', async () => {
    const { wrapper } = await mountWithPlugins(CaptureResult, {
      props: { capture: capture({ total: 900, skipped: 1, cut: true }) },
    })

    expect(wrapper.find('[data-test="capture-notes"]').text()).toBe(
      "The first 3 are listed. ntopng sent more than AresGate reads, so the end is missing. 1 frame is neither IP nor ARP and isn't shown.",
    )
  })
})
