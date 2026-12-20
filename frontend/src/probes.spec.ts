import { NATURE, PROBE_STATUS, ownerSaid, scanSummary } from '@/probes'
import { probe } from '@/test/probes'

describe('what an incident is as far as scanners go', () => {
  it('has a word, a color and a meaning for each, so it never rests on color', () => {
    for (const look of Object.values(NATURE)) {
      expect(look.label).not.toBe('')
      expect(look.meaning).not.toBe('')
    }
    expect(NATURE.scanner.label).toBe('Scanner')
    expect(NATURE.turned.label).toBe('Scanned, then attacked')
  })
})

describe('the standing of an address', () => {
  it('has a word and a meaning for each', () => {
    expect(Object.keys(PROBE_STATUS)).toEqual(['watching', 'scanner', 'turned', 'loud'])
    expect(PROBE_STATUS.loud.label).toBe('Kept loud')
  })
})

describe('scanSummary', () => {
  it('says how often, over how many days and ports', () => {
    expect(scanSummary(probe())).toBe('7 incidents of only scanning on 4 days, across 33 ports')
  })

  it('says it in the singular, and what else it did', () => {
    expect(scanSummary(probe({ scans: 1, days: 1, ports: 1, others: 2 }))).toBe(
      '1 incident of only scanning on 1 day, across 1 port, and 2 incidents of something else',
    )
  })
})

describe('ownerSaid', () => {
  it('says what the owner said, or nothing', () => {
    expect(ownerSaid(probe())).toBeNull()
    expect(ownerSaid(probe({ owner_call: 'scanner' }))).toBe('You said it is a scanner.')
    expect(ownerSaid(probe({ owner_call: 'loud' }))).toBe('You said to keep its alerts loud.')
  })
})
