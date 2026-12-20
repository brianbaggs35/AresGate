import type { IncidentRequest } from '../support'
import { expect, expectAccessible, test } from '../support'

// This spec runs on a computer and on a phone, since it has no suffix.
const SCANNER = '8.8.4.10'
const ATTACKER = '8.8.5.11'

/** A sweep of a few ports, as the whole internet does all day. */
const SWEEP = (address: string): IncidentRequest => ({
  address,
  severity: 'low',
  programs: ['opnsense'],
  signals: 6,
  scan: true,
  ports: [22, 80, 443],
  minutes_ago: 20,
})

test.describe('Known scanners', () => {
  test('is a place of its own, and has nothing to show before anything scanned', async ({
    page,
    scanners,
  }) => {
    await scanners.goto()

    await expect(page).toHaveTitle('Threats · AresGate')
    await expect(scanners.heading).toHaveText('Known scanners')
    await expect(scanners.empty).toContainText('No address has been seen scanning yet')
    await expect(scanners.setAside).toContainText('0 incidents')
  })

  test('lists what was learned, and marks what a scanner only scanned on the incidents', async ({
    page,
    harness,
    scanners,
  }) => {
    await harness.createIncidents([SWEEP(SCANNER), SWEEP(ATTACKER)])
    await harness.createScanners([
      { address: SCANNER },
      { address: ATTACKER, status: 'turned', escalations: 1 },
    ])

    await scanners.goto()

    await expect(scanners.cards).toHaveCount(2)
    await expect(scanners.list('scanner')).toHaveText('Scanner 1')
    await expect(scanners.list('turned')).toHaveText('Scanned, then attacked 1')
    await expect(scanners.card(SCANNER)).toContainText('7 incidents of only scanning on 4 days')
    await expect(scanners.setAside).toContainText('1 incident')

    await page.goto('/incidents')
    await expect(page.getByTestId('nature-chip-scanner')).toHaveCount(1)
  })

  test('says what a scanner is on its incident, and lets the owner keep its alerts loud', async ({
    page,
    harness,
    scanners,
  }) => {
    await harness.createIncidents([SWEEP(SCANNER)])
    await harness.createScanners([{ address: SCANNER }])
    await page.goto('/incidents')
    await page.getByTestId('incident').first().click()

    await expect(page.getByTestId('nature-chip-scanner')).toHaveText('Scanner')
    await expect(page.getByTestId('probe-status')).toHaveText('Scanner')
    await page.getByTestId('probe-loud').click()

    await expect(page.getByTestId('probe-status')).toHaveText('Kept loud')
    await expect(page.getByTestId('nature-chip-scanner')).toHaveCount(0)
    await scanners.goto()
    await expect(scanners.card(SCANNER)).toContainText('You said to keep its alerts loud.')
  })

  test('takes the owner’s word that an address is a scanner, and takes it back', async ({
    harness,
    scanners,
  }) => {
    await harness.createScanners([
      { address: SCANNER, status: 'watching', scans: 1, days: 1, ports: 1 },
    ])
    await scanners.goto()
    const card = scanners.card(SCANNER)

    await card.getByTestId('scanner-call-scanner').click()
    await expect(card.getByTestId('scanner-status')).toHaveText('Scanner')
    await expect(card).toContainText('You said it is a scanner.')

    await card.getByTestId('scanner-take-back').click()
    await expect(card.getByTestId('scanner-status')).toHaveText('Watching')
  })

  test('finds an address by what is typed of it', async ({ harness, scanners }) => {
    await harness.createScanners([{ address: SCANNER }, { address: ATTACKER }])
    await scanners.goto()
    await expect(scanners.cards).toHaveCount(2)

    await scanners.search.fill('8.8.5')

    await expect(scanners.cards).toHaveCount(1)
    await expect(scanners.card(ATTACKER)).toBeVisible()
  })

  test('has no WCAG 2.2 AA problems', async ({ page, harness, scanners }) => {
    await harness.createIncidents([SWEEP(SCANNER)])
    await harness.createScanners([{ address: SCANNER }, { address: ATTACKER, status: 'turned' }])
    await scanners.goto()
    await expect(scanners.cards).toHaveCount(2)

    await expectAccessible(page)
  })
})
