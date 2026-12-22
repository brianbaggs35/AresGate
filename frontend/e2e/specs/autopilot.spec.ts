import type { IncidentRequest } from '../support'
import { expect, expectAccessible, test } from '../support'

// This spec runs on a computer and on a phone, since it has no suffix.
/** Something minor that nothing has touched for days: there to be tidied. */
const OLD: IncidentRequest = { address: '8.8.4.10', severity: 'low', idle_days: 5 }

test.describe('Autopilot', () => {
  test('is off until it is turned on, and is first among the settings', async ({
    page,
    settings,
    autopilot,
  }) => {
    await settings.goto()
    await page.getByTestId('settings-nav-autopilot').click()

    await expect(page).toHaveURL('/settings/autopilot')
    await expect(autopilot.switch).not.toBeChecked()
    await expect(autopilot.none).toHaveText('Nothing yet.')
    await expectAccessible(page)
  })

  test('tidies what has gone quiet once it is on, and takes it back', async ({
    page,
    harness,
    autopilot,
    threats,
  }) => {
    await harness.createIncidents([OLD])
    await threats.goto()
    await page.getByTestId('autopilot-link').click()

    // The switch shows what is kept, so it moves once the server has answered.
    await autopilot.switch.click()
    await expect(autopilot.noAi).toContainText('AI is off, so only the tidying happens.')
    const report = await harness.runAutopilot()
    expect(report.closed).toBe(1)

    await autopilot.goto()
    await expect(autopilot.actions).toHaveCount(1)
    await expect(autopilot.actions.first()).toContainText('nothing had touched for days')
    await expectAccessible(page)

    await autopilot.undo.first().click()
    await expect(autopilot.undone).toHaveText('Taken back')
    expect((await harness.runAutopilot()).closed).toBe(0)
  })

  test('says on the settings it overrides that it is on', async ({ page, autopilot }) => {
    await autopilot.goto()
    await autopilot.switch.click()
    await expect(autopilot.switch).toBeChecked()

    await page.goto('/settings/review')

    await expect(page.getByTestId('autopilot-note')).toContainText('no decision waits for you')
  })
})
