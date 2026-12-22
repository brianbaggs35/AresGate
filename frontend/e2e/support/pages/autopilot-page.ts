import type { Locator, Page } from '@playwright/test'

/** The settings page for Autopilot: the switch and what it has tidied. */
export class AutopilotPage {
  readonly switch: Locator
  readonly card: Locator
  readonly noAi: Locator
  readonly none: Locator
  readonly actions: Locator
  readonly undo: Locator
  readonly undone: Locator

  constructor(private readonly page: Page) {
    this.switch = page.getByTestId('autopilot-switch').getByRole('checkbox')
    this.card = page.getByTestId('autopilot-card')
    this.noAi = page.getByTestId('autopilot-no-ai')
    this.none = page.getByTestId('autopilot-none')
    this.actions = page.getByTestId('autopilot-action')
    this.undo = page.getByTestId('autopilot-undo')
    this.undone = page.getByTestId('autopilot-undone')
  }

  async goto(): Promise<void> {
    await this.page.goto('/settings/autopilot')
  }
}
