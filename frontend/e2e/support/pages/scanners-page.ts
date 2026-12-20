import type { Locator, Page } from '@playwright/test'

/** The page of the addresses that scan the network, and what AresGate has learned of each. */
export class ScannersPage {
  readonly heading: Locator
  readonly cards: Locator
  readonly empty: Locator
  readonly setAside: Locator
  readonly search: Locator
  readonly failure: Locator

  constructor(private readonly page: Page) {
    this.heading = page.getByTestId('page-heading')
    this.cards = page.getByTestId('scanner-status')
    this.empty = page.getByTestId('scanners-empty')
    this.setAside = page.getByTestId('scanners-set-aside')
    this.search = page.getByTestId('scanners-search').locator('input')
    this.failure = page.getByTestId('scanners-failure')
  }

  async goto(): Promise<void> {
    await this.page.goto('/threats/scanners')
  }

  /** A list of the page, whose button says how many are in it. */
  list(name: 'all' | 'turned' | 'scanner' | 'watching' | 'loud'): Locator {
    return this.page.getByTestId(`scanners-list-${name}`)
  }

  /** The card of an address. */
  card(address: string): Locator {
    return this.page.getByTestId(`scanner-${address}`)
  }
}
