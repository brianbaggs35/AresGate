import { test as base, type BrowserContext, type Page } from '@playwright/test'

import { addWebCoverage, coverageEnabled } from './coverage'
import { Harness, readJson, type BaselineData } from './harness'
import { ActivityPage } from './pages/activity-page'
import { AgentSettingsPage } from './pages/agent-settings-page'
import { AgentsPage } from './pages/agents-page'
import { AiSettingsPage } from './pages/ai-settings-page'
import { AiUsagePage } from './pages/ai-usage-page'
import { AlertsPage } from './pages/alerts-page'
import { AssetPage } from './pages/asset-page'
import { AssetsPage } from './pages/assets-page'
import { AssistantPage } from './pages/assistant-page'
import { AssistantPanelPage } from './pages/assistant-panel-page'
import { AppShell } from './pages/app-shell'
import { DataPage } from './pages/data-page'
import { DevicePage, DevicesPage } from './pages/devices-page'
import { BaselinesPage } from './pages/baselines-page'
import { FlowPage } from './pages/flow-page'
import { IncidentPage } from './pages/incident-page'
import { IncidentResponsePage } from './pages/incident-response-page'
import { AutopilotPage } from './pages/autopilot-page'
import { RetentionSettingsPage } from './pages/retention-settings-page'
import { ClearedPage } from './pages/cleared-page'
import { ScannersPage } from './pages/scanners-page'
import { ReviewPage, ReviewSettingsPage } from './pages/review-page'
import { IncidentsPage } from './pages/incidents-page'
import { IntegrationPage } from './pages/integration-page'
import { InterfacesPage } from './pages/interfaces-page'
import { IntegrationsPage } from './pages/integrations-page'
import { LogsPage } from './pages/logs-page'
import { DashboardPage } from './pages/dashboard-page'
import { SecurityPage } from './pages/security-page'
import { SettingsPage } from './pages/settings-page'
import { NoiseFiltersPage } from './pages/noise-filters-page'
import { KindPage, KindsPage, ThreatSettingsPage, ThreatsPage } from './pages/threats-page'
import { SetupPage } from './pages/setup-page'
import { SignInPage } from './pages/sign-in-page'
import { SignInsPage } from './pages/sign-ins-page'
import { StatusPage } from './pages/status-page'
import { VerdictsPage } from './pages/verdicts-page'
import { VirtualAuthenticator } from './virtual-authenticator'

export interface AresGateFixtures {
  /** The logo and the theme switcher that every page has. */
  shell: AppShell
  dashboard: DashboardPage
  /** The list of incidents, and the page for one. */
  incidents: IncidentsPage
  incident: IncidentPage
  incidentResponse: IncidentResponsePage
  /** Every event that was collected, and the sheet that opens one. */
  logs: LogsPage
  integrations: IntegrationsPage
  integration: IntegrationPage
  /** The parts of the network, and the page of one. */
  interfaces: InterfacesPage
  signIn: SignInPage
  setup: SetupPage
  /** The account settings page: the password, passkeys and two-step verification. */
  security: SecurityPage
  settings: SettingsPage
  signIns: SignInsPage
  activity: ActivityPage
  /** The settings page for how long data is kept. */
  data: DataPage
  /** The settings page for which AI AresGate may ask. */
  aiSettings: AiSettingsPage
  /** The settings page for what AI took and cost. */
  aiUsage: AiUsagePage
  /** The agents, and the page of one. */
  agents: AgentsPage
  /** Settings > Agents. */
  agentSettings: AgentSettingsPage
  /** The chat with the assistant. */
  assistant: AssistantPage
  /** The assistant's panel, which opens over any page. */
  assistantPanel: AssistantPanelPage
  /** Where alerts are sent. */
  alerts: AlertsPage
  /** The devices the connected programs can see, as one list. */
  assets: AssetsPage
  /** The page of one asset: what it is, how it has been listed, and what it did. */
  asset: AssetPage
  /** Every address that took part in a connection the connected programs reported. */
  devices: DevicesPage
  /** Network Flow: where the traffic goes, as paths and a timeline. */
  flow: FlowPage
  /** Baselines: what is learned is normal, and the places a device talks to. */
  baselines: BaselinesPage
  /** The page of one of them: the connections to it and from it, and what is known of it. */
  device: DevicePage
  status: StatusPage
  /** What the AI decided, for the owner to agree or disagree with, and how much of it waits. */
  cleared: ClearedPage
  scanners: ScannersPage
  review: ReviewPage
  reviewSettings: ReviewSettingsPage
  /** The settings page for how long data is kept and how big the database may get. */
  retentionSettings: RetentionSettingsPage
  /** The settings page that lists the verdicts that were given. */
  verdicts: VerdictsPage
  /** The settings page for what is set aside without a verdict, and how sure it has to be. */
  noiseFilters: NoiseFiltersPage
  /** The threats, the kinds of incident that are background, and one kind. */
  threats: ThreatsPage
  kinds: KindsPage
  kind: KindPage
  /** The settings page for how a threat is told from background. */
  threatSettings: ThreatSettingsPage
  /** The settings page for letting AresGate run itself. */
  autopilot: AutopilotPage
  /** The passkey device every page has, which unlocks itself. Chromium only. */
  authenticator: VirtualAuthenticator
  /** Whether the page starts signed in as the baseline account, as most pages need. */
  signedIn: boolean
  /**
   * Signs in as the baseline account from another browser, with its own cookies and the user
   * agent given, and returns that browser's page. Each is closed when the test ends.
   */
  signInElsewhere: (userAgent: string) => Promise<Page>
  /** Puts the database back to the baseline before every test, so none depends on another. */
  freshDatabase: undefined
  /** Collects the web app's coverage in Chromium, for every test. */
  webCoverage: undefined
}

export interface AresGateWorkerFixtures {
  /** Calls to the test server's harness: fixtures, factories and row counts. */
  harness: Harness
  /** What the baseline holds. */
  baseline: BaselineData
}

export const test = base.extend<AresGateFixtures, AresGateWorkerFixtures>({
  harness: [
    async ({ playwright }, use, workerInfo) => {
      const { baseURL } = workerInfo.project.use
      if (!baseURL) throw new Error('playwright.config.ts needs a baseURL')
      const harness = await Harness.connect(baseURL, playwright.request)
      await use(harness)
      await harness.dispose()
    },
    { scope: 'worker' },
  ],

  baseline: [
    async ({ harness }, use) => {
      await use(await harness.describe())
    },
    { scope: 'worker' },
  ],

  freshDatabase: [
    async ({ harness }, use) => {
      await harness.clean()
      await use(undefined)
    },
    { auto: true },
  ],

  shell: async ({ page }, use) => {
    await use(new AppShell(page))
  },

  dashboard: async ({ page }, use) => {
    await use(new DashboardPage(page))
  },

  incidents: async ({ page }, use) => {
    await use(new IncidentsPage(page))
  },

  incident: async ({ page }, use) => {
    await use(new IncidentPage(page))
  },

  incidentResponse: async ({ page }, use) => {
    await use(new IncidentResponsePage(page))
  },

  logs: async ({ page }, use) => {
    await use(new LogsPage(page))
  },

  integrations: async ({ page }, use) => {
    await use(new IntegrationsPage(page))
  },

  integration: async ({ page }, use) => {
    await use(new IntegrationPage(page))
  },

  interfaces: async ({ page }, use) => {
    await use(new InterfacesPage(page))
  },

  alerts: async ({ page }, use) => {
    await use(new AlertsPage(page))
  },

  signIn: async ({ page }, use) => {
    await use(new SignInPage(page))
  },

  setup: async ({ page }, use) => {
    await use(new SetupPage(page))
  },

  security: async ({ page }, use) => {
    await use(new SecurityPage(page))
  },

  settings: async ({ page }, use) => {
    await use(new SettingsPage(page))
  },

  signIns: async ({ page }, use) => {
    await use(new SignInsPage(page))
  },

  activity: async ({ page }, use) => {
    await use(new ActivityPage(page))
  },

  data: async ({ page }, use) => {
    await use(new DataPage(page))
  },

  aiSettings: async ({ page }, use) => {
    await use(new AiSettingsPage(page))
  },

  aiUsage: async ({ page }, use) => {
    await use(new AiUsagePage(page))
  },
  agents: async ({ page }, use) => {
    await use(new AgentsPage(page))
  },
  agentSettings: async ({ page }, use) => {
    await use(new AgentSettingsPage(page))
  },
  assistant: async ({ page }, use) => {
    await use(new AssistantPage(page))
  },
  assistantPanel: async ({ page }, use) => {
    await use(new AssistantPanelPage(page))
  },

  assets: async ({ page }, use) => {
    await use(new AssetsPage(page))
  },

  asset: async ({ page }, use) => {
    await use(new AssetPage(page))
  },

  devices: async ({ page }, use) => {
    await use(new DevicesPage(page))
  },
  flow: async ({ page }, use) => {
    await use(new FlowPage(page))
  },
  baselines: async ({ page }, use) => {
    await use(new BaselinesPage(page))
  },

  device: async ({ page }, use) => {
    await use(new DevicePage(page))
  },

  status: async ({ page }, use) => {
    await use(new StatusPage(page))
  },

  cleared: async ({ page }, use) => {
    await use(new ClearedPage(page))
  },

  scanners: async ({ page }, use) => {
    await use(new ScannersPage(page))
  },

  review: async ({ page }, use) => {
    await use(new ReviewPage(page))
  },

  reviewSettings: async ({ page }, use) => {
    await use(new ReviewSettingsPage(page))
  },

  retentionSettings: async ({ page }, use) => {
    await use(new RetentionSettingsPage(page))
  },

  verdicts: async ({ page }, use) => {
    await use(new VerdictsPage(page))
  },

  noiseFilters: async ({ page }, use) => {
    await use(new NoiseFiltersPage(page))
  },

  threats: async ({ page }, use) => {
    await use(new ThreatsPage(page))
  },

  kinds: async ({ page }, use) => {
    await use(new KindsPage(page))
  },

  kind: async ({ page }, use) => {
    await use(new KindPage(page))
  },

  threatSettings: async ({ page }, use) => {
    await use(new ThreatSettingsPage(page))
  },

  autopilot: async ({ page }, use) => {
    await use(new AutopilotPage(page))
  },

  signInElsewhere: async ({ browser, baseURL, baseline }, use) => {
    if (!baseURL) throw new Error('playwright.config.ts needs a baseURL')
    const origin = new URL(baseURL).origin
    const contexts: BrowserContext[] = []
    await use(async (userAgent) => {
      const context = await browser.newContext({
        baseURL,
        ignoreHTTPSErrors: true,
        locale: 'en-US',
        timezoneId: 'UTC',
        userAgent,
      })
      contexts.push(context)
      const response = await context.request.post('/api/auth/login', {
        data: baseline.account,
        headers: { Origin: origin },
      })
      await readJson(response, 'Signing in from another browser')
      return context.newPage()
    })
    await Promise.all(contexts.map((context) => context.close()))
  },

  // Automatic, because without a device to answer, a browser with nobody at it waits for a
  // security key to be plugged in, and a test that asks for a passkey hangs.
  authenticator: [
    async ({ page }, use) => {
      const authenticator = await VirtualAuthenticator.attach(page)
      await use(authenticator)
      await authenticator.detach().catch(() => {
        // The page may have gone first, taking the device with it.
      })
    },
    { auto: true },
  ],

  signedIn: [true, { option: true }],

  // The sign-in is done through the API, which is quicker than the form, and the form has its
  // own tests. The cookie goes to the page's browser context. Cleaning the database ends every
  // sign-in, so this relies on Playwright setting up automatic fixtures such as `freshDatabase`
  // before the ones a test asks for.
  page: async ({ page, baseURL, baseline, signedIn }, use) => {
    if (signedIn) {
      if (!baseURL) throw new Error('playwright.config.ts needs a baseURL')
      const response = await page.context().request.post('/api/auth/login', {
        data: baseline.account,
        // What a browser sends, which the API checks on every change.
        headers: { Origin: new URL(baseURL).origin },
      })
      await readJson(response, 'Signing in')
    }
    await use(page)
  },

  webCoverage: [
    async ({ page, browserName }, use) => {
      // Chromium is the only browser that reports coverage.
      const collect = browserName === 'chromium' && coverageEnabled()
      if (collect) await page.coverage.startJSCoverage({ resetOnNavigation: false })
      await use(undefined)
      if (collect) await addWebCoverage(await page.coverage.stopJSCoverage())
    },
    { auto: true },
  ],
})

export { expect } from '@playwright/test'
