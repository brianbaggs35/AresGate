<script setup lang="ts">
import {
  ArrowRight,
  CircleCheck,
  Clock,
  Gauge,
  Layers,
  Laptop,
  Repeat,
  ShieldBan,
  Waypoints,
} from '@lucide/vue'
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'

import { ApiError, errorMessage } from '@/api/client'
import {
  askAi,
  fetchIncident,
  setIncidentStatus,
  type IncidentDetail,
  type IncidentStatus,
} from '@/api/incidents'
import type { Trust } from '@/api/trust'
import { fetchVerdicts, type Verdict } from '@/api/verdicts'
import BarChart from '@/charts/BarChart.vue'
import AiChip from '@/components/AiChip.vue'
import AiReading from '@/components/AiReading.vue'
import CallChip from '@/components/CallChip.vue'
import ProbeChip from '@/components/ProbeChip.vue'
import ProbeHistory from '@/components/ProbeHistory.vue'
import ClearingTrail from '@/components/ClearingTrail.vue'
import AppPage from '@/components/AppPage.vue'
import HeroSurface from '@/components/HeroSurface.vue'
import IncidentAddresses from '@/components/IncidentAddresses.vue'
import IncidentAgents from '@/components/IncidentAgents.vue'
import IncidentConversations from '@/components/IncidentConversations.vue'
import IncidentPath from '@/components/IncidentPath.vue'
import IncidentThrough from '@/components/IncidentThrough.vue'
import IncidentPackets from '@/components/IncidentPackets.vue'
import IncidentWire from '@/components/IncidentWire.vue'
import TrustButton from '@/components/TrustButton.vue'
import IncidentCoverage from '@/components/IncidentCoverage.vue'
import IncidentGrouping from '@/components/IncidentGrouping.vue'
import IncidentInsights from '@/components/IncidentInsights.vue'
import IncidentOccurrences from '@/components/IncidentOccurrences.vue'
import IncidentReasons from '@/components/IncidentReasons.vue'
import IncidentStatusChip from '@/components/IncidentStatusChip.vue'
import IncidentTimeline from '@/components/IncidentTimeline.vue'
import IncidentVulnerabilities from '@/components/IncidentVulnerabilities.vue'
import IncidentWhere from '@/components/IncidentWhere.vue'
import LaneChip from '@/components/LaneChip.vue'
import LoadError from '@/components/LoadError.vue'
import PageHeader from '@/components/PageHeader.vue'
import ResponseDetails from '@/components/ResponseDetails.vue'
import SectionCard from '@/components/SectionCard.vue'
import SeverityChip from '@/components/SeverityChip.vue'
import StatTile from '@/components/StatTile.vue'
import VerdictChip from '@/components/VerdictChip.vue'
import VerdictPanel from '@/components/VerdictPanel.vue'
import { worthListing } from '@/evidence'
import { formatAgo, formatCount, formatDateTime } from '@/format'
import {
  ACTIVITY,
  CONFIDENCE,
  STATUS,
  actionsFor,
  changedTo,
  otherAddresses,
  spanOf,
  spreadOf,
  storyOf,
} from '@/incidents'
import { usePolling } from '@/polling'
import { SEVERITY } from '@/severity'
import { useSessionStore } from '@/stores/session'
import { needsReading } from '@/triage'
import { isAddress } from '@/trust'
import { mutedIn } from '@/verdicts'

/** How often the page asks again while it is on screen. */
const REFRESH_SECONDS = 30

const session = useSessionStore()
const route = useRoute()
const id = computed(() => Number(route.params.id))

const incident = ref<IncidentDetail | null>(null)
/** Every verdict there is. The page doesn't depend on them: without them it can't say which
 * apply here, and goes on without. */
const verdicts = ref<Verdict[]>([])
const loadError = ref<string | null>(null)
/** The incident isn't there, which asking again won't change. */
const missing = ref(false)
const loading = ref(false)
const updatedAt = ref<Date | null>(null)
/** The status being changed to, while the change is under way. */
const changing = ref<IncidentStatus | null>(null)
/** What the last change did, or why it didn't. */
const notice = ref<string | null>(null)
const changeError = ref<string | null>(null)
/** Whether the AI is being asked about it, which can take a minute, and why it could not be. */
const asking = ref(false)
const aiFailure = ref<string | null>(null)
let latest = 0

/** Fetches the incident. A refresh in the background (`quiet`) leaves what is on screen as it is
 * until the answer comes, and keeps it if there is none. */
async function load(quiet = false) {
  const mine = ++latest
  if (!quiet) loading.value = true
  try {
    const found = await session.call(() => fetchIncident(id.value))
    // A change or a reading under way will answer with a newer one.
    if (mine !== latest || changing.value || asking.value) return
    incident.value = found
    updatedAt.value = new Date()
    loadError.value = null
    missing.value = false
  } catch (error) {
    if (mine !== latest) return
    loadError.value = errorMessage(error)
    missing.value = error instanceof ApiError && error.status === 404
  } finally {
    if (mine === latest) loading.value = false
  }
}

async function loadVerdicts() {
  try {
    verdicts.value = await session.call(fetchVerdicts)
  } catch {
    // What the incident says of its signals is still there, and so is the means to say more.
  }
}

/** Asks for the incident and the verdicts again, after one was given or taken back. */
async function refresh() {
  await Promise.all([load(true), loadVerdicts()])
}

/** Has the AI read it now. Whatever comes of it, the page says: the reading, or why there is
 * none. */
async function askTheAi() {
  asking.value = true
  aiFailure.value = null
  try {
    const result = await session.change((token) => askAi(id.value, token))
    // What was on its way before is older than this.
    latest += 1
    incident.value = result.incident
    aiFailure.value = result.ok ? null : result.reason
  } catch (error) {
    aiFailure.value = errorMessage(error)
  } finally {
    asking.value = false
  }
}

async function change(status: IncidentStatus) {
  changing.value = status
  notice.value = null
  changeError.value = null
  let made = false
  try {
    incident.value = await session.change((token) => setIncidentStatus(id.value, status, token))
    notice.value = changedTo(status)
    loadError.value = null
    made = true
  } catch (error) {
    changeError.value = errorMessage(error)
  } finally {
    changing.value = null
  }
  // Looking into it is what the AI is for: it reads what it has not yet read.
  if (made && status === 'investigating' && needsReading(shown.value)) await askTheAi()
}

const shown = computed(() => incident.value as IncidentDetail)
const actions = computed(() => actionsFor(shown.value.status))
const others = computed(() => otherAddresses(shown.value).length)
/** Whether any alert happened more than once, was reported by two programs or has more to say. */
const hasRepeats = computed(() => shown.value.occurrences.some(worthListing))
const programs = computed(() => shown.value.sources.map(({ name }) => name).join(', '))

/** When it began and when it last did something, as a line under the title. */
const when = computed(() => {
  const { first_seen_at: first, last_seen_at: last } = shown.value
  return `First signal ${formatDateTime(first)}, the last ${formatAgo(last)}.`
})
/** What its status means, and when it was set, if anyone has. */
const meaning = computed(() => {
  const { status, status_changed_at: changed } = shown.value
  const set = changed ? ` Set ${formatAgo(changed)}.` : ''
  return `${STATUS[status].label}: ${STATUS[status].meaning}${set}`
})
/** How long its signals came in over, and how many of them your verdicts keep from counting. */
const signalsHint = computed(() => {
  const muted = mutedIn(shown.value)
  return muted > 0
    ? `${spanOf(shown.value)}, ${formatCount(muted)} not counted`
    : spanOf(shown.value)
})

const blocked = computed(() => {
  const count = shown.value.blocked
  if (count === null) {
    return { value: 'None', hint: 'It is about a rule' }
  }
  return {
    value: formatCount(count),
    hint: 'Of its address, around then',
  }
})

const story = computed(() => storyOf(shown.value))
/** What the hero is the color of: how serious it is, until it is over. */
const heroTone = computed(() => {
  const { status, severity } = shown.value
  return status === 'resolved' || status === 'dismissed'
    ? STATUS[status].color
    : SEVERITY[severity].color
})
/** An incident that is not over and is serious draws the eye. */
const heroMood = computed(() => {
  const { status, severity } = shown.value
  const over = status === 'resolved' || status === 'dismissed'
  return !over && (severity === 'high' || severity === 'critical') ? 'urgent' : 'calm'
})

const spread = computed(() => spreadOf(shown.value.signals, shown.value.sources))
const listed = computed(() => shown.value.signals.length)
const caption = computed(() => {
  const base = `Signals in each ${spread.value.width}, by the program that reported them.`
  return listed.value < shown.value.signal_count ? `${base} Only those listed below.` : base
})

/** The subject can be trusted when it is an address. */
const trustable = computed(() => isAddress(shown.value.subject))
/** The device on the network that sent to the subject, if one did: what a narrow decision limits
 * itself to. */
const sender = computed(() => {
  const found = shown.value.devices.find((device) =>
    shown.value.signals.some(
      (each) => each.src_address === device.address && each.dst_address === shown.value.subject,
    ),
  )
  return found ? { address: found.address, name: found.hostname } : null
})
const signature = computed(
  () => shown.value.signals.find((each) => each.signature)?.signature ?? null,
)

function trusted(rule: Trust) {
  notice.value = `Trusted: ${rule.about}. You can take it back under Trust.`
  void load(true)
}

const updated = computed(() =>
  new Intl.DateTimeFormat(undefined, { timeStyle: 'medium' }).format(updatedAt.value as Date),
)

onMounted(() => Promise.all([load(), loadVerdicts()]))
usePolling(() => load(true), REFRESH_SECONDS * 1000)
</script>

<template>
  <AppPage width="wide" class="incident">
    <template v-if="incident">
      <PageHeader :title="shown.title" :back="{ to: { name: 'incidents' }, label: 'Incidents' }">
        <div class="incident__chips">
          <LaneChip v-if="shown.lane" :lane="shown.lane" />
          <ProbeChip v-if="shown.nature" :nature="shown.nature" />
          <SeverityChip :severity="shown.severity" />
          <IncidentStatusChip :status="shown.status" />
          <VerdictChip v-if="shown.verdict" :verdict="shown.verdict" />
          <CallChip v-if="shown.call" :call="shown.call" />
          <AiChip v-else-if="shown.ai" :ai="shown.ai" />
          <v-chip variant="outlined" :prepend-icon="Gauge" data-test="confidence-chip">
            {{ CONFIDENCE[shown.confidence_level] }} confidence
          </v-chip>
        </div>
        <p class="text-body-medium text-medium-emphasis" data-test="incident-when">{{ when }}</p>
        <p class="text-body-medium text-medium-emphasis" data-test="incident-meaning">
          {{ meaning }}
        </p>
        <template #actions>
          <TrustButton
            v-if="trustable"
            :address="shown.subject"
            :device="sender"
            :signature="signature"
            @trusted="trusted"
          />
          <v-btn
            v-for="action in actions"
            :key="action.status"
            :variant="action.primary ? 'flat' : 'outlined'"
            :color="action.primary ? 'primary' : undefined"
            :prepend-icon="action.icon"
            :loading="changing === action.status"
            :disabled="changing !== null && changing !== action.status"
            :data-test="`action-${action.status}`"
            @click="change(action.status)"
          >
            {{ action.label }}
          </v-btn>
        </template>
      </PageHeader>

      <output v-if="notice" class="incident__notice text-body-large" data-test="notice">
        <v-icon :icon="CircleCheck" color="success" aria-hidden="true" />
        {{ notice }}
      </output>
      <v-alert
        v-if="changeError"
        type="error"
        variant="tonal"
        closable
        data-test="change-error"
        @click:close="changeError = null"
      >
        {{ changeError }}
      </v-alert>
      <v-alert v-if="loadError" type="warning" variant="tonal" data-test="incident-stale">
        {{ loadError }} What is shown is from {{ updated }}.
      </v-alert>

      <v-alert
        v-if="shown.chain_id !== null && shown.chain_link !== null"
        :type="shown.chain_link === 'confirmed' ? 'error' : 'warning'"
        variant="tonal"
        :icon="false"
        data-test="incident-chain"
      >
        <p class="text-title-medium">
          A step of an attack across two devices{{
            shown.chain_link === 'inferred' ? ' (inferred)' : ''
          }}
        </p>
        <p class="text-body-large" data-test="incident-chain-reason">{{ shown.chain_reason }}</p>
        <v-btn
          variant="text"
          :append-icon="ArrowRight"
          :to="{ name: 'chain', params: { id: shown.chain_id } }"
          data-test="incident-chain-open"
        >
          See the whole attack
        </v-btn>
      </v-alert>

      <v-alert
        v-if="shown.hunter.length"
        type="warning"
        variant="tonal"
        :icon="false"
        data-test="incident-hunter"
      >
        <p class="text-title-medium">Flagged by the threat hunter</p>
        <p class="text-body-medium text-medium-emphasis">
          It only reads and does not change this incident: it is its opinion, for you to decide.
        </p>
        <ul class="incident__hunter text-body-large">
          <li
            v-for="flag in shown.hunter"
            :key="`${flag.agent_id}-${flag.title}`"
            data-test="incident-hunter-flag"
          >
            <strong>{{ flag.agent_name }}</strong> ({{ flag.severity }},
            {{ flag.confidence }} sure): {{ flag.title }}
            <template v-if="flag.action"> What to do: {{ flag.action }}</template>
          </li>
        </ul>
        <v-btn
          variant="text"
          :append-icon="ArrowRight"
          :to="{ name: 'agent', params: { id: shown.hunter[0]!.agent_id } }"
          data-test="incident-hunter-open"
        >
          See everything it found
        </v-btn>
      </v-alert>

      <HeroSurface
        test-id="incident-hero"
        :tone="heroTone"
        eyebrow="What happened"
        :title="story.title"
        :detail="story.detail"
        :level="shown.confidence"
        :mood="heroMood"
      >
        <template #center>
          <span class="incident__score" data-test="confidence-score">
            <b class="incident__figure">{{ shown.confidence }}</b>
            <span class="incident__of">of 100</span>
          </span>
        </template>
        <StatTile
          flat
          label="Signals"
          :value="formatCount(shown.signal_count)"
          :hint="signalsHint"
          :icon="Layers"
          data-test="tile-signals"
        />
        <StatTile
          flat
          label="Programs"
          :value="formatCount(shown.sources.length)"
          :hint="programs"
          :icon="Waypoints"
          data-test="tile-programs"
        />
        <StatTile
          flat
          label="Addresses"
          :value="formatCount(shown.addresses.length)"
          :hint="
            others > 0
              ? `${formatCount(shown.devices.length)} on your network`
              : 'Only the one it is about'
          "
          :icon="Laptop"
          data-test="tile-addresses"
        />
        <StatTile
          flat
          label="Firewall blocks"
          :value="blocked.value"
          :hint="blocked.hint"
          :icon="ShieldBan"
          data-test="tile-blocked"
        />
      </HeroSurface>

      <AiReading
        :incident="shown"
        :asking="asking"
        :failure="aiFailure"
        @ask="askTheAi"
        @changed="refresh"
      />

      <IncidentWhere :incident="shown" />

      <ProbeHistory v-if="shown.probe" :probe="shown.probe" @changed="load(true)" />

      <SectionCard
        v-if="shown.conversations"
        title="What was sent, and to whom"
        description="Who talked to whom in the alerts, what it went over and how much, with what each program knows of both ends put together. What two programs both saw is one conversation, counted once."
        data-test="conversations-card"
      >
        <IncidentConversations :conversations="shown.conversations" @ruled="load(true)" />
      </SectionCard>

      <SectionCard
        v-if="shown.wire"
        title="What was said on the wire"
        description="What the firewall's intrusion detection read of the connections: the certificate a server showed, a web request sent in the clear, a name looked up, the start of the packet that set an alert off. A password or a key in a request is never kept."
        data-test="wire-card"
      >
        <IncidentWire :wire="shown.wire" />
      </SectionCard>

      <IncidentPackets :incident-id="shown.id" />

      <SectionCard
        v-if="shown.path"
        title="How it travelled"
        description="Where each program that saw it sits between the internet and the device, drawn as the path it took. AresGate sends nothing out to find the way: the path is what the programs reported, so one that did not see it is not on it."
        data-test="path-card"
      >
        <IncidentPath :path="shown.path" />
      </SectionCard>

      <SectionCard
        v-if="shown.through.length"
        title="What it travelled through"
        description="The devices of your network it went through or touched, as the Assets page lists them. What you have said each one is goes to the analyst."
        data-test="through-card"
      >
        <IncidentThrough :through="shown.through" />
      </SectionCard>

      <SectionCard
        v-if="shown.vulnerabilities.length"
        title="Vulnerabilities it names"
        description="The CVEs its alerts name, with what the National Vulnerability Database says of each: how severe the vulnerability is, and whether CISA has seen it exploited. The score rates the vulnerability, not this attack."
        data-test="vulnerabilities-card"
      >
        <IncidentVulnerabilities :vulnerabilities="shown.vulnerabilities" />
      </SectionCard>

      <IncidentInsights v-if="shown.insights" :insights="shown.insights" />

      <IncidentCoverage
        v-if="shown.missing.length"
        :sources="shown.sources"
        :missing="shown.missing"
      />

      <SectionCard
        v-if="hasRepeats"
        title="What kept happening"
        description="Alerts that were reported again and again are one alert that happened many times, and one that two programs reported counts once, with what each of them said of it."
        data-test="occurrences-card"
      >
        <IncidentOccurrences :occurrences="shown.occurrences" />
      </SectionCard>

      <SectionCard
        title="What was done about it"
        description="Bans, blocks and what stopped it, from what CrowdSec, the firewall and Suricata reported."
        data-test="response-card"
      >
        <ResponseDetails :incident="shown" />
      </SectionCard>

      <div class="incident__top">
        <SectionCard
          title="Why AresGate is this sure"
          description="Each reason adds points, and the points make up the confidence."
          data-test="reasons-card"
        >
          <IncidentReasons
            :reasons="shown.reasons"
            :confidence="shown.confidence"
            :level="shown.confidence_level"
          />
        </SectionCard>

        <SectionCard title="On your network" data-test="addresses-card">
          <IncidentAddresses
            :subject="shown.subject"
            :addresses="shown.addresses"
            :devices="shown.devices"
          />
        </SectionCard>
      </div>

      <VerdictPanel :incident="shown" :verdicts="verdicts" @changed="refresh" />

      <ClearingTrail :steps="shown.clearing_trail" />

      <v-card v-if="shown.signals.length > 1" class="pa-5 pa-sm-6" data-test="spread-card">
        <BarChart
          title="Signals over time"
          :caption="caption"
          category-label="Time"
          orientation="vertical"
          stacked
          whole
          :categories="spread.categories"
          :series="spread.series"
          data-test="spread-chart"
        />
      </v-card>

      <SectionCard
        title="Why these signals are one incident"
        description="A bot that keeps coming back is one actor. The same activity on another day is another incident."
        data-test="grouping-card"
      >
        <div v-if="shown.activities.length || shown.waves > 1" class="incident__kinds">
          <v-chip
            v-for="activity in shown.activities"
            :key="activity"
            :prepend-icon="ACTIVITY[activity].icon"
            variant="outlined"
            :data-test="`grouping-activity-${activity}`"
          >
            {{ ACTIVITY[activity].label }}
          </v-chip>
          <v-chip v-if="shown.waves > 1" :prepend-icon="Repeat" variant="tonal" data-test="waves">
            {{ shown.waves }} waves
          </v-chip>
        </div>
        <IncidentGrouping
          :grouping="shown.grouping"
          :ports="shown.ports"
          :capped="shown.ports_capped"
        />
      </SectionCard>

      <IncidentAgents :incident-id="shown.id" />

      <SectionCard
        title="Timeline"
        description="Every signal, whichever program saw it, oldest first."
        data-test="timeline-card"
      >
        <template #actions>
          <v-icon :icon="Clock" aria-hidden="true" />
        </template>
        <IncidentTimeline :signals="shown.signals" :total="shown.signal_count" />
      </SectionCard>

      <p class="text-body-medium text-medium-emphasis" data-test="updated">
        Updated {{ updated }}. This page asks again every {{ REFRESH_SECONDS }} seconds while it is
        open.
      </p>
    </template>

    <template v-else-if="loadError">
      <PageHeader title="Incident" :back="{ to: { name: 'incidents' }, label: 'Incidents' }" />
      <LoadError
        :message="missing ? `${loadError} It may have been removed.` : loadError"
        :can-retry="!missing"
        :loading="loading"
        data-test="incident-error"
        @retry="load()"
      />
    </template>
    <v-skeleton-loader v-else type="article, article" data-test="incident-loading" />
  </AppPage>
</template>

<style scoped>
.incident {
  container-type: inline-size;
}

.incident__hunter {
  margin: 0.5rem 0;
  padding-left: 1.25rem;
  overflow-wrap: anywhere;
}

.incident__top {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 1.5rem;
}

/* The confidence in the middle of the ring: the figure, and what it is out of. */
.incident__score {
  display: flex;
  flex-direction: column;
  align-items: center;
  line-height: 1.1;
}

.incident__figure {
  font-size: 1.5rem;
  font-weight: 650;
  font-variant-numeric: tabular-nums;
}

.incident__of {
  font-size: 0.625rem;
  letter-spacing: 0.04em;
  opacity: 0.7;
}

.incident__chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin-top: 0.5rem;
}

.incident__kinds {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin-bottom: 0.5rem;
}

.incident__notice {
  display: flex;
  align-items: center;
  gap: 0.5rem;
}

@container (min-width: 900px) {
  .incident__top {
    grid-template-columns: minmax(0, 7fr) minmax(0, 5fr);
    align-items: start;
  }
}
</style>
