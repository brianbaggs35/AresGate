<script setup lang="ts">
import { Radar, Search, ShieldAlert, Undo2 } from '@lucide/vue'
import { computed, onMounted, ref, watch } from 'vue'

import { errorMessage } from '@/api/client'
import {
  callProbe,
  fetchProbes,
  type Probe,
  type ProbeCall,
  type ProbePage,
  type ProbeStatus,
} from '@/api/probes'
import AppPage from '@/components/AppPage.vue'
import ChoiceToggle from '@/components/ChoiceToggle.vue'
import EmptyState from '@/components/EmptyState.vue'
import LoadError from '@/components/LoadError.vue'
import PageHeader from '@/components/PageHeader.vue'
import { formatAgo, formatCount } from '@/format'
import { usePolling } from '@/polling'
import { PROBE_STATUS, ownerSaid, scanSummary } from '@/probes'
import { useSessionStore } from '@/stores/session'

/**
 * The addresses AresGate has seen scan, what it has learned of each, and what that does: only an
 * address that only ever scans has its scanning set aside as background, and one that scanned and
 * then went further is shown first and never set aside. The owner's word on an address, that it is
 * a scanner or that its alerts stay loud, comes before what was learned.
 */
const PAGE = 25
const MAX = 100
const REFRESH_SECONDS = 60
const EMPTY: Readonly<Record<'all' | ProbeStatus, string>> = {
  all: 'No address has been seen scanning yet. AresGate learns them from the incidents it makes.',
  watching: 'Nothing is being watched: every address that scanned is either known or not seen yet.',
  scanner: 'No address is known to only scan yet. It takes a few scans over a few days to say so.',
  turned: 'No address has scanned and then gone further. That is good news.',
  loud: 'You have not said to keep any address loud.',
}

const session = useSessionStore()

const list = ref<'all' | ProbeStatus>('all')
const text = ref('')
const page = ref<ProbePage | null>(null)
const items = ref<Probe[]>([])
const loadError = ref<string | null>(null)
const loading = ref(false)
const more = ref(false)
const busy = ref<string | null>(null)
const failure = ref<string | null>(null)
let latest = 0
let typing: ReturnType<typeof setTimeout> | undefined

// These are read only once the page has loaded: nothing on screen asks for them before.
const loaded = computed(() => page.value as ProbePage)
const options = computed(() => [
  { key: 'all' as const, label: 'All' },
  ...(['turned', 'scanner', 'watching', 'loud'] as const).map((key) => ({
    key,
    label: `${PROBE_STATUS[key].label} ${formatCount(loaded.value.counts[key])}`,
  })),
])
const remaining = computed(() => loaded.value.total - items.value.length)

/** Fetches the list. A quiet fetch keeps what is shown, and asks for at least as many as are. */
async function load(quiet = false) {
  const mine = ++latest
  const status = list.value === 'all' ? undefined : list.value
  const q = text.value.trim() || undefined
  if (!quiet) loading.value = true
  try {
    const limit = quiet ? Math.min(MAX, Math.max(PAGE, items.value.length)) : PAGE
    const found = await session.call(() => fetchProbes({ status, q, limit }))
    if (mine !== latest) return
    page.value = found
    items.value = found.items
    loadError.value = null
  } catch (error) {
    if (mine !== latest) return
    loadError.value = errorMessage(error)
  } finally {
    if (mine === latest) loading.value = false
  }
}

async function showMore() {
  more.value = true
  try {
    const status = list.value === 'all' ? undefined : list.value
    const found = await session.call(() =>
      fetchProbes({
        status,
        q: text.value.trim() || undefined,
        limit: PAGE,
        offset: items.value.length,
      }),
    )
    page.value = found
    items.value = [...items.value, ...found.items]
  } catch (error) {
    failure.value = errorMessage(error)
  } finally {
    more.value = false
  }
}

async function say(probe: Probe, call: ProbeCall | null) {
  busy.value = probe.address
  failure.value = null
  try {
    await session.change((token) => callProbe(probe.address, call, token))
    await load(true)
  } catch (error) {
    failure.value = errorMessage(error)
  } finally {
    busy.value = null
  }
}

watch(list, () => {
  items.value = []
  void load()
})

/** Asks again a moment after the typing stops, so that a word is not asked for letter by letter. */
watch(text, () => {
  clearTimeout(typing)
  typing = setTimeout(() => {
    items.value = []
    void load()
  }, 300)
})

onMounted(() => load())
usePolling(() => load(true), REFRESH_SECONDS * 1000)
</script>

<template>
  <AppPage width="regular" class="scanners">
    <PageHeader
      title="Known scanners"
      description="Addresses on the internet that scan the network, and what AresGate has learned of each. Scanning by an address that only ever scans is set aside as background; an address that scans and then goes further is never set aside."
      :back="{ to: { name: 'threats' }, label: 'Threats' }"
    />

    <LoadError
      v-if="loadError && !page"
      :message="loadError"
      :loading="loading"
      data-test="scanners-error"
      @retry="load()"
    />
    <v-skeleton-loader v-else-if="!page" type="card, card" data-test="scanners-loading" />

    <template v-else>
      <v-alert v-if="loadError" type="warning" variant="tonal" data-test="scanners-stale">
        {{ loadError }} What is shown is from earlier.
      </v-alert>
      <p class="text-body-large" data-test="scanners-set-aside">
        {{
          loaded.set_aside === 1
            ? '1 incident that is going on is set aside as a known scanner’s scanning.'
            : `${formatCount(loaded.set_aside)} incidents that are going on are set aside as a known scanner’s scanning.`
        }}
      </p>

      <ChoiceToggle
        v-model="list"
        :options="options"
        label="Which addresses"
        name="scanners-list"
      />
      <v-text-field
        v-model="text"
        label="Find an address"
        placeholder="45.33."
        :prepend-inner-icon="Search"
        density="comfortable"
        variant="outlined"
        hide-details
        clearable
        data-test="scanners-search"
      />

      <v-alert
        v-if="failure"
        type="error"
        variant="tonal"
        role="alert"
        data-test="scanners-failure"
      >
        {{ failure }}
      </v-alert>

      <v-skeleton-loader v-if="loading" type="card, card" data-test="scanners-reloading" />
      <ul v-else-if="items.length" class="scanners__list" data-test="scanners-items">
        <li v-for="probe in items" :key="probe.address">
          <v-card class="pa-4 pa-sm-5" :data-test="`scanner-${probe.address}`">
            <div class="scanners__head">
              <h2 class="text-title-large scanners__address">{{ probe.address }}</h2>
              <v-chip
                :color="PROBE_STATUS[probe.status].color"
                :prepend-icon="PROBE_STATUS[probe.status].icon"
                :title="PROBE_STATUS[probe.status].meaning"
                data-test="scanner-status"
              >
                {{ PROBE_STATUS[probe.status].label }}
              </v-chip>
              <span class="text-body-medium text-medium-emphasis">
                last seen {{ formatAgo(probe.last_seen_at) }}
              </span>
            </div>
            <p class="text-body-large" data-test="scanner-reason">{{ probe.reason }}</p>
            <p class="text-body-medium text-medium-emphasis" data-test="scanner-summary">
              {{ scanSummary(probe) }}.
              <template v-if="probe.internet_scanner">
                GreyNoise has seen it scan the whole internet.
              </template>
              <template v-if="ownerSaid(probe)"> {{ ownerSaid(probe) }}</template>
            </p>
            <div class="scanners__actions">
              <v-btn
                variant="text"
                :to="{ name: 'incidents', query: { q: probe.address } }"
                data-test="scanner-incidents"
              >
                Its incidents
              </v-btn>
              <v-btn
                v-if="probe.owner_call !== 'scanner'"
                variant="tonal"
                :prepend-icon="Radar"
                :disabled="busy === probe.address"
                data-test="scanner-call-scanner"
                @click="say(probe, 'scanner')"
              >
                It is a scanner
              </v-btn>
              <v-btn
                v-if="probe.owner_call !== 'loud'"
                variant="tonal"
                :prepend-icon="ShieldAlert"
                :disabled="busy === probe.address"
                data-test="scanner-call-loud"
                @click="say(probe, 'loud')"
              >
                Keep its alerts loud
              </v-btn>
              <v-btn
                v-if="probe.owner_call"
                variant="text"
                :prepend-icon="Undo2"
                :disabled="busy === probe.address"
                data-test="scanner-take-back"
                @click="say(probe, null)"
              >
                Take my word back
              </v-btn>
            </div>
          </v-card>
        </li>
      </ul>
      <v-card v-else data-test="scanners-empty">
        <EmptyState
          title="Nothing here"
          :description="text.trim() ? 'No address matches what you typed.' : EMPTY[list]"
          :icon="Radar"
        />
      </v-card>

      <div v-if="remaining > 0 && !loading" class="scanners__more">
        <v-btn variant="text" :loading="more" data-test="scanners-more" @click="showMore">
          Show {{ Math.min(PAGE, remaining) }} more ({{ formatCount(remaining) }} left)
        </v-btn>
      </div>
    </template>
  </AppPage>
</template>

<style scoped>
.scanners__list {
  display: flex;
  flex-direction: column;
  gap: 1rem;
  margin: 0;
  padding: 0;
  list-style: none;
}

.scanners__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem 1rem;
}

.scanners__address {
  overflow-wrap: anywhere;
}

.scanners__actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin-top: 0.75rem;
}

.scanners__more {
  display: flex;
  justify-content: flex-start;
}
</style>
