<script setup lang="ts">
import { RefreshCw, ShieldCheck } from '@lucide/vue'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter, type LocationQuery } from 'vue-router'
import { useDisplay } from 'vuetify'

import { ApiError, errorMessage } from '@/api/client'
import {
  changeIncidents,
  fetchIncidents,
  type BulkSelection,
  type BulkUndo,
  LANES,
  type Incident,
  type IncidentPage,
  type IncidentStatus,
  type Lane,
  incidentParams,
} from '@/api/incidents'
import type { VerdictKind } from '@/api/verdicts'
import AppPage from '@/components/AppPage.vue'
import BulkBar from '@/components/BulkBar.vue'
import BulkDialog from '@/components/BulkDialog.vue'
import BulkNotice from '@/components/BulkNotice.vue'
import DensityToggle from '@/components/DensityToggle.vue'
import EmptyState from '@/components/EmptyState.vue'
import IncidentCard from '@/components/IncidentCard.vue'
import IncidentLayoutToggle from '@/components/IncidentLayoutToggle.vue'
import IncidentTable from '@/components/IncidentTable.vue'
import JudgedNotice from '@/components/JudgedNotice.vue'
import ListToolbar from '@/components/ListToolbar.vue'
import LoadError from '@/components/LoadError.vue'
import PageHeader from '@/components/PageHeader.vue'
import ScopeFilters from '@/components/ScopeFilters.vue'
import SearchBox from '@/components/SearchBox.vue'
import SearchFacets from '@/components/SearchFacets.vue'
import { LOOK_OVER_FROM, didDo, type Change } from '@/bulk'
import { formatCount } from '@/format'
import {
  CONFIDENCE_FILTERS,
  DEFAULT_VIEW,
  LANE_FILTERS,
  SEVERITY_FILTERS,
  VIEWS,
  activeFilters,
  countIn,
  queryOf,
  type Filters,
  type ViewKey,
} from '@/incidents'
import { usePolling } from '@/polling'
import {
  INCIDENT_SEARCH,
  groupsOf,
  impliedBy,
  severityChoices,
  sourceChoices,
  toggled,
} from '@/search'
import { useSelection } from '@/selection'
import { useShortcuts } from '@/shortcuts'
import { SEVERITIES, type Severity } from '@/severity'
import { useIncidentLayoutStore } from '@/stores/incident-layout'
import { useSessionStore } from '@/stores/session'
import type { Judged } from '@/verdicts'

/** How many incidents the page asks for at a time. */
const PAGE_SIZE = 25
/** How often the page asks again while it is on screen. */
const REFRESH_SECONDS = 30

const session = useSessionStore()
const route = useRoute()
const router = useRouter()
const layout = useIncidentLayoutStore()
const { xs: phone } = useDisplay()
/** A table needs room: on a phone the incidents stay cards, whatever was chosen. */
const asTable = computed(() => layout.layout === 'table' && !phone.value)

/** What the list is narrowed to is in the address of the page, so a link or the back button
 * brings it back as it was. Anything in it that isn't one of the choices is ignored. */
function filtersOf(query: LocationQuery): Filters {
  const one = (name: string) => {
    const value = query[name]
    return typeof value === 'string' ? value : ''
  }
  const view = VIEWS.find(({ key }) => key === one('view'))?.key ?? DEFAULT_VIEW
  const severity = SEVERITIES.find((level) => level === one('severity')) ?? null
  const confidence = CONFIDENCE_FILTERS.find(({ value }) => value.toString() === one('confidence'))
  return {
    view,
    severity,
    lane: LANES.find((name) => name === one('lane')) ?? null,
    family: /^[1-9]\d{0,15}$/.test(one('family')) ? Number(one('family')) : null,
    confidence: confidence?.value ?? 0,
    // A link from before the search had words (`address=`) still finds the address.
    q: one('q') || (one('address') ? `address:${one('address')}` : ''),
    quieted: one('quieted') === '1',
  }
}

const filters = computed(() => filtersOf(route.query))
/** The filters as the API takes them, which is also what a file of the list is made of. */
const listed = computed(() => incidentParams(queryOf(filters.value, PAGE_SIZE)))

function show(next: Partial<Filters>) {
  const merged = { ...filters.value, ...next }
  if (next.q !== undefined) {
    // A search that names a status or a verdict is about those, whatever the list was showing.
    const implied = impliedBy(next.q)
    if (implied.allStatuses) merged.view = 'all'
    if (implied.quieted) merged.quieted = true
  }
  const query: Record<string, string> = {}
  if (merged.view !== DEFAULT_VIEW) query.view = merged.view
  if (merged.severity) query.severity = merged.severity
  if (merged.lane) query.lane = merged.lane
  if (merged.family) query.family = merged.family.toString()
  if (merged.confidence) query.confidence = merged.confidence.toString()
  if (merged.q) query.q = merged.q
  if (merged.quieted) query.quieted = '1'
  void router.replace({ query })
}

function search(text: string) {
  show({ q: text })
}

function toggleFacet(term: string) {
  show({ q: toggled(filters.value.q, term) })
}

function clearFilters() {
  show({ severity: null, lane: null, family: null, confidence: 0, q: '', quieted: false })
}

const data = ref<IncidentPage | null>(null)
/** The incidents on screen: the first page, and any that were asked for after it. */
const items = ref<Incident[]>([])
/** What the kinds of the incidents loaded so far are called, by id. */
const kindNames = ref<ReadonlyMap<number, string>>(new Map())
const picking = useSelection(items)
const loadError = ref<string | null>(null)
/** Why the search could not be understood, while it can't. What was on screen stays, with a note. */
const searchError = ref<string | null>(null)
/** The search that `data` is the answer to, which is not the one applied while that is wrong. */
const answered = ref('')
/** Whether a load that someone asked for is under way. */
const loading = ref(false)
const loadingMore = ref(false)
const updatedAt = ref<Date | null>(null)
/** Which load is the newest, so the answer to an older one (for other filters) is dropped. */
let latest = 0

/** Fetches the incidents. A refresh in the background (`quiet`) leaves what is on screen as it
 * is until the answer comes, and keeps it if there is none. A `fresh` one starts from the first
 * page, however far the list had been shown. */
async function load(quiet = false, fresh = false) {
  const mine = ++latest
  const asked = filters.value
  if (!quiet) loading.value = true
  try {
    const limit = fresh ? PAGE_SIZE : Math.max(PAGE_SIZE, items.value.length)
    const page = await session.call(() => fetchIncidents(queryOf(asked, limit)))
    if (mine !== latest) return
    data.value = page
    items.value = page.items
    kindNames.value = new Map(page.families.map(({ id, label }) => [id, label]))
    answered.value = asked.q
    updatedAt.value = new Date()
    loadError.value = null
    searchError.value = null
  } catch (error) {
    if (mine !== latest) return
    if (error instanceof ApiError && error.code === 'invalid' && asked.q) {
      searchError.value = error.message
      if (!data.value) await around(asked, mine)
    } else {
      loadError.value = errorMessage(error)
    }
  } finally {
    if (mine === latest) loading.value = false
  }
}

/** The page around a search that can't be understood, when there is nothing else to show yet:
 * the counts, and no incidents. */
async function around(asked: Filters, mine: number) {
  try {
    const page = await session.call(() => fetchIncidents(queryOf({ ...asked, q: '' }, 1)))
    if (mine !== latest) return
    data.value = page
    items.value = []
    updatedAt.value = new Date()
  } catch (error) {
    if (mine === latest) loadError.value = errorMessage(error)
  }
}

async function loadMore() {
  const mine = ++latest
  loadingMore.value = true
  try {
    const page = await session.call(() =>
      fetchIncidents({ ...queryOf(filters.value, PAGE_SIZE), offset: items.value.length }),
    )
    if (mine !== latest) return
    data.value = page
    items.value = [...items.value, ...page.items]
    kindNames.value = new Map([
      ...kindNames.value,
      ...page.families.map(({ id, label }): [number, string] => [id, label]),
    ])
    updatedAt.value = new Date()
    loadError.value = null
  } catch (error) {
    if (mine === latest) loadError.value = errorMessage(error)
  } finally {
    loadingMore.value = false
  }
}

// A new choice starts the list again from the top.
watch(filters, () => {
  picking.clear()
  void load(false, true)
})

const counts = computed(() => (data.value as IncidentPage).counts)
const everything = computed(() => countIn('all', counts.value))
const narrowed = computed(() => activeFilters(filters.value))
const remaining = computed(() =>
  searchError.value ? 0 : (data.value as IncidentPage).total - items.value.length,
)
/** How many incidents the owner quieted that the list would include if asked. */
const quieted = computed(() => (data.value as IncidentPage).quieted)

/** The terms of the search, while they are the reading of the one that is applied. */
const terms = computed(() =>
  answered.value === filters.value.q ? (data.value as IncidentPage).terms : [],
)

/** What the incidents found are made of, as choices that narrow the search. */
const facetGroups = computed(() => {
  const { facets } = data.value as IncidentPage
  return groupsOf(
    { name: 'Severity', choices: severityChoices(facets.severity, filters.value.q) },
    { name: 'Reported by', choices: sourceChoices(facets.sources, filters.value.q) },
  )
})

/** What the list says when it has nothing to show. */
const empty = computed(() => {
  if (searchError.value) {
    return {
      title: "That search can't be understood",
      description: 'Fix it in the box above, or clear it to see the incidents again.',
      action: 'clear',
    }
  }
  if (everything.value === 0 && quieted.value > 0 && !filters.value.quieted) {
    return {
      title: 'Nothing needs you',
      description: `Every incident is one you called not suspicious or low priority. ${formatCount(quieted.value)} ${quieted.value === 1 ? 'is' : 'are'} hidden.`,
      action: 'quieted',
    }
  }
  if (everything.value === 0) {
    return {
      title: 'No incidents yet',
      description:
        'Incidents appear here when alerts and bans from your integrations are grouped by what they are about. Nothing has needed grouping yet.',
      action: 'integrations',
    }
  }
  if (narrowed.value > 0) {
    return {
      title: 'Nothing matches',
      description: 'No incident matches all of these choices.',
      action: 'clear',
    }
  }
  const { view } = filters.value
  return {
    title: view === 'active' ? 'Nothing needs you' : 'None here',
    description:
      view === 'active'
        ? `Every incident is resolved or dismissed. ${formatCount(everything.value)} in all.`
        : `No incident has this status. ${formatCount(everything.value)} in all.`,
    action: 'all',
  }
})

const updated = computed(() =>
  new Intl.DateTimeFormat(undefined, { timeStyle: 'medium' }).format(updatedAt.value as Date),
)

const notice = ref<{ show: (verdict: Judged) => void } | null>(null)
const bulkNotice = ref<{ show: (text: string, undo: BulkUndo | null) => void } | null>(null)

/** How many incidents are picked: all that match, or the ones ticked. */
const picked = computed(() =>
  picking.everything.value ? (data.value as IncidentPage).total : picking.picked.value.size,
)

/** Which they are, as the API is told: the ones ticked, or all that the list was asked for. */
const selection = computed<BulkSelection>(() =>
  picking.everything.value
    ? { matching: queryOf(filters.value, PAGE_SIZE) }
    : { ids: [...picking.picked.value] },
)

/** The change that is being looked over in a dialog, before it is made. */
const asking = ref<Change | null>(null)
const reviewing = ref(false)
const making = ref(false)
const failure = ref<string | null>(null)

/** A change to a few incidents is made at once, and can be taken back; one to many, or to all
 * that match, or any verdict (which holds for more than the incidents picked, and can say why),
 * is looked over first. */
function ask(change: Change) {
  failure.value = null
  if ('status' in change && !picking.everything.value && picked.value < LOOK_OVER_FROM) {
    void make(change, '')
    return
  }
  asking.value = change
  reviewing.value = true
}

async function make(change: Change, note: string) {
  making.value = true
  failure.value = null
  const said = 'verdict' in change && note.trim() ? { ...change, note: note.trim() } : change
  try {
    const result = await session.change((token) => changeIncidents(selection.value, said, token))
    reviewing.value = false
    bulkNotice.value?.show(didDo(change, result), result.undo)
    picking.clear()
    void load(true)
  } catch (error) {
    if (reviewing.value) failure.value = errorMessage(error)
    else bulkNotice.value?.show(errorMessage(error), null)
  } finally {
    making.value = false
  }
}

function askStatus(status: IncidentStatus) {
  ask({ status })
}

function askVerdict(verdict: VerdictKind) {
  ask({ verdict })
}

/** A card gave a verdict: say so, and ask again, since it can leave the list. */
function judged(verdict: Judged) {
  notice.value?.show(verdict)
  void load(true)
}

function pickView(view: ViewKey | undefined) {
  if (view) show({ view })
}

function pickSeverity(severity: Severity | null) {
  show({ severity })
}

function pickLane(lane: Lane | null) {
  show({ lane })
}

function pickConfidence(confidence: number) {
  show({ confidence })
}

function pickQuieted(include: boolean | null) {
  show({ quieted: include === true })
}

const searchBox = ref<{ focus: () => void } | null>(null)

/** The slash key goes to the search box from anywhere on the page but another field, and Escape
 * lets go of the incidents that were picked. */
function onKey(event: KeyboardEvent) {
  if (event.key === 'Escape' && picking.any.value && !reviewing.value) {
    picking.clear()
    return
  }
  if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return
  const { target } = event
  if (target instanceof Element && target.closest('input, textarea, select, [contenteditable]')) {
    return
  }
  event.preventDefault()
  searchBox.value?.focus()
}

/** The incidents on the list, as the links to them that can have the keyboard. */
const links = () => [...document.querySelectorAll<HTMLElement>('[data-test="incident"]')]

/** J and K move the keyboard from one incident to the next or the one before. */
function step(by: number) {
  const all = links()
  const at = all.indexOf(document.activeElement as HTMLElement)
  const last = all.length - 1
  const first = by > 0 ? 0 : last
  const to = at < 0 ? first : Math.min(last, Math.max(0, at + by))
  all[to]?.focus()
}

/** X picks the incident the keyboard is on, or takes it off. */
function pickFocused() {
  document.activeElement
    ?.closest('[data-test="incident-card"]')
    ?.querySelector<HTMLInputElement>('[data-test="incident-select"]')
    ?.click()
}

useShortcuts({
  j: () => {
    step(1)
  },
  k: () => {
    step(-1)
  },
  x: pickFocused,
})

onMounted(() => {
  void load()
  window.addEventListener('keydown', onKey)
})
onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKey)
})
usePolling(() => load(true), REFRESH_SECONDS * 1000)
</script>

<template>
  <AppPage class="incidents">
    <PageHeader
      title="Incidents"
      description="Alerts and bans from every integration that belong together, so you see one story instead of many rows."
    >
      <template #actions>
        <ListToolbar list="incidents" :asked="listed" />
        <IncidentLayoutToggle v-if="!phone" />
        <DensityToggle />
        <v-btn
          variant="text"
          :prepend-icon="RefreshCw"
          :loading="loading"
          data-test="refresh"
          @click="load()"
        >
          Refresh
        </v-btn>
      </template>
    </PageHeader>

    <LoadError
      v-if="loadError && !data"
      :message="loadError"
      :loading="loading"
      data-test="incidents-error"
      @retry="load()"
    />
    <template v-else-if="data">
      <v-alert v-if="loadError" type="warning" variant="tonal" data-test="incidents-stale">
        {{ loadError }} What is shown is from {{ updated }}.
      </v-alert>

      <SearchBox
        ref="searchBox"
        :kind="INCIDENT_SEARCH"
        :model-value="filters.q"
        :terms="terms"
        :error="searchError"
        @update:model-value="search"
      />

      <ScopeFilters :model-value="filters.q" @update:model-value="search" />

      <div class="incidents__views">
        <v-btn-toggle
          :model-value="filters.view"
          mandatory
          divided
          density="comfortable"
          variant="outlined"
          color="primary"
          aria-label="Show incidents that are"
          data-test="views"
          @update:model-value="pickView"
        >
          <v-btn
            v-for="view in VIEWS"
            :key="view.key"
            :value="view.key"
            :data-test="`view-${view.key}`"
          >
            {{ view.label }}
            <span
              class="incidents__count text-medium-emphasis tabular-nums"
              :data-test="`count-${view.key}`"
              >{{ formatCount(countIn(view.key, counts)) }}</span
            >
          </v-btn>
        </v-btn-toggle>
      </div>

      <div class="incidents__filters">
        <v-select
          label="Severity"
          :items="SEVERITY_FILTERS"
          item-title="label"
          item-value="value"
          :model-value="filters.severity"
          hide-details
          data-test="filter-severity"
          @update:model-value="pickSeverity"
        />
        <v-select
          label="Lane"
          :items="LANE_FILTERS"
          item-title="label"
          item-value="value"
          :model-value="filters.lane"
          hide-details
          data-test="filter-lane"
          @update:model-value="pickLane"
        />
        <v-select
          label="Confidence"
          :items="CONFIDENCE_FILTERS"
          item-title="label"
          item-value="value"
          :model-value="filters.confidence"
          hide-details
          data-test="filter-confidence"
          @update:model-value="pickConfidence"
        />
      </div>
      <div v-if="filters.family" class="incidents__kind" data-test="filter-family">
        <v-chip
          closable
          :close-label="'Show every kind'"
          variant="outlined"
          @click:close="show({ family: null })"
        >
          Only one kind of incident
        </v-chip>
        <v-btn
          variant="text"
          size="small"
          :to="{ name: 'family', params: { id: filters.family } }"
          data-test="filter-family-open"
        >
          Open the kind
        </v-btn>
      </div>
      <div v-if="narrowed > 0 || quieted > 0" class="incidents__options">
        <v-btn v-if="narrowed > 0" variant="text" data-test="clear-filters" @click="clearFilters">
          Clear filters
        </v-btn>
        <v-switch
          v-if="quieted > 0"
          :model-value="filters.quieted"
          :label="`Show ${formatCount(quieted)} quieted by your verdicts`"
          color="primary"
          density="comfortable"
          hide-details
          class="incidents__quieted"
          data-test="filter-quieted"
          @update:model-value="pickQuieted"
        />
      </div>

      <SearchFacets :groups="facetGroups" @toggle="toggleFacet" />

      <p
        v-if="searchError && items.length"
        class="text-body-medium text-medium-emphasis"
        data-test="search-stale"
      >
        These are the incidents from the last search that could be understood. Fix the search above
        to update them.
      </p>

      <BulkBar
        v-if="items.length"
        :count="picked"
        :total="data.total"
        :shown="items.length"
        :whole="picking.wholePage.value"
        :everything="picking.everything.value"
        :busy="making"
        @toggle-page="picking.togglePage"
        @pick-everything="picking.pickEverything"
        @clear="picking.clear"
        @status="askStatus"
        @verdict="askVerdict"
      />

      <IncidentTable
        v-if="items.length && asTable"
        :incidents="items"
        :grouping="layout.grouping"
        :names="kindNames"
        :has="picking.has"
        :more="remaining"
        @select="(id, range) => picking.toggle(id, range)"
        @select-many="picking.toggleMany"
      />
      <ul v-else-if="items.length" class="incidents__list" data-test="incident-list">
        <li v-for="item in items" :key="item.id">
          <IncidentCard
            :incident="item"
            selectable
            :selected="picking.has(item.id)"
            @judged="judged"
            @select="(range) => picking.toggle(item.id, range)"
          />
        </li>
      </ul>
      <v-card v-else class="pa-5 pa-sm-6" data-test="incidents-empty">
        <EmptyState :title="empty.title" :description="empty.description" :icon="ShieldCheck">
          <v-btn
            v-if="empty.action === 'integrations'"
            variant="tonal"
            color="primary"
            :to="{ name: 'integrations' }"
            data-test="empty-integrations"
          >
            See your integrations
          </v-btn>
          <v-btn
            v-else-if="empty.action === 'quieted'"
            variant="tonal"
            color="primary"
            data-test="empty-quieted"
            @click="pickQuieted(true)"
          >
            Show them
          </v-btn>
          <v-btn
            v-else-if="empty.action === 'clear'"
            variant="tonal"
            color="primary"
            data-test="empty-clear"
            @click="clearFilters"
          >
            Clear filters
          </v-btn>
          <v-btn
            v-else
            variant="tonal"
            color="primary"
            data-test="empty-all"
            @click="pickView('all')"
          >
            Show all incidents
          </v-btn>
        </EmptyState>
      </v-card>

      <div v-if="remaining > 0" class="incidents__more" data-test="more">
        <p class="text-body-medium text-medium-emphasis">
          Showing {{ formatCount(items.length) }} of {{ formatCount(data.total) }}.
        </p>
        <v-btn variant="outlined" :loading="loadingMore" data-test="show-more" @click="loadMore">
          Show {{ formatCount(Math.min(remaining, PAGE_SIZE)) }} more
        </v-btn>
      </div>

      <p class="text-body-medium text-medium-emphasis" data-test="updated">
        Updated {{ updated }}. This page asks again every {{ REFRESH_SECONDS }} seconds while it is
        open.
      </p>
    </template>
    <v-skeleton-loader v-else type="article, article" data-test="incidents-loading" />

    <BulkDialog
      v-if="asking"
      v-model="reviewing"
      :change="asking"
      :selection="selection"
      :count="picked"
      :busy="making"
      :error="failure"
      @confirm="(note) => make(asking as Change, note)"
    />
    <JudgedNotice ref="notice" @undone="load(true)" />
    <BulkNotice ref="bulkNotice" @undone="load(true)" />
  </AppPage>
</template>

<style scoped>
/* Six choices don't fit across a phone, so they scroll sideways rather than wrap into a block. */
.incidents__views {
  overflow-x: auto;
  padding-bottom: 0.25rem;
}

/* A choice cut off at the edge fades out, so it reads as more to scroll to; the last one has
   room at its end to scroll clear of the fade. */
@media (max-width: 599.98px) {
  .incidents__views {
    mask-image: linear-gradient(to right, #000 calc(100% - 1.5rem), transparent);
    scrollbar-width: none;
  }

  .incidents__views > :last-child {
    margin-inline-end: 1.5rem;
  }
}

.incidents__count {
  margin-inline-start: 0.5rem;
}

.incidents__filters {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr));
  align-items: start;
  gap: 0.75rem;
}

.incidents__kind {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.25rem 0.75rem;
}

.incidents__options {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0 1rem;
  margin-top: -0.75rem;
}

.incidents__quieted {
  margin-inline-start: auto;
}

/* One column, and more of them where the page has the room (see `AppPage`). */
.incidents__list {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(100%, 44rem), 1fr));
  gap: 0.75rem;
  margin: 0;
  padding: 0;
  list-style: none;
}

.incidents__more {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 0.5rem;
}

.incidents__more p {
  margin: 0;
}
</style>
