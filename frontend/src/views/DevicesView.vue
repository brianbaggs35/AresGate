<script setup lang="ts">
import { Radar, RefreshCw } from '@lucide/vue'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import {
  DEVICE_DIRECTIONS,
  deviceParams,
  fetchDevices,
  type Device,
  type DevicePage,
} from '@/api/devices'
import { errorMessage } from '@/api/client'
import { fetchAddressTrends } from '@/api/trends'
import AppPage from '@/components/AppPage.vue'
import AssetSearch from '@/components/AssetSearch.vue'
import DeviceCard from '@/components/DeviceCard.vue'
import EmptyState from '@/components/EmptyState.vue'
import ListToolbar from '@/components/ListToolbar.vue'
import LoadError from '@/components/LoadError.vue'
import PageHeader from '@/components/PageHeader.vue'
import {
  DEVICE_AREAS,
  DEVICE_TABS,
  DIRECTION,
  INTERNET_DIRECTION,
  NO_FILTERS,
  SCOPE,
  SORTS,
  TAB,
  activeFilters,
  filtersOf,
  queryOf,
  routeQuery,
  tabOf,
  type Filters,
} from '@/devices'
import { formatCount } from '@/format'
import { usePolling } from '@/polling'
import { useSessionStore } from '@/stores/session'
import { activityOf, useTrend } from '@/trends'

/** How many devices the page asks for at a time. */
const PAGE_SIZE = 30
/** How often the page asks again while it is on screen. */
const REFRESH_SECONDS = 30

/**
 * Every address that took part in a connection your connected programs reported over the last
 * week: your own devices and the ones on the Internet side, with how many connections were made
 * to each and by each, the ports they used, and the incidents they are in. It opens on your own
 * network, since the Internet side can be thousands of strangers; that has a tab of its own. What
 * the list is narrowed to is in the address of the page, so a link or the back button brings it
 * back as it was.
 */
const session = useSessionStore()
const route = useRoute()
const router = useRouter()

const filters = computed(() => filtersOf(route.query))
/** The filters as the API takes them, which is also what a file of the list is made of. */
const listed = computed(() => deviceParams(queryOf(filters.value, PAGE_SIZE)))

function show(next: Partial<Filters>) {
  void router.replace({ query: routeQuery({ ...filters.value, ...next }) })
}

const data = ref<DevicePage | null>(null)
/** The devices on screen: the first page, and any that were asked for after it. */
const items = ref<Device[]>([])
const loadError = ref<string | null>(null)
const loading = ref(false)
const loadingMore = ref(false)
const updatedAt = ref<Date | null>(null)
/** Which load is the newest, so the answer to an older one (for other filters) is dropped. */
let latest = 0

// How each device on screen has been going this week, asked once for all of them after the list.
const { trend: week } = useTrend(
  () => (items.value.length ? items.value.map(({ address }) => address).join(',') : null),
  () => fetchAddressTrends(items.value.map(({ address }) => address)),
)
const activity = (address: string) =>
  (week.value ? activityOf(week.value, address) : null) ?? undefined

/** Fetches the devices. A refresh in the background (`quiet`) leaves what is on screen as it is
 * until the answer comes, and keeps it if there is none. A `fresh` one starts from the first page,
 * however far the list had been shown. */
async function load(quiet = false, fresh = false) {
  const mine = ++latest
  const asked = filters.value
  if (!quiet) loading.value = true
  try {
    const limit = fresh ? PAGE_SIZE : Math.max(PAGE_SIZE, items.value.length)
    const page = await session.call(() => fetchDevices(queryOf(asked, limit)))
    if (mine !== latest) return
    data.value = page
    items.value = page.items
    updatedAt.value = new Date()
    loadError.value = null
  } catch (error) {
    if (mine !== latest) return
    loadError.value = errorMessage(error)
  } finally {
    if (mine === latest) loading.value = false
  }
}

async function loadMore() {
  const mine = ++latest
  loadingMore.value = true
  try {
    const page = await session.call(() =>
      fetchDevices(queryOf(filters.value, PAGE_SIZE, items.value.length)),
    )
    if (mine !== latest) return
    data.value = page
    items.value = [...items.value, ...page.items]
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
  void load(false, true)
})

const page = computed(() => data.value as DevicePage)
const narrowed = computed(() => activeFilters(filters.value))
const remaining = computed(() => page.value.total - items.value.length)
const tab = computed(() => tabOf(filters.value.scope))

const plural = (count: number, one: string, many: string) =>
  `${formatCount(count)} ${count === 1 ? one : many}`

const description = computed(() => {
  if (!data.value || narrowed.value > 0 || page.value.counts.all === 0) {
    return 'Every address that connected to your network or that your devices connected to.'
  }
  const { network, outside } = page.value.counts
  return `${plural(network, 'device', 'devices')} on your network and ${plural(outside, 'address', 'addresses')} on the Internet this week.`
})

/** The tabs, each with how many it would show. */
const tabs = computed(() =>
  DEVICE_TABS.map((key) => ({ key, label: TAB[key].label, count: page.value.counts[key] })),
)

/** The kinds of device on your own network that the list can be narrowed to. */
const kinds = computed(() => {
  const { network, yours, local } = page.value.counts
  return [
    { value: 'network', title: `All (${formatCount(network)})` },
    { value: 'yours', title: `${SCOPE.yours.label} (${formatCount(yours)})` },
    { value: 'local', title: `${SCOPE.local.label} (${formatCount(local)})` },
  ]
})

const directions = computed(() => [
  { value: '', title: 'Any' },
  ...DEVICE_DIRECTIONS.map((key) => ({
    value: key,
    title: tab.value === 'outside' ? INTERNET_DIRECTION[key] : DIRECTION[key].label,
  })),
])

/** The tab to point to from an empty one, if it has something. */
const OTHER_TAB = {
  network: { tab: 'outside', label: 'Look on the Internet' },
  outside: { tab: 'network', label: 'Look on your network' },
  all: null,
} as const

/** What the list says when it has nothing to show, and the other tab that has something. */
const empty = computed(() => {
  const { all, network, outside } = page.value.counts
  if (all === 0 && narrowed.value === 0) {
    return {
      title: 'No connections yet',
      description: `Devices appear here once a connected program reports a connection, such as a firewall block or an alert. Nothing has been reported in the last ${page.value.days} days.`,
      clear: false,
      integrations: true,
      other: null,
    }
  }
  const found = { network, outside }
  const elsewhere = OTHER_TAB[tab.value]
  const quiet = tab.value === 'outside' ? 'Nothing on the Internet' : 'Nothing on your own network'
  return {
    title: narrowed.value > 0 ? 'Nothing matches' : `${quiet} this week`,
    description:
      narrowed.value > 0
        ? 'No device matches all of these choices.'
        : 'No connection reported in this time names one.',
    clear: narrowed.value > 0,
    integrations: false,
    other: elsewhere && found[elsewhere.tab] > 0 ? elsewhere : null,
  }
})

const updated = computed(() =>
  new Intl.DateTimeFormat(undefined, { timeStyle: 'medium' }).format(updatedAt.value as Date),
)

function pickArea(area: string | undefined) {
  const scope = DEVICE_AREAS.find((each) => each === area)
  if (scope) show({ scope })
}

function pickDirection(direction: string) {
  show({ direction: DEVICE_DIRECTIONS.find((each) => each === direction) ?? null })
}

/** Takes every choice off but the tab and the order. */
function clearFilters() {
  show({ ...NO_FILTERS, scope: tab.value, sort: filters.value.sort })
}

const search = ref<{ focus: () => void } | null>(null)

/** The slash key goes to the search box from anywhere on the page but another field. */
function onKey(event: KeyboardEvent) {
  if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return
  const { target } = event
  if (target instanceof Element && target.closest('input, textarea, select, [contenteditable]')) {
    return
  }
  event.preventDefault()
  search.value?.focus()
}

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
  <AppPage class="devices">
    <PageHeader title="Devices" :description="description">
      <template #actions>
        <ListToolbar list="devices" :asked="listed" />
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
      data-test="devices-error"
      @retry="load()"
    />
    <template v-else-if="data">
      <v-alert v-if="loadError" type="warning" variant="tonal" data-test="devices-stale">
        {{ loadError }} What is shown is from {{ updated }}.
      </v-alert>

      <AssetSearch
        ref="search"
        :model-value="filters.q"
        label="Search devices"
        placeholder="Address, name or the asset it is"
        @update:model-value="show({ q: $event })"
      />

      <div class="devices__views">
        <v-btn-toggle
          :model-value="tab"
          mandatory
          divided
          density="comfortable"
          variant="outlined"
          color="primary"
          aria-label="Show devices that are"
          data-test="views"
          @update:model-value="pickArea"
        >
          <v-btn
            v-for="view in tabs"
            :key="view.key"
            :value="view.key"
            :aria-pressed="tab === view.key"
            :data-test="`view-${view.key}`"
          >
            {{ view.label }}
            <span
              class="devices__count text-medium-emphasis tabular-nums"
              :data-test="`count-${view.key}`"
              >{{ formatCount(view.count) }}</span
            >
          </v-btn>
        </v-btn-toggle>
      </div>
      <p class="devices__note text-body-medium text-medium-emphasis" data-test="tab-note">
        {{ TAB[tab].note }}
      </p>

      <div class="devices__filters">
        <v-select
          v-if="tab === 'network'"
          label="Show"
          :items="kinds"
          :model-value="filters.scope"
          density="comfortable"
          hide-details
          data-test="filter-kind"
          @update:model-value="pickArea"
        />
        <v-select
          label="Connections"
          :items="directions"
          :model-value="filters.direction ?? ''"
          density="comfortable"
          hide-details
          data-test="filter-direction"
          @update:model-value="pickDirection"
        />
        <v-select
          label="Order"
          :items="SORTS"
          item-title="label"
          item-value="value"
          :model-value="filters.sort"
          density="comfortable"
          hide-details
          data-test="filter-sort"
          @update:model-value="show({ sort: $event })"
        />
        <v-btn
          :variant="filters.flagged ? 'tonal' : 'outlined'"
          :color="filters.flagged ? 'primary' : undefined"
          :aria-pressed="filters.flagged"
          density="comfortable"
          data-test="filter-flagged"
          @click="show({ flagged: !filters.flagged })"
        >
          In an incident
        </v-btn>
        <v-btn v-if="narrowed > 0" variant="text" data-test="clear-filters" @click="clearFilters">
          Clear filters
        </v-btn>
      </div>

      <h2 class="sr-only">Devices</h2>
      <ul v-if="items.length" class="devices__list" data-test="device-list">
        <li v-for="item in items" :key="item.address">
          <DeviceCard :device="item" :trend="activity(item.address)" />
        </li>
      </ul>
      <v-card v-else-if="!loading" class="pa-5 pa-sm-6" data-test="devices-empty">
        <EmptyState :title="empty.title" :description="empty.description" :icon="Radar">
          <v-btn
            v-if="empty.integrations"
            variant="tonal"
            color="primary"
            :to="{ name: 'integrations' }"
            data-test="empty-integrations"
          >
            See your integrations
          </v-btn>
          <v-btn
            v-if="empty.other"
            variant="tonal"
            color="primary"
            data-test="empty-other"
            @click="pickArea(empty.other.tab)"
          >
            {{ empty.other.label }}
          </v-btn>
          <v-btn v-if="empty.clear" variant="text" data-test="empty-clear" @click="clearFilters">
            Clear filters
          </v-btn>
        </EmptyState>
      </v-card>

      <div v-if="remaining > 0" class="devices__more" data-test="more">
        <p class="text-body-medium text-medium-emphasis">
          Showing {{ formatCount(items.length) }} of {{ formatCount(page.total) }}.
        </p>
        <v-btn variant="outlined" :loading="loadingMore" data-test="show-more" @click="loadMore">
          Show {{ formatCount(Math.min(remaining, PAGE_SIZE)) }} more
        </v-btn>
      </div>

      <p
        v-if="page.capped"
        class="text-body-medium text-medium-emphasis"
        data-test="devices-capped"
      >
        More addresses were seen this week than are read. These are the ones seen most recently.
      </p>
      <p class="text-body-medium text-medium-emphasis" data-test="devices-note">
        A connection here is an event your connected programs reported over the last
        {{ page.days }} days, such as a firewall block or an alert. It is not every packet on the
        network. In means something connected to the device; out means the device connected to
        something.
      </p>
      <p class="text-body-medium text-medium-emphasis" data-test="updated">
        Updated {{ updated }}. This page asks again every {{ REFRESH_SECONDS }} seconds while it is
        open.
      </p>
    </template>
    <v-skeleton-loader v-else type="article, article" data-test="devices-loading" />
  </AppPage>
</template>

<style scoped>
/* Four choices don't fit across a phone, so they scroll sideways rather than wrap into a block. */
.devices__views {
  overflow-x: auto;
  padding-bottom: 0.25rem;
}

/* A choice cut off at the edge fades out, so it reads as more to scroll to. */
@media (max-width: 599.98px) {
  .devices__views {
    mask-image: linear-gradient(to right, #000 calc(100% - 1.5rem), transparent);
    scrollbar-width: none;
  }

  .devices__views > :last-child {
    margin-inline-end: 1.5rem;
  }
}

.devices__count {
  margin-inline-start: 0.5rem;
}

.devices__note {
  margin: 0;
}

.devices__filters {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(9rem, 20rem));
  align-items: start;
  gap: 0.75rem;
}

/* One column, and more of them where the page has the room (see `AppPage`). */
.devices__list {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(100%, 44rem), 1fr));
  gap: 0.75rem;
  margin: 0;
  padding: 0;
  list-style: none;
}

.devices__more {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 0.5rem;
}

.devices__more p {
  margin: 0;
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
</style>
