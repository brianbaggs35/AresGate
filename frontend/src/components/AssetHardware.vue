<script setup lang="ts">
import type { RandomizedAddress } from '@/api/assets'
import { formatAgo, formatDateTime } from '@/format'

/**
 * The hardware addresses a device has used, for one that makes up a new one now and then, as a
 * phone does on Wi-Fi so that it can't be followed. Each is listed with when it was first and last
 * seen and the addresses it had, the newest first.
 */
defineProps<{ used: readonly RandomizedAddress[] }>()
</script>

<template>
  <v-card class="hardware" data-test="asset-hardware">
    <div v-for="item in used" :key="item.mac" class="hardware__row" data-test="asset-hardware-mac">
      <span class="hardware__mac">{{ item.mac }}</span>
      <span class="text-body-medium text-medium-emphasis">
        First seen
        <time :datetime="item.first_seen_at" :title="formatDateTime(item.first_seen_at)">{{
          formatAgo(item.first_seen_at)
        }}</time>, last seen
        <time :datetime="item.last_seen_at" :title="formatDateTime(item.last_seen_at)">{{
          formatAgo(item.last_seen_at)
        }}</time>
      </span>
      <span
        v-if="item.addresses.length"
        class="text-body-medium text-medium-emphasis"
        data-test="asset-hardware-addresses"
      >
        With {{ item.addresses.join(', ') }}
      </span>
    </div>
  </v-card>
</template>

<style scoped>
.hardware__row {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 0.25rem 1rem;
  padding: 0.75rem 1rem;
}

.hardware__row + .hardware__row {
  border-block-start: thin solid rgba(var(--v-border-color), var(--v-border-opacity));
}

.hardware__mac {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  overflow-wrap: anywhere;
}
</style>
