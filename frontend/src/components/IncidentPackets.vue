<script setup lang="ts">
import { onMounted, ref } from 'vue'

import { fetchIncidentPackets, type IncidentCapture } from '@/api/incidents'
import CaptureResult from '@/components/CaptureResult.vue'
import SectionCard from '@/components/SectionCard.vue'
import { formatDateTime } from '@/format'
import { useSessionStore } from '@/stores/session'

/**
 * The packets ntopng caught while a threat was going on, when the owner allowed it: what the
 * address sent and received, shown as they were. The latest capture is open and the earlier ones
 * are one click away. Nothing is shown for an incident that was not captured, and a failure to ask
 * leaves the page as it was. What a packet carries can be private, so it never goes to an AI.
 */
const props = defineProps<{ incidentId: number }>()

const session = useSessionStore()
const captures = ref<IncidentCapture[]>([])
const open = ref<number[]>([])

onMounted(async () => {
  try {
    captures.value = await session.call(() => fetchIncidentPackets(props.incidentId))
    open.value = captures.value.slice(0, 1).map((each) => each.id)
  } catch {
    // The incident is still there to read without its packets.
  }
})
</script>

<template>
  <SectionCard
    v-if="captures.length"
    title="Packets caught while it was going on"
    description="What ntopng saw this address send and receive while the threat was going on, as it was sent. What a packet carries can be private, so it is kept here and never sent to an AI."
    data-test="packets-card"
  >
    <v-expansion-panels v-model="open" variant="accordion" multiple>
      <v-expansion-panel
        v-for="capture in captures"
        :key="capture.id"
        :value="capture.id"
        data-test="packets-capture"
      >
        <v-expansion-panel-title>
          <span class="text-title-medium">{{ formatDateTime(capture.taken_at) }}</span>
          <v-chip size="small" variant="tonal" class="ml-3">
            {{ capture.total }} {{ capture.total === 1 ? 'packet' : 'packets' }}
          </v-chip>
        </v-expansion-panel-title>
        <v-expansion-panel-text>
          <CaptureResult :capture="capture" />
        </v-expansion-panel-text>
      </v-expansion-panel>
    </v-expansion-panels>
  </SectionCard>
</template>
