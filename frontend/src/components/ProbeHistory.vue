<script setup lang="ts">
import { Radar, ShieldAlert, Undo2 } from '@lucide/vue'
import { ref } from 'vue'

import { errorMessage } from '@/api/client'
import { callProbe, type Probe, type ProbeCall } from '@/api/probes'
import SectionCard from '@/components/SectionCard.vue'
import { formatAgo, formatDateTime } from '@/format'
import { PROBE_STATUS, ownerSaid, scanSummary } from '@/probes'
import { useSessionStore } from '@/stores/session'

/**
 * What AresGate has learned of an address as a scanner: where it stands and why, what it did and
 * what the internet says of it, with the owner's word on it, which comes before all of that.
 */
const props = defineProps<{ probe: Probe }>()
const emit = defineEmits<{
  /** The owner's word on the address was changed, with what is now known of it. */
  changed: [Probe]
}>()

const session = useSessionStore()
const busy = ref(false)
const failure = ref<string | null>(null)

async function say(call: ProbeCall | null) {
  busy.value = true
  failure.value = null
  try {
    emit('changed', await session.change((token) => callProbe(props.probe.address, call, token)))
  } catch (error) {
    failure.value = errorMessage(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <SectionCard
    title="This address as a scanner"
    description="What AresGate has learned of it from the incidents it has made. Only an address that only ever scans has its scanning set aside; one that goes further is never set aside."
    data-test="probe-card"
  >
    <div class="probe-history">
      <v-chip
        :color="PROBE_STATUS[probe.status].color"
        :prepend-icon="PROBE_STATUS[probe.status].icon"
        :title="PROBE_STATUS[probe.status].meaning"
        data-test="probe-status"
      >
        {{ PROBE_STATUS[probe.status].label }}
      </v-chip>
      <p class="text-body-large" data-test="probe-reason">{{ probe.reason }}</p>
      <ul class="probe-history__facts text-body-medium">
        <li data-test="probe-summary">{{ scanSummary(probe) }}.</li>
        <li data-test="probe-seen">
          First seen scanning {{ formatDateTime(probe.first_seen_at) }}, last
          {{ formatAgo(probe.last_seen_at) }}.
        </li>
        <li v-if="probe.internet_scanner" data-test="probe-greynoise">
          GreyNoise has seen it scan the whole internet.
        </li>
        <li v-if="probe.ai_probe" data-test="probe-ai">
          An AI that read one of its incidents called it a probe or noise.
        </li>
        <li v-if="probe.escalated_at" data-test="probe-turned">
          It went beyond scanning {{ formatAgo(probe.escalated_at) }}.
        </li>
        <li v-if="ownerSaid(probe)" data-test="probe-owner">{{ ownerSaid(probe) }}</li>
      </ul>
      <p v-if="failure" class="text-error" role="alert" data-test="probe-failure">{{ failure }}</p>
      <div class="probe-history__actions">
        <v-btn
          v-if="probe.owner_call !== 'scanner'"
          variant="tonal"
          :prepend-icon="Radar"
          :disabled="busy"
          data-test="probe-scanner"
          @click="say('scanner')"
        >
          It is a scanner
        </v-btn>
        <v-btn
          v-if="probe.owner_call !== 'loud'"
          variant="tonal"
          :prepend-icon="ShieldAlert"
          :disabled="busy"
          data-test="probe-loud"
          @click="say('loud')"
        >
          Keep its alerts loud
        </v-btn>
        <v-btn
          v-if="probe.owner_call"
          variant="text"
          :prepend-icon="Undo2"
          :disabled="busy"
          data-test="probe-take-back"
          @click="say(null)"
        >
          Take my word back
        </v-btn>
      </div>
    </div>
  </SectionCard>
</template>

<style scoped>
.probe-history {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 0.75rem;
}

.probe-history__facts {
  margin: 0;
  padding-left: 1.25rem;
}

.probe-history__actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}
</style>
