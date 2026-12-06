<script setup lang="ts">
import { Radio } from '@lucide/vue'
import { ref, watch } from 'vue'

import { errorMessage } from '@/api/client'
import { MAX_CAPTURE_SECONDS, takeCapture, type Capture } from '@/api/captures'
import CaptureResult from '@/components/CaptureResult.vue'
import SectionCard from '@/components/SectionCard.vue'
import { useSessionStore } from '@/stores/session'

/**
 * Raw data from the network for one asset: ntopng listens to its address for a few seconds, and
 * the packets are shown as they were, who sent each to whom, over what, how big it was, the flags
 * of a TCP segment and the first bytes it carried. It is for looking, at what a camera is doing
 * when it should be asleep, say. Nothing of the capture is kept and it never goes to an AI, and
 * encrypted traffic shows as it is, bytes that mean nothing.
 */
const props = defineProps<{ addresses: readonly string[] }>()

const SECONDS = [5, 10, 20, MAX_CAPTURE_SECONDS]

const session = useSessionStore()
const address = ref(props.addresses[0] ?? '')
const seconds = ref(10)
const running = ref(false)
const failure = ref<string | null>(null)
const result = ref<Capture | null>(null)

// A page for another asset starts clear: what was captured was another host's.
watch(
  () => props.addresses.join(','),
  () => {
    if (!props.addresses.includes(address.value)) address.value = props.addresses[0] ?? ''
    result.value = null
    failure.value = null
  },
)

/** Listens, and shows what came. A failure says why, in ntopng's words where it gave them. */
async function capture() {
  running.value = true
  failure.value = null
  try {
    result.value = await session.change((token) => takeCapture(address.value, seconds.value, token))
  } catch (error) {
    result.value = null
    failure.value = errorMessage(error)
  } finally {
    running.value = false
  }
}
</script>

<template>
  <SectionCard
    title="Packets"
    description="Have ntopng listen to this device for a few seconds and show what it saw. Nothing is kept, and the packets are not sent to an AI."
    data-test="asset-capture"
  >
    <div class="controls">
      <v-select
        v-if="addresses.length > 1"
        v-model="address"
        :items="[...addresses]"
        label="Address"
        density="comfortable"
        hide-details
        class="controls__address"
        data-test="capture-address"
      />
      <v-btn-toggle
        v-model="seconds"
        mandatory
        density="comfortable"
        variant="outlined"
        divided
        aria-label="How long to listen"
        data-test="capture-seconds"
      >
        <v-btn v-for="item in SECONDS" :key="item" :value="item" :aria-pressed="seconds === item">
          {{ item }} s
        </v-btn>
      </v-btn-toggle>
      <v-btn
        color="primary"
        :prepend-icon="Radio"
        :loading="running"
        :disabled="!address"
        data-test="capture-start"
        @click="capture"
      >
        Capture packets
      </v-btn>
    </div>

    <output v-if="running" class="listening text-body-medium text-medium-emphasis mt-3">
      Listening for {{ seconds }} seconds…
    </output>

    <v-alert
      v-if="failure"
      type="error"
      variant="tonal"
      density="comfortable"
      class="mt-4"
      data-test="capture-failure"
    >
      {{ failure }}
    </v-alert>

    <CaptureResult v-if="result" :capture="result" />
  </SectionCard>
</template>

<style scoped>
.controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}

.controls__address {
  max-width: 260px;
}

.listening {
  display: block;
}
</style>
