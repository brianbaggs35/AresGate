<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

import {
  fetchNetworkContext,
  previewNetworkContext,
  saveNetworkContext,
  type NetworkContext,
  type NetworkContextPreview,
} from '@/api/aiContext'
import { errorMessage } from '@/api/client'
import LoadError from '@/components/LoadError.vue'
import SectionCard from '@/components/SectionCard.vue'
import { useSessionStore } from '@/stores/session'

/**
 * Settings > AI > About your network: what the owner tells the AI in their own words, which every
 * question is given. The card can show what the chosen provider would read of it, with the
 * stand-ins in place, before or after it is kept.
 */

/** Starting points, each a heading with an example to write over. */
const TOPICS = [
  { key: 'devices', title: 'Devices', text: 'Devices:\n- The NAS runs the backups.' },
  {
    key: 'expected',
    title: 'Expected traffic',
    text: 'Expected:\n- The NAS uploads to cloud storage at night.',
  },
  {
    key: 'outside',
    title: 'Open to the internet',
    text: 'Open to the internet:\n- A VPN on port 51820.',
  },
  {
    key: 'matters',
    title: 'What matters most',
    text: 'What matters most:\n- The work laptop must never talk to unknown servers.',
  },
] as const

const LEVEL_WORDS = { strict: 'Strict', balanced: 'Balanced', local: 'Local' } as const

const session = useSessionStore()

const kept = ref<NetworkContext | null>(null)
const draft = ref('')
const loading = ref(false)
const loadError = ref<string | null>(null)
const saving = ref(false)
const saved = ref(false)
const previewing = ref(false)
const preview = ref<NetworkContextPreview | null>(null)
const failure = ref<string | null>(null)

const changed = computed(() => draft.value !== kept.value?.text)
const readBy = computed(() => {
  const shown = preview.value as NetworkContextPreview
  return `As ${shown.provider ?? 'a hosted provider'} would read it (${LEVEL_WORDS[shown.level]}):`
})

async function load() {
  loading.value = true
  loadError.value = null
  try {
    const found = await session.call(fetchNetworkContext)
    kept.value = found
    draft.value = found.text
  } catch (error) {
    loadError.value = errorMessage(error)
  } finally {
    loading.value = false
  }
}

/** What is said about a draft no longer holds once it is changed. */
function type(text: string) {
  draft.value = text
  saved.value = false
  preview.value = null
  failure.value = null
}

function start(text: string) {
  const before = draft.value.trimEnd()
  type(before ? `${before}\n\n${text}` : text)
}

function discard() {
  type((kept.value as NetworkContext).text)
}

async function save() {
  saving.value = true
  failure.value = null
  try {
    const found = await session.change((token) => saveNetworkContext(draft.value, token))
    kept.value = found
    draft.value = found.text
    saved.value = true
  } catch (error) {
    failure.value = errorMessage(error)
  } finally {
    saving.value = false
  }
}

async function show() {
  previewing.value = true
  failure.value = null
  const wanted = draft.value
  try {
    const found = await session.change((token) => previewNetworkContext(wanted, token))
    // Words typed since are not what this shows.
    if (wanted === draft.value) preview.value = found
  } catch (error) {
    failure.value = errorMessage(error)
  } finally {
    previewing.value = false
  }
}

onMounted(load)
</script>

<template>
  <SectionCard
    title="About your network"
    description="Say what is normal here and what matters, in your own words. Every question to the AI is given it: readings of incidents, the agents and the assistant."
    data-test="network-context-card"
  >
    <LoadError
      v-if="loadError && !kept"
      :message="loadError"
      :loading="loading"
      data-test="network-context-error"
      @retry="load"
    />
    <v-skeleton-loader v-else-if="!kept" type="paragraph" />
    <form v-else class="context" novalidate @submit.prevent="save">
      <div class="context__topics">
        <span class="text-body-medium text-medium-emphasis">Start with:</span>
        <v-chip
          v-for="topic in TOPICS"
          :key="topic.key"
          variant="outlined"
          :data-test="`context-topic-${topic.key}`"
          @click="start(topic.text)"
        >
          {{ topic.title }}
        </v-chip>
      </div>
      <v-textarea
        label="What the AI should know"
        :model-value="draft"
        :counter="kept.max_length"
        :maxlength="kept.max_length"
        rows="6"
        max-rows="20"
        auto-grow
        placeholder="192.168.30.0/24 is where the cameras are. The NAS backs up to the cloud at night."
        hint="Passwords and keys are taken out. Addresses and the names of devices AresGate knows are replaced like everywhere else. Other words are sent as you write them."
        persistent-hint
        data-test="network-context-text"
        @update:model-value="type($event)"
      />
      <div v-if="preview" class="context__preview" data-test="network-context-preview">
        <p class="text-body-medium">{{ preview.text ? readBy : 'Nothing would be sent.' }}</p>
        <pre v-if="preview.text" class="context__sent text-body-medium" tabindex="0">{{
          preview.text
        }}</pre>
      </div>
      <v-alert
        v-if="failure"
        type="error"
        variant="tonal"
        density="compact"
        data-test="network-context-failure"
      >
        {{ failure }}
      </v-alert>
      <div class="context__actions">
        <v-btn
          type="submit"
          color="primary"
          :disabled="!changed"
          :loading="saving"
          data-test="network-context-save"
        >
          Save
        </v-btn>
        <v-btn v-if="changed" variant="text" data-test="network-context-discard" @click="discard">
          Discard
        </v-btn>
        <v-btn
          variant="outlined"
          :disabled="!draft.trim()"
          :loading="previewing"
          data-test="network-context-show"
          @click="show"
        >
          Show what is sent
        </v-btn>
        <output class="text-body-medium text-medium-emphasis" data-test="network-context-saved">
          {{ saved ? 'Saved. It is used from the next question on.' : '' }}
        </output>
      </div>
    </form>
  </SectionCard>
</template>

<style scoped>
.context {
  display: flex;
  flex-direction: column;
  gap: 1rem;
}

.context__topics,
.context__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
}

.context__preview p {
  margin: 0 0 0.5rem;
}

.context__sent {
  max-height: 20rem;
  margin: 0;
  padding: 0.75rem 1rem;
  overflow: auto;
  border-radius: 8px;
  background: rgba(var(--v-theme-on-surface), 0.06);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
</style>
