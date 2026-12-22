<script setup lang="ts">
import { Undo2 } from '@lucide/vue'
import { computed, onMounted, ref } from 'vue'

import {
  fetchAutopilot,
  saveAutopilot,
  undoAutopilot,
  type Autopilot,
  type AutopilotAction,
} from '@/api/autopilot'
import { errorMessage } from '@/api/client'
import LoadError from '@/components/LoadError.vue'
import SectionCard from '@/components/SectionCard.vue'
import { formatAgo } from '@/format'
import { useSessionStore } from '@/stores/session'

/**
 * Settings > Autopilot: the one switch that lets AresGate run itself, what that does, what it needs
 * to be of use, and what it has tidied, each of which can be taken back. The switch acts at once.
 */
const session = useSessionStore()

const kept = ref<Autopilot | null>(null)
const loadError = ref<string | null>(null)
const loading = ref(false)
const saving = ref(false)
const undoing = ref<number | null>(null)
const failure = ref<string | null>(null)

// Only the latest few of each action's incidents are linked; the rest are counted.
const SHOWN = 6
const shown = (action: AutopilotAction) => action.incidents.slice(0, SHOWN)
const more = (action: AutopilotAction) => Math.max(0, action.incidents.length - SHOWN)

const missing = computed(() => {
  const found = kept.value as Autopilot
  if (!found.enabled) return null
  if (!found.ai) return 'ai'
  return found.reads ? null : 'level'
})

async function load() {
  loading.value = true
  loadError.value = null
  try {
    kept.value = await session.call(fetchAutopilot)
  } catch (error) {
    loadError.value = errorMessage(error)
  } finally {
    loading.value = false
  }
}

async function turn(on: boolean) {
  saving.value = true
  failure.value = null
  try {
    kept.value = await session.change((token) => saveAutopilot(on, token))
  } catch (error) {
    failure.value = errorMessage(error)
  } finally {
    saving.value = false
  }
}

async function undo(action: AutopilotAction) {
  undoing.value = action.id
  failure.value = null
  try {
    const undone = await session.change((token) => undoAutopilot(action.id, token))
    const found = kept.value as Autopilot
    kept.value = {
      ...found,
      actions: found.actions.map((each) => (each.id === undone.id ? undone : each)),
    }
  } catch (error) {
    failure.value = errorMessage(error)
  } finally {
    undoing.value = null
  }
}

onMounted(load)
</script>

<template>
  <LoadError
    v-if="loadError && !kept"
    :message="loadError"
    :loading="loading"
    data-test="autopilot-error"
    @retry="load"
  />
  <v-skeleton-loader v-else-if="!kept" type="card, card" data-test="autopilot-loading" />
  <template v-else>
    <SectionCard
      title="Autopilot"
      description="One switch: AresGate reviews, classifies and tidies up by itself, and you look when something is a real threat."
      data-test="autopilot-card"
    >
      <v-switch
        :model-value="kept.enabled"
        :label="kept.enabled ? 'Autopilot is on' : 'Autopilot is off'"
        :loading="saving"
        :disabled="saving"
        color="primary"
        hide-details
        data-test="autopilot-switch"
        @update:model-value="turn(Boolean($event))"
      />
      <ul class="does text-body-large" data-test="autopilot-does">
        <li>
          The AI's decisions count without waiting for you. They stay on the Review page, where you
          can still disagree.
        </li>
        <li>
          What the AI is sure is a false positive is cleared, within the limits you set for
          clearing.
        </li>
        <li>
          Repeats, old incidents and knocks at the door that have been quiet for a day are resolved,
          and agent findings that need nobody leave Mission control.
        </li>
      </ul>
      <p class="never text-body-medium text-medium-emphasis">
        It only changes AresGate's own records: it never blocks anything or touches your network.
        Critical incidents and anything you have decided about are left to you.
      </p>
      <v-alert
        v-if="missing === 'ai'"
        type="info"
        variant="tonal"
        density="compact"
        data-test="autopilot-no-ai"
      >
        AI is off, so only the tidying happens.
        <router-link :to="{ name: 'settings-ai' }">Turn it on under AI</router-link>.
      </v-alert>
      <v-alert
        v-else-if="missing === 'level'"
        type="info"
        variant="tonal"
        density="compact"
        data-test="autopilot-no-reads"
      >
        Your AI usage level reads no incidents by itself, so the AI classifies only what you ask.
        <router-link :to="{ name: 'ai-usage' }">Change the usage level</router-link>.
      </v-alert>
      <v-alert
        v-if="failure"
        type="error"
        variant="tonal"
        role="alert"
        data-test="autopilot-failure"
      >
        {{ failure }}
      </v-alert>
    </SectionCard>

    <SectionCard
      title="What it has tidied"
      description="The incidents it resolved and the findings it cleared. Take any of them back and it won't do it again."
      data-test="autopilot-actions"
    >
      <p
        v-if="kept.actions.length === 0"
        class="text-body-large text-medium-emphasis"
        data-test="autopilot-none"
      >
        Nothing yet.
      </p>
      <ul v-else class="actions">
        <li
          v-for="action in kept.actions"
          :key="action.id"
          class="action"
          data-test="autopilot-action"
        >
          <div class="action__words">
            <span class="text-title-medium">{{ action.title }}</span>
            <span class="text-body-medium text-medium-emphasis">{{ action.detail }}</span>
            <span class="action__about text-body-small text-medium-emphasis">
              <span>{{ formatAgo(action.created_at) }}</span>
              <router-link
                v-for="id in shown(action)"
                :key="id"
                :to="{ name: 'incident', params: { id } }"
              >
                Incident {{ id }}
              </router-link>
              <span v-if="more(action)">and {{ more(action) }} more</span>
            </span>
          </div>
          <span
            v-if="action.undone_at"
            class="text-body-medium text-medium-emphasis"
            data-test="autopilot-undone"
          >
            Taken back
          </span>
          <v-btn
            v-else
            variant="text"
            :prepend-icon="Undo2"
            :loading="undoing === action.id"
            :disabled="undoing !== null"
            :aria-label="`Take back: ${action.title}`"
            data-test="autopilot-undo"
            @click="undo(action)"
          >
            Take back
          </v-btn>
        </li>
      </ul>
    </SectionCard>
  </template>
</template>

<style scoped>
.does {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
  padding-inline-start: 1.25rem;
  margin-block: 1rem;
}

.never {
  margin-block-end: 1rem;
}

.actions {
  display: flex;
  flex-direction: column;
  gap: 1rem;
  padding: 0;
  list-style: none;
}

.action {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem 1rem;
  align-items: center;
  justify-content: space-between;
}

.action__words {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.action__about {
  display: flex;
  flex-wrap: wrap;
  gap: 0 0.75rem;
}
</style>
