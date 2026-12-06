<script setup lang="ts">
import { Check, ChevronRight, Newspaper, ShieldCheck } from '@lucide/vue'
import { computed, ref } from 'vue'

import { reviewFinding, type Agent, type AttentionItem, type Briefing } from '@/api/agents'
import { errorMessage } from '@/api/client'
import { agentIcon, fleetLine, severityOf } from '@/agents'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import SeverityChip from '@/components/SeverityChip.vue'
import { formatAgo } from '@/format'
import { useSessionStore } from '@/stores/session'

/**
 * The agents as one team, at the top of their page: whether anything needs the owner, the latest
 * daily briefing if an agent writes one, and the findings that matter most, each leading to the
 * agent run that raised it. It says "all quiet" when it is, which is the answer most days.
 *
 * Each finding can be cleared: verified (the owner checked it) or marked safe. A finding that
 * names incidents offers, when it is marked safe, to mark those incidents not suspicious too.
 * It tells whoever shows it what was done, so that they look again.
 */
const props = defineProps<{
  agents: readonly Agent[]
  attention: readonly AttentionItem[]
  total: number
  briefing: Briefing | null
}>()

const emit = defineEmits<{ reviewed: [text: string] }>()

const session = useSessionStore()
const line = computed(() => fleetLine(props.agents, props.total))
const more = computed(() => props.total - props.attention.length)

const busy = ref(false)
const problem = ref<string | null>(null)
// The finding being marked safe, while the owner chooses whether what it names is safe too.
const marking = ref<AttentionItem | null>(null)
const related = ref(false)

const incidentsOf = (item: AttentionItem) => item.cites.filter((cite) => cite.kind === 'incident')
const asking = computed({
  get: () => marking.value !== null,
  set: (open: boolean) => {
    if (!open) marking.value = null
  },
})

/** What is said of the incidents that were marked along with a finding, if there were any. */
function markedLine(count: number): string {
  if (count === 0) return ''
  const were = count === 1 ? 'incident was' : 'incidents were'
  return ` ${count} ${were} marked not suspicious.`
}

async function clear(item: AttentionItem, decision: 'verified' | 'safe', withRelated: boolean) {
  busy.value = true
  problem.value = null
  try {
    const done = await session.change((token) =>
      reviewFinding(item.agent_id, item.title, decision, withRelated, token),
    )
    marking.value = null
    emit('reviewed', `"${item.title}" is cleared as ${decision}.${markedLine(done.incidents)}`)
  } catch (error) {
    problem.value = errorMessage(error)
  } finally {
    busy.value = false
  }
}

/** Marks a finding safe: at once, or after asking where it names incidents. */
function markSafe(item: AttentionItem) {
  if (incidentsOf(item).length === 0) return clear(item, 'safe', false)
  related.value = false
  marking.value = item
}
</script>

<template>
  <section
    class="mission"
    :class="`mission--${line.tone}`"
    aria-labelledby="mission-title"
    data-test="agents-mission"
  >
    <header class="mission__head">
      <span class="mission__pulse" aria-hidden="true" />
      <div>
        <h2 id="mission-title" class="text-label-large mission__eyebrow">Mission control</h2>
        <p class="text-headline-small mission__line" data-test="mission-line">{{ line.text }}</p>
      </div>
    </header>

    <article v-if="briefing" class="brief" data-test="mission-briefing">
      <h3 class="text-label-large brief__title">
        <v-icon :icon="Newspaper" size="16" aria-hidden="true" />
        Today's briefing
      </h3>
      <p class="text-body-large brief__text" data-test="briefing-text">{{ briefing.summary }}</p>
      <p class="text-body-small text-medium-emphasis brief__by">
        <RouterLink
          :to="{ name: 'agent', params: { id: briefing.agent_id } }"
          data-test="briefing-link"
        >
          {{ briefing.agent_name }}
        </RouterLink>
        · {{ formatAgo(briefing.finished_at) }}
      </p>
    </article>

    <v-alert
      v-if="problem"
      type="error"
      variant="tonal"
      density="compact"
      role="alert"
      data-test="mission-problem"
    >
      {{ problem }}
    </v-alert>

    <ul v-if="attention.length" class="needs" data-test="mission-needs">
      <li v-for="(item, at) in attention" :key="at" class="needs__item">
        <RouterLink
          :to="{ name: 'agent', params: { id: item.agent_id } }"
          class="need"
          data-test="mission-need"
        >
          <span class="need__icon" aria-hidden="true">
            <v-icon :icon="agentIcon(item.icon)" size="20" />
          </span>
          <span class="need__text">
            <span class="text-title-small need__title">{{ item.title }}</span>
            <span
              v-if="item.action"
              class="text-body-small need__action"
              data-test="mission-action"
            >
              {{ item.action }}
            </span>
            <span class="text-body-small text-medium-emphasis">
              {{ item.agent_name }} · {{ formatAgo(item.finished_at) }}
              <template v-if="item.status === 'ongoing'"> · still open</template>
            </span>
          </span>
          <SeverityChip :severity="severityOf(item.severity)" />
          <v-icon :icon="ChevronRight" size="20" class="need__go" aria-hidden="true" />
        </RouterLink>
        <div class="need__actions">
          <v-btn
            size="small"
            variant="text"
            :prepend-icon="Check"
            :disabled="busy"
            :aria-label="`Verified: I checked '${item.title}'`"
            data-test="mission-verify"
            @click="clear(item, 'verified', false)"
          >
            Verified
          </v-btn>
          <v-btn
            size="small"
            variant="text"
            :prepend-icon="ShieldCheck"
            :disabled="busy"
            :aria-label="`Mark '${item.title}' safe`"
            data-test="mission-safe"
            @click="markSafe(item)"
          >
            Mark safe
          </v-btn>
        </div>
      </li>
    </ul>
    <p v-if="more > 0" class="text-body-small text-medium-emphasis" data-test="mission-more">
      And {{ more }} more in the agents' latest runs.
    </p>

    <ConfirmDialog
      v-model="asking"
      title="Mark it safe?"
      confirm-label="Mark safe"
      :busy="busy"
      @confirm="marking && clear(marking, 'safe', related)"
    >
      <p v-if="marking" data-test="mission-safe-about">
        "{{ marking.title }}" goes away from Mission control, and stays away while the agent words
        it the same.
      </p>
      <v-checkbox
        v-if="marking"
        v-model="related"
        :label="`Also mark the ${incidentsOf(marking).length === 1 ? 'incident' : `${incidentsOf(marking).length} incidents`} it names as not suspicious`"
        hide-details
        density="comfortable"
        data-test="mission-related"
      />
      <p v-if="marking" class="text-body-medium text-medium-emphasis mt-2">
        That gives a "not suspicious" verdict to what each incident is about (an address, or an
        alert), so what comes from it later is quiet too. You can take a verdict back on the
        Verdicts page.
      </p>
    </ConfirmDialog>
  </section>
</template>

<style scoped>
.mission {
  display: flex;
  flex-direction: column;
  gap: 1rem;
  padding: 1.25rem;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  border-radius: 1.5rem;
  background: linear-gradient(
    135deg,
    rgba(var(--v-theme-primary), 0.1),
    rgba(var(--v-theme-surface), 1) 60%
  );
}

.mission--bad {
  background: linear-gradient(
    135deg,
    rgba(var(--v-theme-error), 0.12),
    rgba(var(--v-theme-surface), 1) 60%
  );
}

.mission--good {
  background: linear-gradient(
    135deg,
    rgba(var(--v-theme-success), 0.12),
    rgba(var(--v-theme-surface), 1) 60%
  );
}

.needs__item {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
}

.need__actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 0.25rem;
}

.mission__head {
  display: flex;
  align-items: center;
  gap: 1rem;
}

.mission__eyebrow,
.mission__line {
  margin: 0;
}

.mission__eyebrow {
  color: rgba(var(--v-theme-on-surface), 0.7);
  letter-spacing: 0.08em;
  text-transform: uppercase;
}

.mission__pulse {
  position: relative;
  flex: none;
  width: 0.875rem;
  height: 0.875rem;
  border-radius: 50%;
  background: rgb(var(--v-theme-primary));
}

.mission--bad .mission__pulse {
  background: rgb(var(--v-theme-error));
}

.mission--good .mission__pulse {
  background: rgb(var(--v-theme-success));
}

.mission__pulse::after {
  position: absolute;
  inset: 0;
  border-radius: 50%;
  background: inherit;
  animation: ping 2.4s ease-out infinite;
  content: '';
}

.brief {
  padding: 1rem 1.25rem;
  border-radius: 1rem;
  background: rgba(var(--v-theme-on-surface), 0.05);
}

.brief__title,
.brief__text,
.brief__by {
  margin: 0;
}

.brief__title {
  display: flex;
  align-items: center;
  gap: 0.375rem;
  margin-bottom: 0.375rem;
}

.brief__by {
  margin-top: 0.5rem;
}

.needs {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
  margin: 0;
  padding: 0;
  list-style: none;
}

.need {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  min-height: 3.5rem;
  padding: 0.625rem 0.875rem;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  border-radius: 1rem;
  background: rgb(var(--v-theme-surface));
  color: inherit;
  text-decoration: none;
}

.need:hover,
.need:focus-visible {
  border-color: rgb(var(--v-theme-primary));
}

.need__icon {
  display: grid;
  flex: none;
  place-items: center;
  width: 2.25rem;
  height: 2.25rem;
  border-radius: 0.75rem;
  background: rgba(var(--v-theme-primary), 0.12);
  color: rgb(var(--v-theme-primary));
}

.need__text {
  display: flex;
  flex: 1;
  flex-direction: column;
  min-width: 0;
}

.need__title {
  overflow-wrap: anywhere;
}

.need__action {
  overflow-wrap: anywhere;
}

.need__go {
  flex: none;
  opacity: 0.6;
}

@keyframes ping {
  0% {
    opacity: 0.6;
    transform: scale(1);
  }

  80%,
  100% {
    opacity: 0;
    transform: scale(2.6);
  }
}

@media (max-width: 599px) {
  .need {
    flex-wrap: wrap;
  }

  .need__text {
    flex-basis: calc(100% - 3.5rem);
  }

  .need__go {
    display: none;
  }
}

@media (prefers-reduced-motion: reduce) {
  .mission__pulse::after {
    animation: none;
  }
}
</style>
