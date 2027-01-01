<script setup lang="ts">
import { CircleAlert, CircleCheck } from '@lucide/vue'

import type { AuditEvent } from '@/api/audit'
import { describeBrowser, formatDateTime } from '@/format'

defineProps<{ events: readonly AuditEvent[] }>()

/** What each kind of event is called. One without a name here shows as it is. */
const TITLES: Readonly<Record<string, string>> = {
  'setup.completed': 'AresGate was set up',
  'setup.code_rejected': 'Wrong setup code',
  'auth.login_succeeded': 'Signed in',
  'auth.login_failed': 'Sign-in failed',
  'auth.logout': 'Signed out',
  'auth.password_changed': 'The password was changed',
  'auth.sessions_ended': 'Other sign-ins were ended',
  'auth.two_factor_enabled': 'Two-step verification was turned on',
  'auth.two_factor_disabled': 'Two-step verification was turned off',
  'auth.two_factor_failed': 'Wrong verification code',
  'auth.recovery_codes_created': 'New recovery codes were made',
  'auth.passkey_added': 'A passkey was added',
  'auth.passkey_removed': 'A passkey was removed',
  'credential.stored': 'A credential was saved',
  'credential.deleted': 'A credential was deleted',
  'system.secret_key_rotated': 'The app secret key was changed',
  'audit.events_purged': 'Old activity was removed',
  'integration.connected': 'An integration was connected',
  'integration.disconnected': 'An integration was disconnected',
  'integration.tested': 'An integration was tested',
  'integration.log_cleared': "An integration's API log was cleared",
  'ai.provider_saved': 'An AI provider was set up',
  'ai.provider_removed': 'An AI provider was removed',
  'ai.provider_tested': 'An AI provider was tested',
  'ai.models_fetched': 'The models an AI provider has were fetched',
  'ai.settings_changed': 'AI was turned on or off, or another provider chosen',
  'ai.limits_changed': 'The limits on what AI may spend were changed',
  'ai.level_changed': 'How much AI is used without being asked was changed',
  'ai.context_changed': 'What the AI is told about your network was changed',
  'ai.clearing_changed': 'What the AI may clear as a false positive was changed',
  'ai.proposal_denied': 'A change the assistant proposed was denied',
  'ai.denials_forgotten': 'Denied suggestions were forgotten',
  'baseline.place_expected': 'A place a device talks to was called expected, or no longer',
  'baseline.place_forgotten': 'A place a device talks to was forgotten',
  'events.retention_changed': 'How long events are kept was changed',
  'metrics.retention_changed': 'How long metrics are kept was changed',
  'incident.status_changed': "An incident's status was changed",
  'incident.triaged': 'The AI was asked about an incident',
  'incidents.changed': 'Several incidents were changed together',
  'incidents.change_undone': 'A change to several incidents was taken back',
  'logs.exported': 'Logs were downloaded',
  'list.exported': 'A list was downloaded',
  'verdict.given': 'A verdict was given',
  'verdict.changed': 'A verdict was changed',
  'verdict.removed': 'A verdict was taken back',
  'verdict.given_by_ai': 'The AI cleared a false positive',
  'verdict.taken_back_from_ai': 'A verdict the AI gave was taken back',
  'noise.filters_changed': 'The noise filters were changed',
  'autopilot.changed': 'Autopilot was turned on or off',
  'autopilot.tidied': 'Autopilot tidied something',
  'autopilot.undone': 'Something Autopilot did was taken back',
  'threat_intel.ruled': 'Something was ruled safe or suspicious',
  'threat_intel.ruling_cleared': 'A ruling on a threat was taken back',
  'interface.created': 'An interface was added',
  'interface.changed': 'An interface was changed',
  'interface.removed': 'An interface was removed',
  'interface.feed_placed': 'A source was placed on an interface, or set aside',
  'alerts.destination_added': 'An alert destination was added',
  'alerts.destination_changed': 'An alert destination was changed',
  'alerts.destination_removed': 'An alert destination was removed',
  'alerts.destination_tested': 'A test message was sent to an alert destination',
  'agent.created': 'An agent was added',
  'agent.changed': 'An agent was changed',
  'agent.deleted': 'An agent was removed',
  'agent.run_requested': 'An agent was asked to run',
  'agent.run_cancelled': 'An agent run was stopped',
  'agent.settings_changed': 'The settings of the agents were changed',
  'agent.proposal_applied': 'A suggestion of the noise cleaner was applied',
  'agent.proposal_dismissed': 'A suggestion of the noise cleaner was turned down',
  'agent.proposal_undone': 'A suggestion of the noise cleaner was taken back',
  'agent.handoff': 'An agent asked another for help',
  'agent.plan_approved': 'A step the response planner proposed was approved',
  'agent.plan_dismissed': 'A step the response planner proposed was dismissed',
  'asset.classified': 'A device was classified',
  'asset.classification_cleared': 'What a device is was taken back',
}

const title = (event: AuditEvent) => TITLES[event.action] ?? event.action
</script>

<template>
  <ul class="activity-list" data-test="activity-list">
    <li v-for="event in events" :key="event.id" class="activity-list__item" data-test="activity">
      <v-icon
        :icon="event.outcome === 'success' ? CircleCheck : CircleAlert"
        :color="event.outcome === 'success' ? 'success' : 'warning'"
        :aria-label="event.outcome === 'success' ? 'Succeeded' : 'Failed'"
        role="img"
        :aria-hidden="false"
      />
      <div class="activity-list__text">
        <div class="text-body-large" data-test="activity-title">
          {{ title(event) }}<template v-if="event.username"> · {{ event.username }}</template>
        </div>
        <div class="text-body-medium text-medium-emphasis" data-test="activity-detail">
          {{ formatDateTime(event.occurred_at) }} · {{ describeBrowser(event.user_agent) }}
          <template v-if="event.client_address"> · {{ event.client_address }}</template>
        </div>
      </div>
    </li>
  </ul>
</template>

<style scoped>
.activity-list {
  list-style: none;
  margin: 0;
  padding: 0;
}

.activity-list__item {
  display: flex;
  align-items: flex-start;
  gap: 0.75rem;
  padding: 0.75rem 0;
}

.activity-list__item + .activity-list__item {
  border-top: thin solid rgb(var(--v-border-color), var(--v-border-opacity));
}

.activity-list__text {
  min-width: 0;
  overflow-wrap: anywhere;
}
</style>
