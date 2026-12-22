<script setup lang="ts">
import { Bot } from '@lucide/vue'

/**
 * Said on a settings page that Autopilot overrides, so that a change there that seems to do nothing
 * is explained.
 */
defineProps<{ words: string }>()
</script>

<template>
  <v-alert type="info" variant="tonal" density="compact" :icon="Bot" data-test="autopilot-note">
    Autopilot is on, so {{ words }}
    <router-link :to="{ name: 'settings-autopilot' }">See Autopilot</router-link>.
  </v-alert>
</template>
