<script setup lang="ts">
import type { Nature } from '@/api/probes'
import { NATURE } from '@/probes'

/**
 * Whether an incident is only a known scanner's scanning, only knocking at the door, an attack, or
 * an attack by an address that scanned first. A word and an icon as well as a color, so it can be told apart from the
 * rest at a glance in a long list.
 */
defineProps<{ nature: Nature }>()
</script>

<template>
  <v-chip
    :color="NATURE[nature].color"
    :prepend-icon="NATURE[nature].icon"
    :variant="nature === 'scanner' || nature === 'knocking' ? 'outlined' : 'flat'"
    :title="NATURE[nature].meaning"
    :data-test="`nature-chip-${nature}`"
  >
    {{ NATURE[nature].label }}
  </v-chip>
</template>
