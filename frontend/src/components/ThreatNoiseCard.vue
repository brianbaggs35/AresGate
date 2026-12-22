<script setup lang="ts">
import SectionCard from '@/components/SectionCard.vue'

/**
 * Whether the internet knocking at the door is background: scans and probes, things that were
 * blocked and bans, from an address outside, with nothing that shows it got in. It is the
 * noise that hides a real attack, so it is on until the owner turns it off.
 */
defineProps<{ modelValue: boolean }>()
const emit = defineEmits<{ 'update:modelValue': [boolean] }>()
</script>

<template>
  <SectionCard
    title="Internet noise"
    description="An address on the internet is at your door all day. What matters is the one that gets in."
    data-test="threat-noise-card"
  >
    <v-switch
      :model-value="modelValue"
      label="Set aside what only knocks"
      color="primary"
      density="comfortable"
      hide-details
      data-test="threat-knocking"
      @update:model-value="emit('update:modelValue', Boolean($event))"
    />
    <p class="noise__hint text-body-medium text-medium-emphasis">
      Scans, probes, anything that was blocked and bans go to the background and send no alert. They
      are still kept and counted. A sign that something got in, your own devices calling that
      address, a chain across two devices or a critical alert still reaches you.
    </p>
  </SectionCard>
</template>

<style scoped>
.noise__hint {
  margin: 0.25rem 0 0;
  padding-inline-start: 3.5rem;
}
</style>
