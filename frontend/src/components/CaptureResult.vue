<script setup lang="ts">
import type { Capture, CapturedPacket } from '@/api/captures'
import { formatBytes, formatCount } from '@/format'

type Shown = Omit<Capture, 'max_packets'>

/**
 * What a capture of a host's packets said: how many there were, of what kind, and each of the
 * first as a row, who sent it to whom, over what, how big it was, the flags of a TCP segment and
 * the first bytes it carried. A capture asked for on an asset and one kept with an incident are
 * shown the same way.
 */
defineProps<{ capture: Shown }>()

/** Where a packet came from or went to, with its port where it has one. */
function end(address: string, port: number | null): string {
  if (port === null) return address
  return address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`
}

/** What it is: its protocol, then its flags where it has some. */
function what(packet: CapturedPacket): string {
  return packet.flags ? `${packet.protocol} ${packet.flags}` : packet.protocol
}

/** The packets as rows: each with how long after the first it came, in seconds. */
function rowsOf(capture: Shown): { packet: CapturedPacket; offset: string }[] {
  const first = Math.min(...capture.packets.map((each) => Date.parse(each.at)))
  return capture.packets.map((packet) => ({
    packet,
    offset: `+${((Date.parse(packet.at) - first) / 1000).toFixed(3)}`,
  }))
}

function summaryOf(capture: Shown): string {
  if (capture.total === 0)
    return `No packet to or from ${capture.host} in ${capture.seconds} seconds.`
  const packets = `${formatCount(capture.total)} ${capture.total === 1 ? 'packet' : 'packets'}`
  return `${packets} to or from ${capture.host} in ${capture.seconds} seconds, ${formatBytes(capture.bytes)} in the capture.`
}

/** What is left out of what is shown, as sentences. */
function notesOf(capture: Shown): string {
  const said: string[] = []
  if (capture.total > capture.packets.length) {
    said.push(`The first ${formatCount(capture.packets.length)} are listed.`)
  }
  if (capture.cut) said.push('ntopng sent more than AresGate reads, so the end is missing.')
  if (capture.skipped) {
    said.push(
      `${formatCount(capture.skipped)} ${capture.skipped === 1 ? 'frame is' : 'frames are'} neither IP nor ARP and ${capture.skipped === 1 ? "isn't" : "aren't"} shown.`,
    )
  }
  return said.join(' ')
}
</script>

<template>
  <div class="result" data-test="capture-result">
    <p class="text-body-large" data-test="capture-summary">{{ summaryOf(capture) }}</p>
    <ul v-if="capture.protocols.length" class="chips" aria-label="Protocols">
      <li v-for="item in capture.protocols" :key="item.protocol">
        <v-chip size="small" variant="tonal" data-test="capture-protocol">
          {{ item.protocol }} {{ formatCount(item.packets) }}
        </v-chip>
      </li>
    </ul>
    <p
      v-if="notesOf(capture)"
      class="text-body-medium text-medium-emphasis"
      data-test="capture-notes"
    >
      {{ notesOf(capture) }}
    </p>
    <section
      v-if="capture.packets.length"
      class="scroll"
      tabindex="0"
      aria-label="Packets captured, in a table that scrolls sideways"
    >
      <v-table density="compact" data-test="capture-packets">
        <caption class="sr-only">
          Packets captured
        </caption>
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">From</th>
            <th scope="col">To</th>
            <th scope="col">Protocol</th>
            <th scope="col">Size</th>
            <th scope="col">Data</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(row, index) in rowsOf(capture)" :key="index" data-test="capture-packet">
            <td class="mono">{{ row.offset }}</td>
            <td class="mono">{{ end(row.packet.source, row.packet.source_port) }}</td>
            <td class="mono">{{ end(row.packet.destination, row.packet.destination_port) }}</td>
            <td>{{ what(row.packet) }}</td>
            <td>{{ formatBytes(row.packet.length) }}</td>
            <td class="mono preview" :title="row.packet.preview">{{ row.packet.preview }}</td>
          </tr>
        </tbody>
      </v-table>
    </section>
  </div>
</template>

<style scoped>
.result {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-top: 16px;
}

.chips {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  list-style: none;
  margin: 0;
  padding: 0;
}

/* One scroller, the section, which the keyboard can reach: the table's own wrapper would be a
 * second one that it can't. */
.scroll {
  overflow-x: auto;
}

.scroll :deep(.v-table__wrapper) {
  overflow: visible;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  white-space: nowrap;
}

.preview {
  max-width: 28rem;
  overflow: hidden;
  text-overflow: ellipsis;
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
</style>
