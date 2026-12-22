import { Crosshair, DoorClosed, Eye, Radar, ShieldAlert, Target } from '@lucide/vue'
import type { IconProps } from 'vuetify'

import type { Nature, Probe, ProbeStatus } from '@/api/probes'
import { formatCount } from '@/format'

type Icon = NonNullable<IconProps['icon']>

interface Look {
  label: string
  /** A theme color. */
  color: string
  icon: Icon
  meaning: string
}

/** What an incident is as far as scanners go, as a chip: never only a color, each has its icon
 * and its word. */
export const NATURE: Readonly<Record<Nature, Look>> = {
  scanner: {
    label: 'Scanner',
    color: 'secondary',
    icon: Radar,
    meaning:
      'Only scanning, by an address AresGate has learned only ever scans the internet. It is set aside as background, and stops being set aside the moment it goes further.',
  },
  knocking: {
    label: 'Knocking only',
    color: 'secondary',
    icon: DoorClosed,
    meaning:
      'An address on the internet only tried the door: scans and probes, things that were blocked or a ban, and nothing shows it got in. It is set aside as background.',
  },
  attack: {
    label: 'Attack',
    color: 'error',
    icon: Crosshair,
    meaning:
      'More than scanning: it tried to get in, got further than looking, or you or an AI called it an attack. Not a scanner, whatever address it is from.',
  },
  turned: {
    label: 'Scanned, then attacked',
    color: 'error',
    icon: Target,
    meaning:
      'An address that scanned the network and then went on to more. This is how a real attack starts, so what it does stays loud.',
  },
}

/** What each standing of an address means, in a word, with the look of its chip. */
export const PROBE_STATUS: Readonly<Record<ProbeStatus, Look>> = {
  watching: {
    label: 'Watching',
    color: 'info',
    icon: Eye,
    meaning:
      'Seen scanning, but not enough yet to say it only ever scans. Its alerts are not set aside.',
  },
  scanner: {
    label: 'Scanner',
    color: 'secondary',
    icon: Radar,
    meaning: 'Only ever scans. Its scanning is set aside as background and stays searchable.',
  },
  turned: {
    label: 'Scanned, then attacked',
    color: 'error',
    icon: Target,
    meaning:
      'Scanned and then went further. Its alerts stay loud, and it is ranked as likely real.',
  },
  loud: {
    label: 'Kept loud',
    color: 'warning',
    icon: ShieldAlert,
    meaning: 'You said never to treat it as a scanner. Its alerts are not set aside.',
  },
}

const plural = (count: number, one: string, many: string) =>
  `${formatCount(count)} ${count === 1 ? one : many}`

/** What is known of an address that scanned, in one line. */
export function scanSummary(probe: Probe): string {
  const said = `${plural(probe.scans, 'incident', 'incidents')} of only scanning on ${plural(probe.days, 'day', 'days')}, across ${plural(probe.ports, 'port', 'ports')}`
  if (probe.others === 0) return said
  return `${said}, and ${plural(probe.others, 'incident', 'incidents')} of something else`
}

/** What the owner said of an address, in words, or null where nothing was said. */
export function ownerSaid(probe: Probe): string | null {
  if (probe.owner_call === 'scanner') return 'You said it is a scanner.'
  if (probe.owner_call === 'loud') return 'You said to keep its alerts loud.'
  return null
}
