import { apiGet, apiPut } from '@/api/client'

/** What AresGate has learned of an address that scanned: `watching` is seen scanning and not yet
 * enough to say, `scanner` is a scanner whose scanning is set aside, `turned` scanned and then
 * went on to more, so its alerts stay loud, and `loud` is an address you said to keep loud. */
export const PROBE_STATUSES = ['watching', 'scanner', 'turned', 'loud'] as const
export type ProbeStatus = (typeof PROBE_STATUSES)[number]

/** Your word on an address: it is a scanner, or its alerts are never to be set aside. */
export type ProbeCall = 'scanner' | 'loud'

/** What an incident is, as far as scanners go: only a known scanner's scanning, an attack, or
 * an attack by an address that scanned first. */
export type Nature = 'scanner' | 'attack' | 'turned' | 'knocking'

/** One address that scanned, what is known of it and why it stands as it does. */
export interface Probe {
  address: string
  status: ProbeStatus
  /** Why, in words. */
  reason: string
  block: string | null
  first_seen_at: string
  last_seen_at: string
  /** How many of its incidents were only scanning, on how many days, across how many ports. */
  scans: number
  days: number
  ports: number
  /** How many of its incidents were something else, and how many of those went beyond scanning. */
  others: number
  escalations: number
  escalated_at: string | null
  /** GreyNoise has seen it scan the whole internet. */
  internet_scanner: boolean
  /** An AI that read one of its incidents called it a probe or noise. */
  ai_probe: boolean
  owner_call: ProbeCall | null
  status_changed_at: string
}

export interface ProbeCounts {
  watching: number
  scanner: number
  turned: number
  loud: number
}

export interface ProbePage {
  /** How many match, of which `items` is one page. */
  total: number
  /** How many addresses are in each status, whatever was asked for. */
  counts: ProbeCounts
  /** How many incidents going on are set aside for being only a known scanner's scanning. */
  set_aside: number
  items: Probe[]
}

export interface ProbeQuery {
  status?: ProbeStatus
  q?: string
  limit?: number
  offset?: number
}

export function fetchProbes(query: ProbeQuery = {}): Promise<ProbePage> {
  const params = new URLSearchParams()
  if (query.status) params.set('status', query.status)
  if (query.q) params.set('q', query.q)
  params.set('limit', (query.limit ?? 25).toString())
  params.set('offset', (query.offset ?? 0).toString())
  return apiGet<ProbePage>(`/probes?${params.toString()}`)
}

/** Says an address is a scanner, or is never to be set aside as one, or (`null`) takes it back. */
export function callProbe(
  address: string,
  call: ProbeCall | null,
  csrfToken: string,
): Promise<Probe> {
  return apiPut<Probe>(`/probes/${encodeURIComponent(address)}/call`, { call }, csrfToken)
}
