import type { Probe, ProbePage } from '@/api/probes'

const NOW = Date.parse('2026-06-01T12:00:00Z')

/** An address that has been seen scanning on four days and is known to only scan. */
export function probe(changes: Partial<Probe> = {}): Probe {
  return {
    address: '45.33.32.156',
    status: 'scanner',
    reason: 'It has only ever scanned: 7 incidents on 4 days.',
    block: '45.33.32.0/24',
    first_seen_at: new Date(NOW - 4 * 86_400_000).toISOString(),
    last_seen_at: new Date(NOW - 600_000).toISOString(),
    scans: 7,
    days: 4,
    ports: 33,
    others: 0,
    escalations: 0,
    escalated_at: null,
    internet_scanner: false,
    ai_probe: false,
    owner_call: null,
    status_changed_at: new Date(NOW - 3_600_000).toISOString(),
    ...changes,
  }
}

/** A page of the addresses that scanned. */
export function probePage(changes: Partial<ProbePage> = {}): ProbePage {
  return {
    total: 1,
    counts: { watching: 0, scanner: 1, turned: 0, loud: 0 },
    set_aside: 3,
    items: [probe()],
    ...changes,
  }
}
