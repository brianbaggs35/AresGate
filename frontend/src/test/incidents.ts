import type {
  Ban,
  BulkResult,
  Confirmation,
  Conversation,
  ConversationEnd,
  Evidence,
  FamilyBrief,
  FlowEnd,
  Hop,
  Incident,
  IncidentResponse,
  IncidentDetail,
  IncidentDevice,
  IncidentPage,
  Insights,
  Occurrence,
  Reading,
  Reason,
  Signal,
  SourceCount,
  Through,
  Wire,
  WireCertificate,
  WireRequest,
  TravelPath,
  Triage,
  Vulnerability,
} from '@/api/incidents'

import { asset } from '@/test/assets'

const NOW = Date.now()
const MINUTE = 60_000

/** An incident that is open and quite sure: an attack on ssh that Wazuh and OPNsense both saw,
 * 20 minutes ago, with whatever is given changed. */
export function incident(changes: Partial<Incident> = {}): Incident {
  return {
    id: 1,
    title: 'Brute force on ssh (93.184.216.34)',
    subject: '93.184.216.34',
    severity: 'high',
    confidence: 70,
    confidence_level: 'high',
    status: 'open',
    first_seen_at: new Date(NOW - 20 * MINUTE).toISOString(),
    last_seen_at: new Date(NOW - 2 * MINUTE).toISOString(),
    signal_count: 3,
    sources: [
      { key: 'opnsense', name: 'OPNsense' },
      { key: 'wazuh', name: 'Wazuh' },
    ],
    addresses: ['93.184.216.34', '192.168.1.20'],
    banned: false,
    response: response(),
    status_changed_at: null,
    verdict: null,
    verdict_counts: {},
    filtered_count: 0,
    activities: [],
    waves: 1,
    port_count: 0,
    ports_capped: false,
    neighbours: 0,
    ai: null,
    lane: 'threat',
    duplicates: 0,
    stages: [],
    family_id: 7,
    call: null,
    chain_id: null,
    chain_role: null,
    chain_link: null,
    chain_reason: null,
    hunter: [],
    importance: 'normal',
    touched: null,
    cleared_by_ai: null,
    nature: null,
    probe: null,
    ...changes,
  }
}

/** What was done about an incident: nothing yet, with whatever is given changed. */
export function response(changes: Partial<IncidentResponse> = {}): IncidentResponse {
  return {
    state: 'none',
    label: 'No response yet',
    bans: [],
    blocked: 0,
    blocked_since_ban: null,
    last_blocked_at: null,
    dropped: 0,
    unknown: [],
    ...changes,
  }
}

/** A ban of the incident's address that is in force and has about four hours left. */
export function ban(changes: Partial<Ban> = {}): Ban {
  return {
    address: '93.184.216.34',
    kind: 'ban',
    scenario: 'crowdsecurity/ssh-bf',
    origin: "CrowdSec's own detection",
    seen_at: new Date(NOW - 10 * MINUTE).toISOString(),
    ends_at: new Date(NOW + 230 * MINUTE).toISOString(),
    simulated: false,
    in_force: true,
    ...changes,
  }
}

export function reason(changes: Partial<Reason> = {}): Reason {
  return {
    rule: 'strongest',
    points: 40,
    text: 'The most serious signal is rated high by Wazuh: Brute force on ssh',
    ...changes,
  }
}

export function signal(changes: Partial<Signal> = {}): Signal {
  return {
    occurred_at: new Date(NOW - 20 * MINUTE).toISOString(),
    source: 'wazuh',
    source_name: 'Wazuh',
    kind: 'alert',
    severity: 'high',
    summary: 'sshd: authentication failed',
    signature: 'Brute force on ssh',
    src_address: '93.184.216.34',
    src_port: 51514,
    dst_address: '192.168.1.20',
    dst_port: 22,
    protocol: 'tcp',
    verdict: null,
    verdict_rule_id: null,
    filtered_by: null,
    duplicate: false,
    ...changes,
  }
}

export function device(changes: Partial<IncidentDevice> = {}): IncidentDevice {
  return {
    id: 4,
    address: '192.168.1.20',
    mac: 'aa:bb:cc:00:11:22',
    hostname: 'nas',
    vendor: 'Synology',
    ...changes,
  }
}

/** A kind of incident that is going on once, that no one has judged yet. */
export function familyBrief(changes: Partial<FamilyBrief> = {}): FamilyBrief {
  return {
    id: 7,
    label: 'Brute force on ssh from <address>',
    source: 'wazuh',
    source_name: 'Wazuh',
    reach: 'internet',
    owner_call: null,
    classification: null,
    confidence: null,
    reason: null,
    judged_at: null,
    review: 'auto',
    incidents: 1,
    ...changes,
  }
}

/** What one program said of an alert besides the basics: nothing, unless given. */
export function evidence(changes: Partial<Evidence> = {}): Evidence {
  return {
    facts: [],
    tags: [],
    mitre: [],
    named: [],
    traffic: null,
    host: null,
    app: null,
    excerpt: null,
    summary: null,
    score: null,
    flow: null,
    payload: null,
    dump: [],
    ...changes,
  }
}

/** A stop on the way: the internet, unless given. */
export function hop(changes: Partial<Hop> = {}): Hop {
  return {
    kind: 'internet',
    subject: '93.184.216.34',
    name: null,
    source: null,
    alerts: 0,
    first_at: null,
    last_at: null,
    note: null,
    ...changes,
  }
}

/** How an attack came in from the internet past the firewall and the intrusion detection system to
 * a device that its agent also saw it on, unless given. */
export function travelPath(changes: Partial<TravelPath> = {}): TravelPath {
  return {
    direction: 'inbound',
    hops: [
      hop({ name: 'scanner-17.example.net' }),
      hop({
        kind: 'firewall',
        subject: 'OPNsense',
        source: 'opnsense',
        alerts: 12,
        first_at: new Date(NOW - 20 * MINUTE).toISOString(),
        last_at: new Date(NOW - 2 * MINUTE).toISOString(),
        note: 'Turned it away 12 times.',
      }),
      hop({
        kind: 'agent',
        subject: 'Wazuh',
        source: 'wazuh',
        alerts: 1,
        first_at: new Date(NOW - 10 * MINUTE).toISOString(),
        last_at: new Date(NOW - 10 * MINUTE).toISOString(),
      }),
      hop({ kind: 'device', subject: 'workstation' }),
    ],
    ...changes,
  }
}

/** One end of a flow that no program said anything of, unless given. */
export function flowEnd(changes: Partial<FlowEnd> = {}): FlowEnd {
  return {
    address: null,
    name: null,
    port: null,
    service: null,
    country: null,
    location: null,
    blacklisted: null,
    ...changes,
  }
}

/** One end of a conversation: the device on your network, unless given. */
export function conversationEnd(changes: Partial<ConversationEnd> = {}): ConversationEnd {
  return {
    address: '192.168.1.20',
    name: 'workstation',
    port: null,
    service: null,
    country: null,
    location: 'local',
    blacklisted: false,
    reputation: null,
    name_from: null,
    ...changes,
  }
}

/** A device on your network that sent 399 bytes to a server on the internet over DNS and got 722
 * back, as ntopng and OPNsense between them describe it, unless given. */
export function conversation(changes: Partial<Conversation> = {}): Conversation {
  return {
    client: conversationEnd(),
    server: conversationEnd({
      address: '8.8.4.4',
      name: null,
      port: 53,
      service: 'domain',
      country: 'US',
      location: 'remote',
      blacklisted: false,
    }),
    protocol: 'tcp',
    app: 'dns',
    alerts: 12,
    kinds: 2,
    first_at: new Date(NOW - 40 * MINUTE).toISOString(),
    last_at: new Date(NOW - 5 * MINUTE).toISOString(),
    severity: 'medium',
    bytes_out: 399,
    bytes_in: 722,
    duration: 61,
    names: [{ kind: 'dns', value: 'example.com' }],
    programs: [
      { source: 'ntopng', source_name: 'ntopng' },
      { source: 'opnsense', source_name: 'OPNsense' },
    ],
    purpose: 'Looking up a name (DNS): example.com',
    ...changes,
  }
}

/** A signal that happened `count` times, that no other program reported, unless given. */
export function occurrence(changes: Partial<Occurrence> = {}): Occurrence {
  return {
    signal: signal(),
    count: 1,
    last_at: new Date(NOW - 5 * MINUTE).toISOString(),
    duplicates: 0,
    evidence: null,
    confirmations: [],
    ...changes,
  }
}

/** A program that reported the same alert as the first, a minute later, unless given. */
export function confirmation(changes: Partial<Confirmation> = {}): Confirmation {
  return {
    source: 'opnsense',
    source_name: 'OPNsense',
    signature: 'ET SCAN Potential SSH Scan',
    severity: 'medium',
    count: 1,
    first_at: new Date(NOW - 11 * MINUTE).toISOString(),
    last_at: new Date(NOW - 11 * MINUTE).toISOString(),
    evidence: null,
    ...changes,
  }
}

/** What the programs between them knew, which is a technique and two programs unless given. */
export function insights(changes: Partial<Insights> = {}): Insights {
  return {
    techniques: [{ id: 'T1110', tactic: 'Credential Access', technique: 'Brute Force', count: 12 }],
    tags: [{ value: 'sshd', count: 12 }],
    hosts: [{ value: 'web1 (192.168.1.20)', count: 12 }],
    apps: [{ value: 'ssh', count: 5 }],
    named: [{ kind: 'hostname', value: 'scanner.example.net', count: 3 }],
    programs: [
      {
        source: 'wazuh',
        source_name: 'Wazuh',
        reports: 12,
        adds: ['MITRE ATT&CK techniques', 'The machine it was about'],
      },
      { source: 'ntopng', source_name: 'ntopng', reports: 3, adds: [] },
    ],
    ...changes,
  }
}

/** One incident with all it knows: why it is as sure as it is, its signals and its devices. */
export function through(changes: Partial<Through> = {}): Through {
  return { role: 'target', address: '192.168.1.20', asset: asset(), signals: 3, ...changes }
}

/** A certificate a camera signed itself, shown to the service it talks to. */
export function wireCertificate(changes: Partial<WireCertificate> = {}): WireCertificate {
  return {
    subject: 'CN=cloud.example.net',
    issuer: 'CN=cloud.example.net',
    serial: '00:AB:12',
    fingerprint: '5d:41:0e:7a',
    version: 'TLS 1.2',
    sni: 'cloud.example.net',
    not_before: '2025-01-01T00:00:00',
    not_after: '2035-01-01T00:00:00',
    self_signed: true,
    expired: false,
    ja3: 'e7d705a3286e19ea42f587b344ee6865',
    ja3s: null,
    server: '203.0.113.9:443',
    alerts: 4,
    ...changes,
  }
}

/** A web request sent in the clear, with a login in its headers that was not kept. */
export function wireRequest(changes: Partial<WireRequest> = {}): WireRequest {
  return {
    method: 'POST',
    host: 'api.example.net',
    url: '/v1/login',
    user_agent: 'camera-firmware/2.1',
    referer: null,
    content_type: 'application/json',
    status: 200,
    size: 120,
    request_headers: [
      { name: 'Host', value: 'api.example.net', hidden: false },
      { name: 'Authorization', value: '(hidden)', hidden: true },
    ],
    response_headers: [],
    server: '203.0.113.9:80',
    alerts: 2,
    ...changes,
  }
}

/** What was said on the wire: only a self-signed certificate, with the note that says so. */
export function wire(changes: Partial<Wire> = {}): Wire {
  return {
    certificates: [wireCertificate()],
    requests: [],
    lookups: [],
    banners: [],
    payload: null,
    dump: [],
    notes: [
      'The certificate for cloud.example.net is self-signed: nobody else vouches for it. Cameras, doorbells and other home devices often show one to the service they talk to, so look at what asked for it before you worry.',
    ],
    ...changes,
  }
}

export function detail(changes: Partial<IncidentDetail> = {}): IncidentDetail {
  return {
    ...incident(),
    reasons: [
      reason(),
      reason({
        rule: 'corroborated',
        points: 15,
        text: '2 programs saw it: OPNsense and Wazuh.',
      }),
      reason({ rule: 'repeated', points: 10, text: 'It has set off 5 signals.' }),
    ],
    signals: [
      signal(),
      signal({
        occurred_at: new Date(NOW - 12 * MINUTE).toISOString(),
        source: 'opnsense',
        source_name: 'OPNsense',
        severity: 'medium',
        summary: 'ET SCAN Potential SSH Scan',
        signature: 'ET SCAN Potential SSH Scan',
        src_port: null,
      }),
      signal({
        occurred_at: new Date(NOW - 2 * MINUTE).toISOString(),
        severity: 'low',
        summary: 'Failed password for root',
        signature: null,
        src_port: null,
        dst_address: null,
        dst_port: null,
        protocol: null,
      }),
    ],
    grouping: [
      'Everything in it is about 93.184.216.34, whichever program saw it.',
      'Each brute force signal came less than 6 hours after the one before it. A longer quiet, or more than 24 hours in all, starts another incident.',
    ],
    ports: [22],
    devices: [device()],
    blocked: 12,
    reading: null,
    why: ["AresGate's rules are 70% sure it is a real attack."],
    occurrences: [],
    family: familyBrief(),
    insights: null,
    conversations: null,
    missing: [],
    path: null,
    through: [],
    wire: null,
    vulnerabilities: [],
    clearing_trail: [],
    ...changes,
  }
}

/** A CVE an incident names that NVD has a record of: Log4Shell, which CISA has seen exploited. */
export function vulnerability(changes: Partial<Vulnerability> = {}): Vulnerability {
  return {
    id: 'CVE-2021-44228',
    link: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228',
    state: 'found',
    status: 'Analyzed',
    cvss_version: '3.1',
    score: 10,
    severity: 'CRITICAL',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    description: 'Apache Log4j2 JNDI features do not protect against attacker controlled LDAP.',
    weaknesses: ['CWE-917'],
    exploited: true,
    exploited_on: '2021-12-10',
    action_due: '2021-12-24',
    required_action: 'Apply updates per vendor instructions.',
    kev_name: 'Apache Log4j2 Remote Code Execution Vulnerability',
    published_at: '2021-12-10T10:15:00Z',
    ...changes,
  }
}

/** What the AI made of the incident: a scanner it is quite sure of, with a verdict to suggest. */
export function reading(changes: Partial<Reading> = {}): Reading {
  return {
    classification: 'probe',
    confidence: 91,
    headline: 'An internet scanner tried ssh on one device',
    story: 'It tried a few passwords and gave up. Nothing got in, and the address was banned.',
    checks: ['Make sure ssh is not open to the internet'],
    observations: ['One address tried a few passwords over ssh and was turned away.'],
    verdict: 'low_priority',
    verdict_reason: 'Routine background scanning.',
    read_at: new Date(NOW - 3 * MINUTE).toISOString(),
    provider: 'Anthropic',
    model: 'claude-haiku-5-5',
    signals_read: 3,
    review: 'auto',
    ...changes,
  }
}

/** What asking the AI came to: it read the incident, with whatever is given changed. */
export function triage(changes: Partial<Triage> = {}): Triage {
  return { ok: true, reason: null, incident: detail({ reading: reading() }), ...changes }
}

/** A page of incidents, counting each status, severity and source from the ones in it unless
 * told. */
export function page(items: Incident[] = [incident()], changes: Partial<IncidentPage> = {}) {
  const counts = { open: 0, investigating: 0, resolved: 0, dismissed: 0 }
  const severity = { info: 0, low: 0, medium: 0, high: 0, critical: 0 }
  const sources = new Map<string, SourceCount>()
  for (const item of items) {
    counts[item.status] += 1
    severity[item.severity] += 1
    for (const { key, name } of item.sources) {
      sources.set(key, { key, name, count: (sources.get(key)?.count ?? 0) + 1 })
    }
  }
  return {
    total: items.length,
    items,
    terms: [],
    facets: { severity, sources: [...sources.values()].sort((a, b) => b.count - a.count) },
    counts,
    quieted: 0,
    families: [{ id: 7, label: 'ET SCAN Potential SSH Scan' }],
    ...changes,
  } satisfies IncidentPage
}

/** What a change to many incidents says it did: two incidents, both changed, nothing to undo. */
export function bulkResult(changes: Partial<BulkResult> = {}): BulkResult {
  return {
    preview: false,
    incidents: 2,
    signals: 5,
    changed: 2,
    skipped: 0,
    verdicts: 0,
    undo: null,
    ...changes,
  }
}
