import { apiGet, apiPost, apiPut } from '@/api/client'

/** What Autopilot did: which kind of tidying. */
export type AutopilotKind = 'duplicates' | 'stale' | 'knocked' | 'finding'

export interface AutopilotAction {
  id: number
  kind: AutopilotKind
  title: string
  detail: string
  /** The incidents it was about. */
  incidents: number[]
  created_at: string
  undone_at: string | null
}

export interface Autopilot {
  enabled: boolean
  /** Whether AI is on and set up, without which only the tidying happens. */
  ai: boolean
  /** Whether the usage level has the AI read incidents without being asked. */
  reads: boolean
  updated_at: string | null
  actions: AutopilotAction[]
}

export function fetchAutopilot(): Promise<Autopilot> {
  return apiGet<Autopilot>('/autopilot')
}

export function saveAutopilot(enabled: boolean, csrfToken: string): Promise<Autopilot> {
  return apiPut<Autopilot>('/autopilot', { enabled }, csrfToken)
}

export function undoAutopilot(id: number, csrfToken: string): Promise<AutopilotAction> {
  return apiPost<AutopilotAction>(`/autopilot/actions/${id.toString()}/undo`, undefined, csrfToken)
}
