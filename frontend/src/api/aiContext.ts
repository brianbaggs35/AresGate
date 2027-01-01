import { apiGet, apiPost, apiPut } from '@/api/client'
import type { Redaction } from '@/api/ai'

/** What the owner has told the AI about their network, which every question is given. */
export interface NetworkContext {
  text: string
  max_length: number
  updated_at: string | null
}

/** The notes as the chosen provider would be given them. */
export interface NetworkContextPreview {
  text: string
  level: Redaction
  /** Who would be asked, if a provider is chosen. */
  provider: string | null
}

export function fetchNetworkContext(): Promise<NetworkContext> {
  return apiGet<NetworkContext>('/ai/network-context')
}

export function saveNetworkContext(text: string, csrfToken: string): Promise<NetworkContext> {
  return apiPut<NetworkContext>('/ai/network-context', { text }, csrfToken)
}

/** What a provider would read of these notes. Nothing is sent to it. */
export function previewNetworkContext(
  text: string,
  csrfToken: string,
): Promise<NetworkContextPreview> {
  return apiPost<NetworkContextPreview>('/ai/network-context/preview', { text }, csrfToken)
}
