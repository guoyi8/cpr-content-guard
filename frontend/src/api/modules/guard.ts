import { request } from '../request'
export interface Rule {
  id: string
  category: string
  kind: 'keyword' | 'group' | 'regex'
  value: string
  enabled: boolean
}
export interface Policy {
  rules: Rule[]
  window: number
  threshold: number
  duration: number
}
export interface Snapshot {
  keyNames: Record<string, string>
  ledgerVersion: number
  checked: number
  denied: number
  version: number
  policy: Policy
  ledger: {
    total: number
    bans: Record<string, number>
    events: {
      at: number
      model: string
      key: string
      rule: string
      category: string
      counted: boolean
      source?: string
    }[]
  }
}
export const snapshot = () => request<Snapshot>('api/snapshot')
export const save = (policy: Policy, version: number) =>
  request<{ version: number }>('api/save', { policy, version })
export const test = (policy: Policy, text: string) =>
  request<{ hit: string | null }>('api/preview', { policy, text })
export const restrict = (key: string, minutes: number) =>
  request(minutes ? 'api/ban' : 'api/release', { key, minutes })
export type Cleanup = 'clear-events' | 'reset-penalties'
export const cleanup = (action: Cleanup, ledgerVersion: number) =>
  request('api/' + action, { ledgerVersion })
