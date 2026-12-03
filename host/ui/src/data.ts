// Live data for the page: the worker's GET /blocks (the Chain DO's block
// probe, host/worker.js BlockProbe) and GET /status, and rpc.tempo.xyz
// straight from the browser for an independent head and RPC spot checks.
import { useEffect, useRef, useState } from 'react'

export const UPSTREAM = 'https://rpc.tempo.xyz'

export type Checks = Record<string, string>
export type Block = {
  n: number
  hash: string
  txs: number
  ok: boolean
  checks: Checks
  lag_ms: number | null
  t: number
  i: number
  alarm: number
  src: null | { kind: string; host?: string; tag?: string; status?: number; bytes?: number; ms?: number | null; calls?: number | null; parts?: number | null; tries?: number | null; peer?: string }
  step: { kind: number; k: number; in_b: number; out_b: number; gets: number; hits: number; get_b: number; puts: number; put_b: number; dels: number; rows_read: number; rows_written: number; wrote: boolean; ms: number | null; ms2?: number | null }
  commit: number | null
  ms: Record<string, number | null>
}
export type Commit = { seq: number; t: number; from: number | null; to: number | null; blocks: number; rows_written: number; puts: number; put_b: number; dels: number; step_ms: number | null }
export type Quant = { p50: number; p90: number; p99: number; max: number; n: number }
export type Probe = {
  v: number
  at: number
  chain: string
  colo: string
  edge_colo: string | null
  since_ms: number
  db_bytes: number | null
  r2: boolean
  replicas: number
  commit_blocks: number
  host: Record<string, any>
  totals: Record<string, number>
  pending: number
  e2e: { window: number; ms: Record<string, Quant | null> }
  blocks: Block[]
  commits: Commit[]
  alarms: { id: number; at: number; ms: number | null; ticks: number; steps: number; fetches: number; blocks: number }[]
}

const KEEP = 256

async function getJson(url: string, init?: RequestInit) {
  const r = await fetch(url, { cache: 'no-store', ...init, signal: AbortSignal.timeout(15000) })
  if (!r.ok) throw new Error('HTTP ' + r.status)
  return r.json()
}

export async function rpc(url: string, method: string, params: unknown[] = []) {
  const j = await getJson(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })
  if (j.error) throw new Error(j.error.message || 'RPC error')
  return j.result
}

// Polls fn every ms while the page is visible; keeps the last value and error.
export function usePoll<T>(fn: (prev: T | null) => Promise<T>, every: number) {
  const [state, set] = useState<{ v: T | null; err: string | null; at: number }>({ v: null, err: null, at: 0 })
  const ref = useRef<T | null>(null)
  const fnRef = useRef(fn)
  fnRef.current = fn // the latest closure (a spot check reads the current head)
  useEffect(() => {
    let live = true
    let timer = 0
    const tick = async () => {
      if (document.visibilityState === 'visible') {
        try {
          const v = await fnRef.current(ref.current)
          ref.current = v
          if (live) set({ v, err: null, at: Date.now() })
        } catch (e: any) {
          if (live) set((s) => ({ ...s, err: String(e?.message || e) }))
        }
      }
      if (live) timer = window.setTimeout(tick, every)
    }
    tick()
    return () => { live = false; clearTimeout(timer) }
  }, [])
  return state
}

// GET /blocks?since=<last - 64>: new blocks appended, recent ones replaced
// (they gain their step time and commit after they first appear).
export function useProbe() {
  return usePoll<Probe>(async (prev) => {
    const last = prev && prev.blocks.length ? prev.blocks[prev.blocks.length - 1].n : -1
    const j: Probe = await getJson('/blocks' + (prev && last > 0 ? '?since=' + (last - 64) : ''))
    if (!prev) return j
    const by = new Map(prev.blocks.map((b) => [b.n, b]))
    for (const b of j.blocks) by.set(b.n, b)
    const blocks = [...by.values()].sort((a, b) => a.n - b.n).slice(-KEEP)
    return { ...j, blocks }
  }, 1000)
}

export function useStatus() {
  return usePoll<any>(() => getJson('/status'), 5000)
}

export function useUpstreamHead() {
  return usePoll<number>(async () => Number(await rpc(UPSTREAM, 'eth_blockNumber')), 2000)
}

export const fmt = (n: number | null | undefined, d = 0) => (n == null || !Number.isFinite(n) ? '–' : n.toLocaleString('en-US', { maximumFractionDigits: d, minimumFractionDigits: d }))
export const ms = (n: number | null | undefined) => (n == null || !Number.isFinite(n) ? '–' : n >= 1000 ? fmt(n / 1000, 2) + ' s' : fmt(n, n < 10 ? 1 : 0) + ' ms')
export const bytes = (n: number | null | undefined) => (n == null ? '–' : n >= 1 << 30 ? fmt(n / (1 << 30), 2) + ' GiB' : n >= 1 << 20 ? fmt(n / (1 << 20), 1) + ' MiB' : n >= 1024 ? fmt(n / 1024, 1) + ' KiB' : fmt(n) + ' B')
export const short = (h: string) => (h && h.length > 14 ? h.slice(0, 6) + '…' + h.slice(-4) : h || '–')

export const CHECKS: [string, string][] = [
  ['fin', 'Certificate'],
  ['link', 'Parent link'],
  ['hdr', 'Header hash'],
  ['body', 'Body'],
  ['txroot', 'Transactions root'],
  ['senders', 'Senders'],
  ['exec', 'Execution'],
  ['gas', 'Gas used'],
  ['rcpt', 'Receipts root'],
  ['bloom', 'Logs bloom'],
  ['state', 'State root'],
]
export const passes = (k: string, v: string | undefined) => v === 'ok' || (k === 'link' && v === 'anchor') || (k === 'fin' && v === 'desc')

// The e2e stages in /status's e2e.ms (the e2e lane, host/README.md) and in
// GET /blocks's e2e.ms (the block probe), in order; other keys show as named.
export const STAGE_LABELS: Record<string, string> = {
  fetch: 'Fetch: request to last byte, pacing included',
  upstream: 'Upstream: request to headers',
  queue: 'Queue: received to step start',
  step: 'Wasm step: decode, verify, execute, reads, roots',
  verified: 'Received to verified',
  batch_wait: 'Wait for the batch commit',
  commit_step: 'Batch commit step',
  sync: 'Storage sync: commit to durable',
  durable: 'Received to verified and durable',
}
