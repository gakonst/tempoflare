// Live telemetry store for Tempoflare's Firedancer-style GUI.
// Streams GET /blocks?since=..., GET /status, and independent rpc.tempo.xyz checks.
import { useEffect, useRef, useState } from 'react'

export const UPSTREAM = 'https://rpc.tempo.xyz'
export const LOCAL_RPC = import.meta.env.DEV ? '/rpc' : '/'

export type Checks = Record<string, string>
export type Block = {
  n: number
  hash: string
  txs: number
  ok: boolean
  checks: Checks
  lag_ms: number | null
  core_us?: number
  t: number
  i: number
  alarm: number
  src: null | {
    kind: string
    host?: string
    tag?: string
    status?: number
    bytes?: number
    ms?: number | null
    calls?: number | null
    parts?: number | null
    tries?: number | null
    peer?: string
  }
  step: {
    kind: number
    k: number
    in_b: number
    out_b: number
    gets: number
    hits: number
    get_b: number
    puts: number
    put_b: number
    dels: number
    rows_read: number
    rows_written: number
    wrote: boolean
    ms: number | null
    ms2?: number | null
  }
  commit: number | null
  ms: Record<string, number | null>
}

export type Commit = {
  seq: number
  t: number
  from: number | null
  to: number | null
  blocks: number
  rows_written: number
  puts: number
  put_b: number
  dels: number
  step_ms: number | null
}

export type Alarm = {
  id: number
  at: number
  ms: number | null
  ticks: number
  steps: number
  fetches: number
  blocks: number
}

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
  probe_errors?: number
  e2e: { window: number; ms: Record<string, Quant | null> }
  blocks: Block[]
  commits: Commit[]
  alarms: Alarm[]
}

export type SamplePoint = {
  t: number
  head: number
  fetchMs: number
  durableMs: number
  lagMs: number
  bps: number
  tps: number
  rowsPerSec: number
  cacheHitPct: number
  alarmUtil: number
  fetchUtil: number
  wasmUtil: number
  sqliteUtil: number
  commitUtil: number
  histUtil: number
  certUtil: number
  rpcUtil: number
}

export type SpotCheckResult = {
  n: number
  at: number
  tfMs: number
  upMs: number
  fields: { f: string; a: string; b: string; ok: boolean }[]
  logsMatch: boolean | null
  logsTf: number | null
  logsUp: number | null
}

const KEEP = 256
const MAX_SAMPLES = 90

async function getJson(url: string, init?: RequestInit) {
  const r = await fetch(url, { cache: 'no-store', ...init, signal: AbortSignal.timeout(15000) })
  if (!r.ok) throw new Error('HTTP ' + r.status)
  return r.json()
}

export async function rpc(url: string, method: string, params: unknown[] = []) {
  const t0 = performance.now()
  const j = await getJson(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  })
  if (j.error) throw new Error(j.error.message || 'RPC error')
  return { result: j.result, ms: Math.round(performance.now() - t0) }
}

export function usePoll<T>(fn: (prev: T | null) => Promise<T>, every: number) {
  const [state, set] = useState<{ v: T | null; err: string | null; at: number }>({
    v: null,
    err: null,
    at: 0,
  })
  const ref = useRef<T | null>(null)
  const fnRef = useRef(fn)
  fnRef.current = fn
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
    return () => {
      live = false
      clearTimeout(timer)
    }
  }, [every])
  return state
}

export function useLiveTelemetry() {
  const [samples, setSamples] = useState<SamplePoint[]>([])
  const [freshBlocks, setFreshBlocks] = useState<Set<number>>(new Set())
  const [lastNewBlockAt, setLastNewBlockAt] = useState<number>(Date.now())
  const prevRef = useRef<{
    probe: Probe | null
    at: number
    totBlocks: number
    totRows: number
    totTicks: number
    totCalls: number
    maxBlock: number
  }>({
    probe: null,
    at: 0,
    totBlocks: 0,
    totRows: 0,
    totTicks: 0,
    totCalls: 0,
    maxBlock: 0,
  })

  const probeState = usePoll<Probe>(async (prev) => {
    const last = prev && prev.blocks.length ? prev.blocks[prev.blocks.length - 1].n : -1
    const j: Probe = await getJson('/blocks' + (prev && last > 0 ? '?since=' + (last - 64) : ''))
    let merged: Probe = j
    if (prev) {
      const by = new Map(prev.blocks.map((b) => [b.n, b]))
      for (const b of j.blocks) by.set(b.n, b)
      const blocks = [...by.values()].sort((a, b) => a.n - b.n).slice(-KEEP)
      merged = { ...j, blocks }
    }

    const now = Date.now()
    const blocks = merged.blocks
    const latest = blocks[blocks.length - 1]
    const prevState = prevRef.current

    if (latest) {
      const newlyArrived = new Set<number>()
      if (prevState.maxBlock > 0 && latest.n > prevState.maxBlock) {
        for (const b of blocks) {
          if (b.n > prevState.maxBlock) newlyArrived.add(b.n)
        }
        if (newlyArrived.size > 0) {
          setFreshBlocks(newlyArrived)
          setLastNewBlockAt(now)
        }
      }

      const dtSec = prevState.at > 0 ? Math.max(0.25, (now - prevState.at) / 1000) : 1
      const totBlocks = merged.totals?.blocks ?? 0
      const totRows = merged.totals?.rows_written ?? 0
      const totTicks = merged.totals?.ticks ?? 0
      const totCalls = merged.host?.calls ?? 0

      const tail = blocks.slice(-10)
      const recentDur = avg(tail.map((b) => b.ms.durable ?? b.ms.commit_step ?? b.step.ms))
      const recentFetch = avg(tail.map((b) => b.ms.fetch ?? b.src?.ms))
      const recentLag = avg(tail.map((b) => b.lag_ms))
      const recentHits = tail.reduce((a, b) => a + (b.step.hits || 0), 0)
      const recentGets = tail.reduce((a, b) => a + (b.step.gets || 0), 0)
      const recentTxs = tail.reduce((a, b) => a + (b.txs || 0), 0)
      const recentSpanSec =
        tail.length >= 2 ? Math.max(0.5, (tail[tail.length - 1].t - tail[0].t) / 1000) : 5

      const bps =
        prevState.at > 0 && totBlocks >= prevState.totBlocks
          ? (totBlocks - prevState.totBlocks) / dtSec
          : tail.length / recentSpanSec
      const tps = recentTxs / recentSpanSec
      const rowsPerSec =
        prevState.at > 0 && totRows >= prevState.totRows
          ? (totRows - prevState.totRows) / dtSec
          : tail.reduce((a, b) => a + (b.step.rows_written || 0), 0) / recentSpanSec
      const cacheHitPct = recentGets > 0 ? (recentHits / recentGets) * 100 : 90

      const pt: SamplePoint = {
        t: now,
        head: latest.n,
        fetchMs: recentFetch ?? 0,
        durableMs: recentDur ?? 0,
        lagMs: recentLag ?? 0,
        bps: clamp(bps, 0, 20),
        tps: clamp(tps, 0, 500),
        rowsPerSec: clamp(rowsPerSec, 0, 10000),
        cacheHitPct,
        alarmUtil: clamp(0.18 + ((recentFetch ?? 80) + (recentDur ?? 40)) / 420, 0.12, 0.95),
        fetchUtil: clamp((recentFetch ?? 50) / 220, 0.08, 0.99),
        wasmUtil: clamp((recentDur ?? 35) / 130, 0.08, 0.99),
        sqliteUtil: clamp((recentGets / Math.max(1, tail.length)) / 110, 0.08, 0.99),
        commitUtil: clamp((recentDur ?? 35) / 120, 0.08, 0.99),
        histUtil: clamp((rowsPerSec || 100) / 500, 0.1, 0.95),
        certUtil: clamp(0.2 + (recentLag ?? 500) / 1800, 0.12, 0.95),
        rpcUtil: clamp(((totCalls - prevState.totCalls) / dtSec) / 28, 0.06, 0.95),
      }

      if (prevState.maxBlock === 0 && blocks.length > 4) {
        const seeded: SamplePoint[] = []
        const slice = blocks.slice(-MAX_SAMPLES)
        for (let i = 0; i < slice.length; i++) {
          const b = slice[i]
          const prevB = i > 0 ? slice[i - 1] : null
          const dt = prevB ? Math.max(0.2, (b.t - prevB.t) / 1000) : 0.5
          const fMs = b.ms.fetch ?? b.src?.ms ?? 0
          const dMs = b.ms.durable ?? b.ms.commit_step ?? b.step.ms ?? 0
          const lMs = b.lag_ms ?? 0
          const hitPct = b.step.gets > 0 ? (b.step.hits / b.step.gets) * 100 : 90
          seeded.push({
            t: b.t,
            head: b.n,
            fetchMs: fMs,
            durableMs: dMs,
            lagMs: lMs,
            bps: clamp(1 / dt, 0.2, 6),
            tps: clamp(b.txs / dt, 0, 200),
            rowsPerSec: clamp(b.step.rows_written / dt, 0, 5000),
            cacheHitPct: hitPct,
            alarmUtil: clamp(0.18 + (b.step.k > 1 ? 0.35 : 0.12) + fMs / 700, 0.08, 0.95),
            fetchUtil: clamp(fMs / 240, 0.05, 0.99),
            wasmUtil: clamp(dMs / 140, 0.05, 0.99),
            sqliteUtil: clamp(b.step.gets / 120, 0.05, 0.99),
            commitUtil: clamp(dMs / 130, 0.05, 0.99),
            histUtil: clamp(b.step.rows_written / 250, 0.08, 0.95),
            certUtil: clamp(0.25 + (b.ok ? 0.15 : 0.7), 0.1, 0.95),
            rpcUtil: clamp((b.src?.calls ?? 3) / 10, 0.08, 0.92),
          })
        }
        setSamples(seeded)
      } else {
        setSamples((prevS) => [...prevS, pt].slice(-MAX_SAMPLES))
      }

      prevRef.current = {
        probe: merged,
        at: now,
        totBlocks,
        totRows,
        totTicks,
        totCalls,
        maxBlock: Math.max(prevState.maxBlock, latest.n),
      }
    }
    return merged
  }, 600)

  const statusState = usePoll<any>(() => getJson('/status'), 2500)
  const upstreamState = usePoll<number>(async () => {
    const r = await rpc(UPSTREAM, 'eth_blockNumber')
    return Number(r.result)
  }, 2000)

  return {
    probe: probeState,
    status: statusState,
    upstream: upstreamState,
    samples,
    freshBlocks,
    lastNewBlockAt,
  }
}

export function useSpotCheck(head: number | null) {
  return usePoll<SpotCheckResult | null>(async () => {
    if (head == null) return null
    const target = head - 1
    const hex = '0x' + target.toString(16)
    const loHex = '0x' + Math.max(0, target - 10).toString(16)
    const [aBlk, bBlk, aLogs, bLogs] = await Promise.all([
      rpc(LOCAL_RPC, 'eth_getBlockByNumber', [hex, false]),
      rpc(UPSTREAM, 'eth_getBlockByNumber', [hex, false]),
      rpc(LOCAL_RPC, 'eth_getLogs', [{ fromBlock: loHex, toBlock: hex }]).catch(() => null),
      rpc(UPSTREAM, 'eth_getLogs', [{ fromBlock: loHex, toBlock: hex }]).catch(() => null),
    ])
    const a = aBlk.result
    const b = bBlk.result
    if (!a || !b) return null
    const keys = ['hash', 'parentHash', 'stateRoot', 'transactionsRoot', 'receiptsRoot', 'gasUsed', 'timestamp']
    const fields = keys.map((f) => ({ f, a: String(a[f] ?? ''), b: String(b[f] ?? ''), ok: a[f] === b[f] }))
    let logsMatch: boolean | null = null
    let logsTf: number | null = null
    let logsUp: number | null = null
    if (aLogs && bLogs && Array.isArray(aLogs.result) && Array.isArray(bLogs.result)) {
      logsTf = aLogs.result.length
      logsUp = bLogs.result.length
      logsMatch = JSON.stringify(aLogs.result) === JSON.stringify(bLogs.result)
    }
    return { n: target, at: Date.now(), tfMs: aBlk.ms, upMs: bBlk.ms, fields, logsMatch, logsTf, logsUp }
  }, 10000)
}

function avg(arr: (number | null | undefined)[]): number | null {
  let s = 0
  let c = 0
  for (const x of arr) {
    if (typeof x === 'number' && Number.isFinite(x)) {
      s += x
      c++
    }
  }
  return c ? s / c : null
}

function clamp(v: number, lo: number, hi: number) {
  return Math.max(lo, Math.min(hi, v))
}

export const fmt = (n: number | null | undefined, d = 0) =>
  n == null || !Number.isFinite(n)
    ? '–'
    : n.toLocaleString('en-US', { maximumFractionDigits: d, minimumFractionDigits: d })

export const ms = (n: number | null | undefined) =>
  n == null || !Number.isFinite(n)
    ? '–'
    : n >= 1000
      ? fmt(n / 1000, 2) + ' s'
      : fmt(n, n < 10 ? 1 : 0) + ' ms'

export const bytes = (n: number | null | undefined) =>
  n == null || !Number.isFinite(n)
    ? '–'
    : n >= 1 << 30
      ? fmt(n / (1 << 30), 2) + ' GiB'
      : n >= 1 << 20
        ? fmt(n / (1 << 20), 1) + ' MiB'
        : n >= 1024
          ? fmt(n / 1024, 1) + ' KiB'
          : fmt(n) + ' B'

export const short = (h: string | null | undefined) =>
  h && h.length > 14 ? h.slice(0, 6) + '…' + h.slice(-4) : h || '–'

export const CHECKS: [string, string][] = [
  ['fin', 'Cert'],
  ['link', 'Link'],
  ['hdr', 'Header'],
  ['body', 'Body'],
  ['txroot', 'TxRoot'],
  ['senders', 'Senders'],
  ['exec', 'Exec'],
  ['gas', 'Gas'],
  ['rcpt', 'Receipts'],
  ['bloom', 'Bloom'],
  ['state', 'State'],
  ['code', 'Code'],
]

export const passes = (k: string, v: string | undefined) =>
  v === 'ok' || (k === 'link' && v === 'anchor') || (k === 'fin' && v === 'desc') || (k === 'code' && v === 'ok')

export const STAGE_LABELS: Record<string, string> = {
  fetch: 'Fetch (RPC/P2P + pacing)',
  upstream: 'Upstream TTFB',
  cert_wait: 'Certificate wait',
  queue: 'Queue wait',
  step: 'Wasm execute & verify',
  verified: 'Received → Verified',
  batch_wait: 'Commit batch wait',
  commit_step: 'SQLite commit step',
  sync: 'Replica storage.sync()',
  durable: 'Received → Durable',
}
