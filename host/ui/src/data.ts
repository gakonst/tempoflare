// Live telemetry store for Tempoflare.
// Streams real GET /blocks?since=..., GET /status, and JSON-RPC data. Zero synthetic metrics.
import { useEffect, useRef, useState } from 'react'

export const UPSTREAM = 'https://rpc.tempo.xyz'
export const LOCAL_RPC = import.meta.env.DEV ? '/rpc' : '/'

export type Checks = Record<string, string>

export type DbTableStat = {
  g: number   // pg_get calls
  h: number   // pg_get found rows
  gb: number  // bytes read
  p: number   // pg_put calls
  pb: number  // bytes written
  d: number   // pg_del calls
}

export type TxIo = {
  g: number
  h: number
  gb: number
  byT: Record<string, number>
  ops: [string, string, number][] // [table, keyHexPrefix, bytesOrNeg1]
}

export type TxTrace = {
  k: number
  ok: boolean
  gas: number
  ty: number
  from: string
  ah: number  // account L1 cache hits
  am: number  // account DO SQLite misses
  sh: number  // storage L1 cache hits
  sm: number  // storage DO SQLite misses
  se: number  // storage empty-account fast skips
  ch: number  // code L1 cache hits
  cm: number  // code DO SQLite misses
  io: TxIo | null
}

export type StateTrace = {
  ah: number; am: number
  sh: number; sm: number; se: number
  ch: number; cm: number
  nh: number; nm: number; nw: number; nu: number
  aw: number; sw: number; sd: number
  tr: number
  ea: number; es: number; en: number
}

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
  db?: Record<string, DbTableStat> | null
  stx?: StateTrace | null
  txl?: TxTrace[] | null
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
  aHitPct: number
  sHitPct: number
  nHitPct: number
  sqlGets: number
  sqlRowsW: number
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

export type RpcTxInfo = {
  hash: string
  from: string
  to: string | null
  value: string
  input: string
  type: string
  gas: string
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

function pctHit(h: number, m: number): number {
  const tot = h + m
  return tot > 0 ? (h / tot) * 100 : 100
}

function blockToSample(b: Block, prevB: Block | null): SamplePoint {
  const dt = prevB ? Math.max(0.2, (b.t - prevB.t) / 1000) : 0.5
  const fMs = b.ms.fetch ?? b.src?.ms ?? 0
  const dMs = b.ms.durable ?? b.ms.commit_step ?? b.step.ms ?? 0
  const lMs = b.lag_ms ?? 0
  const stx = b.stx
  const fallbackHit = b.step.gets > 0 ? (b.step.hits / b.step.gets) * 100 : 100
  return {
    t: b.t,
    head: b.n,
    fetchMs: fMs,
    durableMs: dMs,
    lagMs: lMs,
    bps: clamp(1 / dt, 0.1, 10),
    tps: clamp(b.txs / dt, 0, 500),
    rowsPerSec: clamp(b.step.rows_written / dt, 0, 10000),
    aHitPct: stx ? pctHit(stx.ah, stx.am) : fallbackHit,
    sHitPct: stx ? pctHit(stx.sh + stx.se, stx.sm) : fallbackHit,
    nHitPct: stx ? pctHit(stx.nh, stx.nm) : fallbackHit,
    sqlGets: b.step.gets,
    sqlRowsW: b.step.rows_written,
  }
}

export function useLiveTelemetry() {
  const [samples, setSamples] = useState<SamplePoint[]>([])
  const [freshBlocks, setFreshBlocks] = useState<Set<number>>(new Set())
  const [lastNewBlockAt, setLastNewBlockAt] = useState<number>(Date.now())
  const maxBlockRef = useRef<number>(0)

  const probeState = usePoll<Probe>(async (prev) => {
    const last = prev && prev.blocks.length ? prev.blocks[prev.blocks.length - 1].n : -1
    const j: Probe = await getJson('/blocks' + (prev && last > 0 ? '?since=' + (last - 64) : ''))
    let merged: Probe = j
    if (prev) {
      const by = new Map(prev.blocks.map((b) => [b.n, b]))
      for (const b of j.blocks) {
        const old = by.get(b.n)
        // Preserve txl/stx/db if an older poll had them and a trimmed update dropped them
        by.set(b.n, old && !b.txl && old.txl ? { ...b, txl: old.txl, stx: b.stx ?? old.stx, db: b.db ?? old.db } : b)
      }
      const blocks = [...by.values()].sort((a, b) => a.n - b.n).slice(-KEEP)
      merged = { ...j, blocks }
    }

    const blocks = merged.blocks
    const latest = blocks[blocks.length - 1]
    if (latest) {
      if (maxBlockRef.current > 0 && latest.n > maxBlockRef.current) {
        const newlyArrived = new Set<number>()
        for (const b of blocks) {
          if (b.n > maxBlockRef.current) newlyArrived.add(b.n)
        }
        if (newlyArrived.size > 0) {
          setFreshBlocks(newlyArrived)
          setLastNewBlockAt(Date.now())
        }
      }
      maxBlockRef.current = Math.max(maxBlockRef.current, latest.n)

      // Derive time-series 1:1 from real blocks (zero synthetic interpolation)
      const slice = blocks.slice(-MAX_SAMPLES)
      const pts: SamplePoint[] = []
      for (let i = 0; i < slice.length; i++) {
        pts.push(blockToSample(slice[i], i > 0 ? slice[i - 1] : null))
      }
      setSamples(pts)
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

// Fetches full RPC transaction list (hash, to, value, input selector) for the inspected block
const blockRpcCache = new Map<number, RpcTxInfo[]>()

export function useBlockRpcTxs(blockNum: number | null, txCount: number) {
  const [txs, setTxs] = useState<RpcTxInfo[] | null>(null)
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (blockNum == null || txCount <= 0) {
      setTxs(null)
      setLoading(false)
      return
    }
    const cached = blockRpcCache.get(blockNum)
    if (cached) {
      setTxs(cached)
      setLoading(false)
      return
    }
    let alive = true
    setLoading(true)
    const hex = '0x' + blockNum.toString(16)
    rpc(LOCAL_RPC, 'eth_getBlockByNumber', [hex, true])
      .then((r) => {
        if (!alive) return
        const list: RpcTxInfo[] = Array.isArray(r.result?.transactions)
          ? r.result.transactions.map((t: any) => ({
              hash: String(t.hash || ''),
              from: String(t.from || ''),
              to: t.to ? String(t.to) : null,
              value: String(t.value || '0x0'),
              input: String(t.input || '0x'),
              type: String(t.type || '0x0'),
              gas: String(t.gas || '0x0'),
            }))
          : []
        blockRpcCache.set(blockNum, list)
        if (blockRpcCache.size > 64) {
          const first = blockRpcCache.keys().next().value
          if (first != null) blockRpcCache.delete(first)
        }
        setTxs(list)
      })
      .catch(() => {
        if (alive) setTxs(null)
      })
      .finally(() => {
        if (alive) setLoading(false)
      })
    return () => {
      alive = false
    }
  }, [blockNum, txCount])

  return { rpcTxs: txs, loading }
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

export const TX_TYPES: Record<number, string> = {
  0: 'Legacy',
  1: 'EIP-2930',
  2: 'EIP-1559',
  4: 'EIP-7702',
  118: 'Tempo 0x76',
}

const KNOWN_SELECTORS: Record<string, string> = {
  '0xa9059cbb': 'transfer',
  '0x095ea7b3': 'approve',
  '0x23b872dd': 'transferFrom',
  '0x40c10f19': 'mint',
  '0x42966c68': 'burn',
  '0xac9650d8': 'multicall',
  '0x3593564c': 'execute',
  '0x38ed1739': 'swapExactTokens',
  '0x7ff36ab5': 'swapExactETH',
  '0x5ae401dc': 'multicall',
  '0xd0e30db0': 'deposit',
  '0x2e1a7d4d': 'withdraw',
}

export function selectorLabel(input: string | undefined, to: string | null | undefined, ty?: number): string {
  if (!to) return 'CREATE'
  if (!input || input === '0x' || input.length < 10) return ty === 118 ? 'tempo-aa' : 'native-xfer'
  const sel = input.slice(0, 10).toLowerCase()
  return KNOWN_SELECTORS[sel] || sel
}

export const DB_TABLE_META: Record<string, { label: string; group: string; color: string }> = {
  A:  { label: 't=1 Accounts (flat)',       group: 'State', color: '#3CFF73' },
  S:  { label: 't=2 Storage Slots (flat)',  group: 'State', color: '#1CE7C2' },
  C:  { label: 't=3 Contract Bytecode',     group: 'State', color: '#9982F0' },
  Na: { label: 't=4 Account MPT Trie',      group: 'Trie',  color: '#2A7EDF' },
  Ns: { label: 't=4 Storage MPT Tries',     group: 'Trie',  color: '#38BDF8' },
  M:  { label: 't=5 State Head Meta',       group: 'Meta',  color: '#8E909D' },
  X:  { label: 't=6 Follower Core Meta',    group: 'Meta',  color: '#8E909D' },
  I:  { label: 't=8 Ingest Checkpoint',     group: 'Meta',  color: '#8E909D' },
  R:  { label: 't=7 RPC Blocks & Receipts', group: 'RPC',   color: '#C567EA' },
  Rx: { label: 't=11 RPC Tx/Hash Index',    group: 'RPC',   color: '#C567EA' },
  Ha: { label: 't=9 Account History',       group: 'Hist',  color: '#E5B319' },
  Hs: { label: 't=10 Storage History',      group: 'Hist',  color: '#E5B319' },
}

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
